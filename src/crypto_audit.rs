//! Cryptographic key-weakness and inventory-wide anomaly checks inspired by
//! `paranoid_crypto` and post-mortem analysis of `CVE-2026-111943` (eMudhra/emSign).
//!
//! Includes:
//! - Small-scalar and degenerate ECDSA public-key checks for NIST P-256 and P-384
//!   (detecting keys of the form `Q = +/- d * G` for small integers `d`, as well as
//!   off-curve or identity points).
//! - Structural RSA modulus and exponent audits (small prime factors, Fermat
//!   close-prime proximity, even/degenerate modulus, weak exponent).
//! - Cross-inventory checks for shared SPKI reuse across distinct Subject DNs and
//!   ECDSA nonce (`r`) reuse across signatures from the same issuing CA.

use der_parser::der::parse_der_sequence;
use std::{
    collections::{HashMap, HashSet},
    sync::OnceLock,
};
use x509_parser::{prelude::*, public_key::PublicKey};

use crate::model::Finding;

/// Maximum small private scalar `d` precomputed per NIST curve (`1..=512`).
/// Covers all single-byte scalars (`1..=255`, such as the CVE-2026-111943 values
/// `4, 56, 66, 115, 155, 156, 230, 237`) and up to 9-bit scalars in O(1) lookup.
const SMALL_SCALAR_LIMIT: usize = 512;

/// Small primes used for fast RSA modulus factor screening.
const SMALL_PRIMES: &[u64] = &[
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
    97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191,
    193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257, 263, 269, 271, 277, 281, 283, 293,
    307, 311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419,
    421, 431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 521, 523, 541,
    547, 557, 563, 569, 571, 577, 587, 593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647, 653,
    659, 661, 673, 677, 683, 691, 701, 709, 719, 727, 733, 739, 743, 751, 757, 761, 769, 773, 787,
    797, 809, 811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877, 881, 883, 887, 907, 911, 919,
    929, 937, 941, 947, 953, 967, 971, 977, 983, 991, 997,
];

/// Run per-certificate cryptographic weakness checks on a parsed X.509 certificate.
pub fn audit_certificate_key(cert: &X509Certificate<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let spki = cert.public_key();
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    let Ok(parsed_key) = spki.parsed() else {
        if alg_oid == "1.3.101.112" {
            audit_ed25519_key(spki.subject_public_key.data.as_ref(), &mut findings);
        }
        return findings;
    };

    match parsed_key {
        PublicKey::EC(ec) => {
            if let Some(params) = spki.algorithm.parameters.as_ref() {
                match params.as_oid() {
                    Ok(curve_oid) => {
                        let oid_str = curve_oid.to_id_string();
                        if is_deprecated_or_weak_curve_oid(&oid_str) {
                            findings.push(crypto_finding(
                                "high",
                                "nonstandard_ec_curve",
                                format!("Elliptic-curve certificate uses a weak or non-standard named curve ({oid_str})."),
                                "Reissue with NIST P-256, P-384, or Ed25519.",
                                "Deprecated or undersized curves violate RFC 5480 / NIST SP 800-57 / CA/B Forum profiles.",
                            ));
                        } else {
                            audit_ec_public_key(&oid_str, ec.data(), &mut findings);
                        }
                    }
                    Err(_) => {
                        findings.push(crypto_finding(
                            "high",
                            "nonstandard_ec_curve",
                            "Elliptic-curve certificate specifies explicit curve domain parameters instead of a named curve OID.".into(),
                            "Reissue using a named curve OID (P-256, P-384, or P-521).",
                            "RFC 5480 section 2.1.1 prohibits explicit EC parameters in PKIX certificates.",
                        ));
                    }
                }
            } else {
                findings.push(crypto_finding(
                    "high",
                    "nonstandard_ec_curve",
                    "Elliptic-curve SubjectPublicKeyInfo omits required curve OID parameters.".into(),
                    "Reissue using a named curve OID (RFC 5480).",
                    "RFC 5480 requires explicit namedCurve OID in EC SubjectPublicKeyInfo.",
                ));
            }
        }
        PublicKey::RSA(rsa) => {
            audit_rsa_public_key(&rsa, &mut findings);
        }
        _ => {
            if alg_oid == "1.3.101.112" {
                audit_ed25519_key(spki.subject_public_key.data.as_ref(), &mut findings);
            }
        }
    }

    findings
}

/// Evaluate inventory-wide cryptographic anomalies across multiple certificates:
/// 1. Same SPKI reused across distinct Subject DNs.
/// 2. Repeated ECDSA signature `r` coordinate across distinct certificates from the same issuer
///    (nonce `k` reuse, enabling direct private-key recovery).
///
/// Returns a map from `certificate_id -> Vec<Finding>`.
pub fn audit_inventory_anomalies(items: &[(i64, Vec<u8>)]) -> HashMap<i64, Vec<Finding>> {
    audit_inventory_anomalies_with_progress(items, |_, _, _| {})
}

/// Progress-reporting variant of [`audit_inventory_anomalies`].
pub fn audit_inventory_anomalies_with_progress<F: FnMut(&str, usize, usize)>(
    items: &[(i64, Vec<u8>)],
    mut progress_cb: F,
) -> HashMap<i64, Vec<Finding>> {
    let mut findings_by_id: HashMap<i64, Vec<Finding>> = HashMap::new();

    type SpkiSubjectMap = HashMap<Vec<u8>, HashMap<Vec<u8>, Vec<i64>>>;
    type EcdsaNonceMap = HashMap<(Vec<u8>, Vec<u8>), Vec<(i64, [u8; 32])>>;

    // 1. SPKI -> map of subject_raw -> Vec<cert_id>
    let mut spki_subjects: SpkiSubjectMap = HashMap::new();
    // 2. (issuer_raw, ecdsa_r_bytes) -> Vec<(cert_id, tbs_sha256)>
    let mut ecdsa_nonces: EcdsaNonceMap = HashMap::new();
    // 3. Unique RSA moduli -> Vec<cert_id> for cross-inventory batch GCD
    let mut rsa_moduli_map: HashMap<Vec<u8>, Vec<i64>> = HashMap::new();

    for (id, der) in items {
        let Ok((rem, cert)) = parse_x509_certificate(der) else {
            continue;
        };
        if !rem.is_empty() {
            continue;
        }
        spki_subjects
            .entry(cert.public_key().raw.to_vec())
            .or_default()
            .entry(cert.subject().as_raw().to_vec())
            .or_default()
            .push(*id);

        if let Ok(PublicKey::RSA(rsa)) = cert.public_key().parsed() {
            let trimmed = trim_leading_zeros(rsa.modulus);
            if trimmed.len() >= 32 {
                rsa_moduli_map.entry(trimmed.to_vec()).or_default().push(*id);
            }
        }

        if is_ecdsa_sig_oid(&cert.signature_algorithm.algorithm.to_id_string()) {
            if let Some(r_bytes) = extract_ecdsa_r(cert.signature_value.data.as_ref()) {
                use sha2::{Digest, Sha256};
                let tbs_hash: [u8; 32] = Sha256::digest(cert.tbs_certificate.as_ref()).into();
                ecdsa_nonces
                    .entry((cert.issuer().as_raw().to_vec(), r_bytes))
                    .or_default()
                    .push((*id, tbs_hash));
            }
        }
    }

    if rsa_moduli_map.len() > 1 {
        for vulnerable_mod in
            find_shared_rsa_prime_moduli_with_progress(rsa_moduli_map.keys(), &mut progress_cb)
        {
            if let Some(ids) = rsa_moduli_map.get(&vulnerable_mod) {
                for &id in ids {
                    findings_by_id.entry(id).or_default().push(Finding {
                        severity: "critical".into(),
                        code: "shared_rsa_prime_factor".into(),
                        message: "RSA modulus shares a non-trivial prime factor gcd(N1, N2) > 1 with another distinct RSA key in the inventory.".into(),
                        remediation: "Immediately revoke and replace every affected RSA certificate and inspect the CSPRNG entropy source used during key generation.".into(),
                        classification_basis: "Critical because sharing a single prime factor between two distinct RSA moduli trivially factors both moduli via Euclidean GCD.".into(),
                        evidence: vec![
                            "Cross-inventory RSA batch GCD check (Heninger/Lenstra shared-prime analysis)".into(),
                            "NIST SP 800-56B Rev. 2 RSA key independence requirement".into(),
                        ],
                    });
                }
            }
        }
    }

    for subjects_map in spki_subjects.values() {
        if subjects_map.len() > 1 {
            let distinct_subjects = subjects_map.len();
            for ids in subjects_map.values() {
                for &id in ids {
                    findings_by_id.entry(id).or_default().push(Finding {
                        severity: "medium".into(),
                        code: "duplicate_key_across_subjects".into(),
                        message: format!(
                            "Public key (SPKI) is shared across {distinct_subjects} distinct Subject DNs in the inventory."
                        ),
                        remediation: "Investigate whether key reuse across unrelated identities is intentional or reflects broken key generation.".into(),
                        classification_basis: "Key reuse across distinct identities violates least-privilege key isolation and increases blast radius.".into(),
                        evidence: vec![
                            "Cross-inventory SPKI SHA-256 comparison".into(),
                            "NIST SP 800-57 Part 1 key separation principles".into(),
                        ],
                    });
                }
            }
        }
    }

    for occurrences in ecdsa_nonces.values() {
        let distinct_tbs: HashSet<[u8; 32]> = occurrences.iter().map(|(_, h)| *h).collect();
        if distinct_tbs.len() > 1 {
            for &(id, _) in occurrences {
                findings_by_id.entry(id).or_default().push(Finding {
                    severity: "critical".into(),
                    code: "ecdsa_nonce_reuse".into(),
                    message: "Issuer ECDSA signature shares the same `r` coordinate across distinct certificates, indicating ECDSA nonce `k` reuse.".into(),
                    remediation: "Immediately revoke and replace the issuing CA key; repeated ECDSA nonces allow algebraic private key recovery.".into(),
                    classification_basis: "Critical because two ECDSA signatures with identical `r` over distinct TBS payloads leak the signer's private scalar.".into(),
                    evidence: vec![
                        "RFC 6979 / FIPS 186-5 ECDSA ephemeral nonce uniqueness requirement".into(),
                        "Cross-inventory DER Ecdsa-Sig-Value (r, s) comparison".into(),
                    ],
                });
            }
        }
    }

    findings_by_id
}

fn is_ecdsa_sig_oid(oid: &str) -> bool {
    matches!(
        oid,
        "1.2.840.10045.4.1"
            | "1.2.840.10045.4.3.1"
            | "1.2.840.10045.4.3.2"
            | "1.2.840.10045.4.3.3"
            | "1.2.840.10045.4.3.4"
    )
}

fn extract_ecdsa_r(sig_der: &[u8]) -> Option<Vec<u8>> {
    let (_, seq) = parse_der_sequence(sig_der).ok()?;
    let items = seq.as_sequence().ok()?;
    let r = items.first()?.as_slice().ok()?;
    let trimmed = match r.iter().position(|&b| b != 0) {
        Some(idx) => r[idx..].to_vec(),
        None => vec![0],
    };
    Some(trimmed)
}

fn audit_rsa_public_key(
    rsa: &x509_parser::public_key::RSAPublicKey<'_>,
    findings: &mut Vec<Finding>,
) {
    let mod_bytes = match rsa.modulus.iter().position(|&b| b != 0) {
        Some(idx) => &rsa.modulus[idx..],
        None => &[],
    };
    if mod_bytes.is_empty() || (mod_bytes.len() == 1 && mod_bytes[0] <= 1) {
        findings.push(crypto_finding(
            "critical",
            "degenerate_rsa_key",
            "RSA modulus is zero or one.".into(),
            "Reject and reissue the certificate with a properly generated RSA key.",
            "A degenerate RSA modulus provides zero cryptographic security.",
        ));
        return;
    }

    if let Some(factor) = small_prime_factor(mod_bytes) {
        findings.push(crypto_finding(
            "critical",
            "weak_rsa_small_factor",
            format!("RSA modulus is divisible by small prime {factor}."),
            "Immediately revoke and reissue the certificate from a CSPRNG-backed key generator.",
            "A composite RSA modulus sharing a small prime factor can be trivially factored.",
        ));
    }

    if mod_bytes.len() >= 64 && matches_roca_fingerprint(mod_bytes) {
        findings.push(crypto_finding(
            "critical",
            "roca_vulnerable_rsa_key",
            "RSA modulus matches the Infineon ROCA (CVE-2017-15361) structured prime fingerprint.".into(),
            "Immediately revoke and replace this RSA keypair and update affected TPM/smartcard/HSM firmware.",
            "Critical because ROCA primes enable practical Coppersmith factorization of the RSA modulus from public key bytes alone.",
        ));
    }

    if mod_bytes.len() >= 32 && is_fermat_close_prime_modulus(mod_bytes) {
        findings.push(crypto_finding(
            "critical",
            "fermat_factorizable_rsa_key",
            "RSA modulus primes p and q lie within Fermat close-prime proximity of sqrt(N).".into(),
            "Immediately revoke and reissue the RSA keypair using an approved prime generator.",
            "Critical because primes too close together violate NIST SP 800-56B separation bounds and factor near-instantly via Fermat's method.",
        ));
    }

    if let Ok(exp) = rsa.try_exponent() {
        if exp < 3 || exp % 2 == 0 {
            findings.push(crypto_finding(
                "critical",
                "weak_rsa_exponent",
                format!("RSA public exponent ({exp}) is invalid or trivially weak."),
                "Reissue with standard public exponent e=65537.",
                "RSA public exponents below 3 or even integers fail fundamental RSA security invariants.",
            ));
        } else if exp == 3 {
            findings.push(crypto_finding(
                "medium",
                "low_rsa_exponent",
                "RSA public key uses small exponent e=3.".into(),
                "Prefer e=65537 to avoid low-exponent padding/broadcast weaknesses.",
                "NIST SP 800-56B / modern PKI profiles recommend RSA exponent e=65537.",
            ));
        }
    }
}

fn small_prime_factor(big_endian: &[u8]) -> Option<u64> {
    for &prime in SMALL_PRIMES {
        let mut rem = 0u64;
        for &byte in big_endian {
            rem = ((rem << 8) | u64::from(byte)) % prime;
        }
        if rem == 0 {
            return Some(prime);
        }
    }
    None
}

fn audit_ec_public_key(curve_oid: &str, raw_point: &[u8], findings: &mut Vec<Finding>) {
    if curve_oid == "1.3.132.0.35" {
        audit_p521_public_key(raw_point, findings);
        return;
    }
    let curve = match curve_oid {
        "1.2.840.10045.3.1.7" => Curve::P256,
        "1.3.132.0.34" => Curve::P384,
        _ => return,
    };

    let coord_len = curve.coord_bytes();
    if raw_point.len() != 1 + 2 * coord_len || raw_point[0] != 0x04 {
        // Compressed or malformed EC point; only uncompressed 0x04||X||Y is standard in PKIX.
        if raw_point.is_empty() || (raw_point[0] != 0x02 && raw_point[0] != 0x03) {
            findings.push(crypto_finding(
                "critical",
                "invalid_ec_public_key",
                "EC public key point encoding is malformed.".into(),
                "Reissue the certificate with a valid SEC1 uncompressed curve point.",
                "Malformed EC SubjectPublicKeyInfo violates RFC 5480 / SEC1 point validation.",
            ));
        }
        return;
    }

    let x = U384::from_be_slice(&raw_point[1..1 + coord_len]);
    let y = U384::from_be_slice(&raw_point[1 + coord_len..]);
    let params = curve.params();

    if x.gte(&params.p) || y.gte(&params.p) || (x.is_zero() && y.is_zero()) {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            "EC public key coordinates are out of field range or represent the point at infinity.".into(),
            "Reissue the certificate with a valid elliptic-curve keypair.",
            "Out-of-range or identity EC points violate NIST SP 800-56A public-key validation.",
        ));
        return;
    }

    if !is_on_curve(&x, &y, &params) {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            format!(
                "EC public key point does not lie on curve {} (invalid-curve point).",
                curve.name()
            ),
            "Revoke and reissue immediately with a validated EC keypair.",
            "Invalid-curve EC points violate NIST SP 800-56A / RFC 5480 and indicate key corruption or invalid-curve attack.",
        ));
        return;
    }

    if let Some(d) = lookup_small_ec_scalar(curve, raw_point) {
        findings.push(crypto_finding(
            "critical",
            "low_entropy_ec_key",
            format!(
                "EC {} public key matches a trivially recoverable small private scalar (d = {d}).",
                curve.name()
            ),
            "Immediately revoke and distrust this certificate and any issued children; private key is trivially recoverable.",
            "Critical because the private scalar falls within the trivial brute-force range (same flaw class as CVE-2026-111943 / eMudhra P-384).",
        ));
    }
}

fn crypto_finding(
    severity: &str,
    code: &str,
    message: String,
    remediation: &str,
    basis: &str,
) -> Finding {
    Finding {
        severity: severity.into(),
        code: code.into(),
        message,
        remediation: remediation.into(),
        classification_basis: basis.into(),
        evidence: vec![
            "cert-check built-in cryptographic key audit (RFC 5480 / NIST SP 800-56A / CVE-2026-111943)".into(),
        ],
    }
}

// ============================================================================
// Pure-Rust 384-bit modular & Jacobian NIST P-256 / P-384 curve arithmetic
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
}

impl Curve {
    fn coord_bytes(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Curve::P256 => "P-256",
            Curve::P384 => "P-384",
        }
    }

    fn params(self) -> CurveParams {
        match self {
            Curve::P256 => p256_params(),
            Curve::P384 => p384_params(),
        }
    }
}

struct CurveParams {
    p: U384,
    b: U384,
    gx: U384,
    gy: U384,
    coord_bytes: usize,
}

/// Fixed-width 384-bit unsigned integer stored in 6 little-endian 64-bit limbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct U384([u64; 6]);

impl U384 {
    const ZERO: Self = Self([0; 6]);
    const ONE: Self = Self([1, 0, 0, 0, 0, 0]);

    fn from_be_slice(bytes: &[u8]) -> Self {
        let mut padded = [0u8; 48];
        let start = 48 - bytes.len();
        padded[start..].copy_from_slice(bytes);
        let mut limbs = [0u64; 6];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let off = 48 - (i + 1) * 8;
            *limb = u64::from_be_bytes(padded[off..off + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    fn to_be_vec(self, len: usize) -> Vec<u8> {
        let mut full = [0u8; 48];
        for (i, limb) in self.0.iter().enumerate() {
            let off = 48 - (i + 1) * 8;
            full[off..off + 8].copy_from_slice(&limb.to_be_bytes());
        }
        full[48 - len..].to_vec()
    }

    fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }

    fn gte(self, other: &Self) -> bool {
        for i in (0..6).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i] > other.0[i];
            }
        }
        true
    }

    fn bit(self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }
}

fn add_raw(a: U384, b: U384) -> (U384, bool) {
    let mut out = [0u64; 6];
    let mut carry = 0u128;
    for (i, slot) in out.iter_mut().enumerate() {
        let sum = u128::from(a.0[i]) + u128::from(b.0[i]) + carry;
        *slot = sum as u64;
        carry = sum >> 64;
    }
    (U384(out), carry != 0)
}

fn sub_raw(a: U384, b: U384) -> U384 {
    let mut out = [0u64; 6];
    let mut borrow = 0i128;
    for (i, slot) in out.iter_mut().enumerate() {
        let diff = i128::from(a.0[i]) - i128::from(b.0[i]) - borrow;
        if diff < 0 {
            *slot = (diff + (1i128 << 64)) as u64;
            borrow = 1;
        } else {
            *slot = diff as u64;
            borrow = 0;
        }
    }
    U384(out)
}

fn add_mod(a: U384, b: U384, p: &U384) -> U384 {
    let (sum, carry) = add_raw(a, b);
    if carry || sum.gte(p) {
        sub_raw(sum, *p)
    } else {
        sum
    }
}

fn sub_mod(a: U384, b: U384, p: &U384) -> U384 {
    if a.gte(&b) {
        sub_raw(a, b)
    } else {
        let (sum, _) = add_raw(a, *p);
        sub_raw(sum, b)
    }
}

fn mont_n0_inv(p0: u64) -> u64 {
    let mut inv = 1u64;
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(p0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

fn compute_r2_mod_p(p: &U384) -> U384 {
    let mut acc = U384::ONE;
    for _ in 0..768 {
        acc = add_mod(acc, acc, p);
    }
    acc
}

fn mont_constants(p: &U384) -> (u64, U384) {
    static P256_CONST: OnceLock<(U384, u64, U384)> = OnceLock::new();
    static P384_CONST: OnceLock<(U384, u64, U384)> = OnceLock::new();

    let c256 = P256_CONST.get_or_init(|| {
        let p256 = p256_params().p;
        (p256, mont_n0_inv(p256.0[0]), compute_r2_mod_p(&p256))
    });
    if *p == c256.0 {
        return (c256.1, c256.2);
    }

    let c384 = P384_CONST.get_or_init(|| {
        let p384 = p384_params().p;
        (p384, mont_n0_inv(p384.0[0]), compute_r2_mod_p(&p384))
    });
    if *p == c384.0 {
        return (c384.1, c384.2);
    }

    (mont_n0_inv(p.0[0]), compute_r2_mod_p(p))
}

fn mont_mul(a: U384, b: U384, p: &U384, n0_inv: u64) -> U384 {
    let mut t = [0u64; 8];
    for i in 0..6 {
        let mut carry = 0u128;
        let ai = u128::from(a.0[i]);
        for (tj, &bj) in t[..6].iter_mut().zip(b.0.iter()) {
            let sum = u128::from(*tj) + ai * u128::from(bj) + carry;
            *tj = sum as u64;
            carry = sum >> 64;
        }
        let sum_hi = u128::from(t[6]) + carry;
        t[6] = sum_hi as u64;
        t[7] = (sum_hi >> 64) as u64;

        let m = t[0].wrapping_mul(n0_inv);
        let mut carry2 = (u128::from(t[0]) + u128::from(m) * u128::from(p.0[0])) >> 64;
        for j in 1..6 {
            let sum = u128::from(t[j]) + u128::from(m) * u128::from(p.0[j]) + carry2;
            t[j - 1] = sum as u64;
            carry2 = sum >> 64;
        }
        let sum6 = u128::from(t[6]) + carry2;
        t[5] = sum6 as u64;
        t[6] = t[7] + (sum6 >> 64) as u64;
        t[7] = 0;
    }
    let res = U384([t[0], t[1], t[2], t[3], t[4], t[5]]);
    if t[6] != 0 || res.gte(p) {
        sub_raw(res, *p)
    } else {
        res
    }
}

fn mul_mod(a: U384, b: U384, p: &U384) -> U384 {
    let (n0_inv, r2) = mont_constants(p);
    let ab_r_inv = mont_mul(a, b, p, n0_inv);
    mont_mul(ab_r_inv, r2, p, n0_inv)
}

fn pow_mod(base: U384, exp: U384, p: &U384) -> U384 {
    let mut res = U384::ONE;
    let mut cur = base;
    for bit_idx in 0..384 {
        if exp.bit(bit_idx) {
            res = mul_mod(res, cur, p);
        }
        cur = mul_mod(cur, cur, p);
    }
    res
}

fn inv_mod(a: U384, p: &U384) -> U384 {
    // Fermat's little theorem: a^(p - 2) mod p (valid since p is prime and a != 0).
    let two = U384([2, 0, 0, 0, 0, 0]);
    let exp = sub_raw(*p, two);
    pow_mod(a, exp, p)
}

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: U384,
    y: U384,
    z: U384,
}

impl JacobianPoint {
    fn double(self, p: &U384) -> Self {
        if self.z.is_zero() || self.y.is_zero() {
            return Self {
                x: U384::ONE,
                y: U384::ONE,
                z: U384::ZERO,
            };
        }
        // Short Weierstrass curve with a = -3 mod p:
        // delta = Z^2, gamma = Y^2, beta = X*gamma, alpha = 3*(X-delta)*(X+delta)
        let delta = mul_mod(self.z, self.z, p);
        let gamma = mul_mod(self.y, self.y, p);
        let beta = mul_mod(self.x, gamma, p);
        let x_minus_d = sub_mod(self.x, delta, p);
        let x_plus_d = add_mod(self.x, delta, p);
        let prod = mul_mod(x_minus_d, x_plus_d, p);
        let alpha = add_mod(add_mod(prod, prod, p), prod, p);

        let two_beta = add_mod(beta, beta, p);
        let four_b = add_mod(two_beta, two_beta, p);
        let eight_b = add_mod(four_b, four_b, p);
        let x3 = sub_mod(mul_mod(alpha, alpha, p), eight_b, p);

        let g2 = mul_mod(gamma, gamma, p);
        let g2_2 = add_mod(g2, g2, p);
        let g2_4 = add_mod(g2_2, g2_2, p);
        let g2_8 = add_mod(g2_4, g2_4, p);
        let y3 = sub_mod(mul_mod(alpha, sub_mod(four_b, x3, p), p), g2_8, p);
        let y_plus_z = add_mod(self.y, self.z, p);
        let z3 = sub_mod(sub_mod(mul_mod(y_plus_z, y_plus_z, p), gamma, p), delta, p);
        Self { x: x3, y: y3, z: z3 }
    }

    fn add_affine(self, ax: U384, ay: U384, p: &U384) -> Self {
        if self.z.is_zero() {
            return Self {
                x: ax,
                y: ay,
                z: U384::ONE,
            };
        }
        // Mixed Jacobian-affine addition (Z2 = 1):
        let z1z1 = mul_mod(self.z, self.z, p);
        let u2 = mul_mod(ax, z1z1, p);
        let s2 = mul_mod(ay, mul_mod(self.z, z1z1, p), p);
        let h = sub_mod(u2, self.x, p);
        let r_half = sub_mod(s2, self.y, p);
        if h.is_zero() {
            if r_half.is_zero() {
                return self.double(p);
            }
            return Self {
                x: U384::ONE,
                y: U384::ONE,
                z: U384::ZERO,
            };
        }
        let hh = mul_mod(h, h, p);
        let hhh = mul_mod(h, hh, p);
        let v = mul_mod(self.x, hh, p);
        let two_v = add_mod(v, v, p);
        let x3 = sub_mod(sub_mod(mul_mod(r_half, r_half, p), hhh, p), two_v, p);
        let y3 = sub_mod(
            mul_mod(r_half, sub_mod(v, x3, p), p),
            mul_mod(self.y, hhh, p),
            p,
        );
        let z3 = mul_mod(self.z, h, p);
        Self { x: x3, y: y3, z: z3 }
    }
}

fn is_on_curve(x: &U384, y: &U384, params: &CurveParams) -> bool {
    let p = &params.p;
    let y2 = mul_mod(*y, *y, p);
    let x2 = mul_mod(*x, *x, p);
    let x3 = mul_mod(x2, *x, p);
    let three_x = add_mod(add_mod(*x, *x, p), *x, p);
    let rhs = add_mod(sub_mod(x3, three_x, p), params.b, p);
    y2 == rhs
}

fn build_small_scalar_table(curve: Curve) -> HashMap<Vec<u8>, u32> {
    let params = curve.params();
    let p = &params.p;

    let mut jacobian_points = Vec::with_capacity(SMALL_SCALAR_LIMIT);
    let mut cur = JacobianPoint {
        x: params.gx,
        y: params.gy,
        z: U384::ONE,
    };
    jacobian_points.push(cur);
    for _ in 2..=SMALL_SCALAR_LIMIT {
        cur = cur.add_affine(params.gx, params.gy, p);
        jacobian_points.push(cur);
    }

    // Montgomery batch inversion: convert all 2048 Jacobian points to affine using ONE inv_mod!
    let mut prefix = Vec::with_capacity(SMALL_SCALAR_LIMIT);
    let mut acc = U384::ONE;
    for pt in &jacobian_points {
        prefix.push(acc);
        acc = mul_mod(acc, pt.z, p);
    }
    let mut inv_all = inv_mod(acc, p);

    let mut map = HashMap::with_capacity(SMALL_SCALAR_LIMIT);
    for idx in (0..SMALL_SCALAR_LIMIT).rev() {
        let pt = jacobian_points[idx];
        let z_inv = mul_mod(inv_all, prefix[idx], p);
        inv_all = mul_mod(inv_all, pt.z, p);

        let z_inv2 = mul_mod(z_inv, z_inv, p);
        let z_inv3 = mul_mod(z_inv2, z_inv, p);
        let ax = mul_mod(pt.x, z_inv2, p);
        let ay = mul_mod(pt.y, z_inv3, p);

        let mut encoded = Vec::with_capacity(1 + 2 * params.coord_bytes);
        encoded.push(0x04);
        encoded.extend_from_slice(&ax.to_be_vec(params.coord_bytes));
        encoded.extend_from_slice(&ay.to_be_vec(params.coord_bytes));
        map.insert(encoded, (idx + 1) as u32);
    }
    map
}

fn lookup_small_ec_scalar(curve: Curve, uncompressed_point: &[u8]) -> Option<u32> {
    static P256_TABLE: OnceLock<HashMap<Vec<u8>, u32>> = OnceLock::new();
    static P384_TABLE: OnceLock<HashMap<Vec<u8>, u32>> = OnceLock::new();

    let table = match curve {
        Curve::P256 => P256_TABLE.get_or_init(|| build_small_scalar_table(Curve::P256)),
        Curve::P384 => P384_TABLE.get_or_init(|| build_small_scalar_table(Curve::P384)),
    };
    table.get(uncompressed_point).copied()
}

/// Compact pre-extracted EC target for chunked small-scalar sweeps without re-parsing PEM/X.509.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CompactEcTarget {
    pub fingerprint_sha256: String,
    pub curve: String,
    pub point_hex: String,
}

/// Outcome of an exhaustive EC small-scalar sweep across `start_d..=max_d`.
#[derive(Debug, Clone, Default)]
pub struct ScalarSweepResult {
    pub matches: HashMap<i64, Vec<Finding>>,
    pub last_checked_d: u32,
    pub timed_out: bool,
    pub p256_targets: usize,
    pub p384_targets: usize,
}

/// Sweep pre-extracted `CompactEcTarget` entries across `start_d..=max_d` without re-parsing X.509 DER.
pub fn sweep_compact_ec_targets_range(
    targets: &[CompactEcTarget],
    start_d: u32,
    max_d: u32,
    time_budget_ms: Option<u64>,
) -> (Vec<(String, Finding)>, u32, bool, usize, usize) {
    let mut p256_targets: HashMap<Vec<u8>, Vec<(String, Vec<u8>)>> = HashMap::new();
    let mut p384_targets: HashMap<Vec<u8>, Vec<(String, Vec<u8>)>> = HashMap::new();

    for t in targets {
        let Ok(raw_point) = hex::decode(t.point_hex.trim()) else {
            continue;
        };
        match t.curve.as_str() {
            "P-256" | "1.2.840.10045.3.1.7" if raw_point.len() == 65 && raw_point[0] == 0x04 => {
                p256_targets
                    .entry(raw_point[1..33].to_vec())
                    .or_default()
                    .push((t.fingerprint_sha256.clone(), raw_point));
            }
            "P-384" | "1.3.132.0.34" if raw_point.len() == 97 && raw_point[0] == 0x04 => {
                p384_targets
                    .entry(raw_point[1..49].to_vec())
                    .or_default()
                    .push((t.fingerprint_sha256.clone(), raw_point));
            }
            _ => {}
        }
    }

    let p256_count: usize = p256_targets.values().map(Vec::len).sum();
    let p384_count: usize = p384_targets.values().map(Vec::len).sum();
    let start_d = start_d.max(1);
    if max_d < start_d || (p256_count == 0 && p384_count == 0) {
        return (Vec::new(), max_d, false, p256_count, p384_count);
    }

    let (hits, last_d, timed_out) = sweep_ec_target_maps(
        &p256_targets,
        &p384_targets,
        start_d,
        max_d,
        time_budget_ms,
        &mut |_, _, _| {},
    );
    (hits, last_d, timed_out, p256_count, p384_count)
}

fn sweep_ec_target_maps<K: Clone, F: FnMut(&str, u32, u32)>(
    p256_targets: &HashMap<Vec<u8>, Vec<(K, Vec<u8>)>>,
    p384_targets: &HashMap<Vec<u8>, Vec<(K, Vec<u8>)>>,
    start_d: u32,
    max_d: u32,
    time_budget_ms: Option<u64>,
    progress_cb: &mut F,
) -> (Vec<(K, Finding)>, u32, bool) {
    #[cfg(not(target_arch = "wasm32"))]
    let started = std::time::Instant::now();
    let deadline_exceeded = || -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(limit_ms) = time_budget_ms {
            return started.elapsed().as_millis() >= u128::from(limit_ms);
        }
        let _ = time_budget_ms;
        false
    };

    if deadline_exceeded() {
        return (Vec::new(), start_d.saturating_sub(1), true);
    }

    let mut matches = Vec::new();
    let mut timed_out = false;
    let mut per_curve_last: Vec<u32> = Vec::new();

    for (curve, targets) in [(Curve::P256, p256_targets), (Curve::P384, p384_targets)] {
        if targets.is_empty() {
            continue;
        }
        let params = curve.params();
        let p = &params.p;
        let mut cur = scalar_mult_base_jacobian(&params, start_d);
        let mut d = start_d;
        let mut curve_last = start_d.saturating_sub(1);
        const BATCH: usize = 256;

        while d <= max_d {
            if deadline_exceeded() {
                timed_out = true;
                break;
            }
            let count = ((max_d - d) as usize + 1).min(BATCH);
            let mut batch_pts = Vec::with_capacity(count);
            for offset in 0..count {
                if offset > 0 {
                    cur = cur.add_affine(params.gx, params.gy, p);
                }
                batch_pts.push((d + offset as u32, cur));
            }
            let mut prefix = Vec::with_capacity(count);
            let mut acc = U384::ONE;
            for (_, pt) in &batch_pts {
                prefix.push(acc);
                acc = mul_mod(acc, pt.z, p);
            }
            let mut inv_all = inv_mod(acc, p);
            for idx in (0..count).rev() {
                let (scalar_d, pt) = batch_pts[idx];
                let z_inv = mul_mod(inv_all, prefix[idx], p);
                inv_all = mul_mod(inv_all, pt.z, p);
                let z_inv2 = mul_mod(z_inv, z_inv, p);
                let ax = mul_mod(pt.x, z_inv2, p).to_be_vec(params.coord_bytes);
                if let Some(cert_matches) = targets.get(&ax) {
                    let z_inv3 = mul_mod(z_inv2, z_inv, p);
                    let ay = mul_mod(pt.y, z_inv3, p);
                    let neg_ay = sub_mod(*p, ay, p);
                    let ay_bytes = ay.to_be_vec(params.coord_bytes);
                    let neg_bytes = neg_ay.to_be_vec(params.coord_bytes);
                    for (cert_key, full_point) in cert_matches {
                        let y_slice = &full_point[1 + params.coord_bytes..];
                        if y_slice == ay_bytes.as_slice() || y_slice == neg_bytes.as_slice() {
                            let sign = if y_slice == ay_bytes.as_slice() { "" } else { "-" };
                            matches.push((
                                cert_key.clone(),
                                crypto_finding(
                                    "critical",
                                    "low_entropy_ec_key",
                                    format!(
                                        "EC {} public key matches a trivially recoverable small private scalar (d = {sign}{scalar_d}) discovered via exhaustive scalar sweep.",
                                        curve.name()
                                    ),
                                    "Immediately revoke and distrust this certificate and any issued children; private key is trivially recoverable.",
                                    "Critical because the private scalar falls within the brute-forceable small-scalar range (CVE-2026-111943 / eMudhra P-384 failure class).",
                                ),
                            ));
                        }
                    }
                }
            }
            let checked_end = d + count as u32 - 1;
            curve_last = checked_end;
            progress_cb(curve.name(), checked_end, max_d);
            if checked_end == max_d {
                break;
            }
            cur = cur.add_affine(params.gx, params.gy, p);
            d = checked_end + 1;
        }
        per_curve_last.push(curve_last);
        if timed_out {
            break;
        }
    }

    let last_checked_d = per_curve_last.into_iter().min().unwrap_or(max_d);
    (matches, last_checked_d, timed_out)
}

/// Exhaustively check NIST P-256 and P-384 certificates in `items` for recoverable small private
/// scalars `Q = +/- d * G` across `start_d..=max_d`, halting cleanly if `time_budget_ms` expires.
pub fn sweep_ec_small_scalars_range(
    items: &[(i64, Vec<u8>)],
    start_d: u32,
    max_d: u32,
    time_budget_ms: Option<u64>,
) -> ScalarSweepResult {
    sweep_ec_small_scalars_range_with_progress(items, start_d, max_d, time_budget_ms, |_, _, _| {})
}

/// Progress-reporting variant of [`sweep_ec_small_scalars_range`].
pub fn sweep_ec_small_scalars_range_with_progress<F: FnMut(&str, u32, u32)>(
    items: &[(i64, Vec<u8>)],
    start_d: u32,
    max_d: u32,
    time_budget_ms: Option<u64>,
    mut progress_cb: F,
) -> ScalarSweepResult {
    let mut result = ScalarSweepResult::default();
    let start_d = start_d.max(1);
    if max_d < start_d {
        return result;
    }

    type PointTargetMap = HashMap<Vec<u8>, Vec<(i64, Vec<u8>)>>;
    let mut p256_targets: PointTargetMap = HashMap::new();
    let mut p384_targets: PointTargetMap = HashMap::new();

    for (id, der) in items {
        let Ok((rem, cert)) = parse_x509_certificate(der) else {
            continue;
        };
        if !rem.is_empty() {
            continue;
        }
        let Ok(PublicKey::EC(ec)) = cert.public_key().parsed() else {
            continue;
        };
        let Some(curve_oid) = cert
            .public_key()
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .map(|o| o.to_id_string())
        else {
            continue;
        };
        let raw_point = ec.data();
        match curve_oid.as_str() {
            "1.2.840.10045.3.1.7" if raw_point.len() == 65 && raw_point[0] == 0x04 => {
                p256_targets
                    .entry(raw_point[1..33].to_vec())
                    .or_default()
                    .push((*id, raw_point.to_vec()));
            }
            "1.3.132.0.34" if raw_point.len() == 97 && raw_point[0] == 0x04 => {
                p384_targets
                    .entry(raw_point[1..49].to_vec())
                    .or_default()
                    .push((*id, raw_point.to_vec()));
            }
            _ => {}
        }
    }

    result.p256_targets = p256_targets.values().map(Vec::len).sum();
    result.p384_targets = p384_targets.values().map(Vec::len).sum();
    if result.p256_targets == 0 && result.p384_targets == 0 {
        result.last_checked_d = max_d;
        return result;
    }

    let (hits, last_checked_d, timed_out) = sweep_ec_target_maps(
        &p256_targets,
        &p384_targets,
        start_d,
        max_d,
        time_budget_ms,
        &mut progress_cb,
    );
    for (id, finding) in hits {
        result.matches.entry(id).or_default().push(finding);
    }
    result.last_checked_d = last_checked_d;
    result.timed_out = timed_out;
    result
}

fn scalar_mult_base_jacobian(params: &CurveParams, d: u32) -> JacobianPoint {
    let mut acc = JacobianPoint {
        x: U384::ONE,
        y: U384::ONE,
        z: U384::ZERO,
    };
    for bit in (0..32).rev() {
        acc = acc.double(&params.p);
        if ((d >> bit) & 1) == 1 {
            acc = acc.add_affine(params.gx, params.gy, &params.p);
        }
    }
    acc
}

/// Compute uncompressed SEC1 point `0x04 || X || Y` for `d * G` on `curve` (for testing/validation).
pub fn scalar_mult_base_uncompressed(curve_oid: &str, d: u32) -> Option<Vec<u8>> {
    let curve = match curve_oid {
        "1.2.840.10045.3.1.7" => Curve::P256,
        "1.3.132.0.34" => Curve::P384,
        _ => return None,
    };
    let params = curve.params();
    let p = &params.p;
    if d == 0 {
        return None;
    }
    let acc = scalar_mult_base_jacobian(&params, d);
    let z_inv = inv_mod(acc.z, p);
    let z_inv2 = mul_mod(z_inv, z_inv, p);
    let z_inv3 = mul_mod(z_inv2, z_inv, p);
    let ax = mul_mod(acc.x, z_inv2, p);
    let ay = mul_mod(acc.y, z_inv3, p);

    let mut out = Vec::with_capacity(1 + 2 * params.coord_bytes);
    out.push(0x04);
    out.extend_from_slice(&ax.to_be_vec(params.coord_bytes));
    out.extend_from_slice(&ay.to_be_vec(params.coord_bytes));
    Some(out)
}

fn hex_u384(hex_str: &str) -> U384 {
    let bytes = hex::decode(hex_str).expect("valid static curve constant hex");
    U384::from_be_slice(&bytes)
}

fn p256_params() -> CurveParams {
    CurveParams {
        p: hex_u384("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        b: hex_u384("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
        gx: hex_u384("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
        gy: hex_u384("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        coord_bytes: 32,
    }
}

fn p384_params() -> CurveParams {
    CurveParams {
        p: hex_u384(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        ),
        b: hex_u384(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        ),
        gx: hex_u384(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        ),
        gy: hex_u384(
            "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
        ),
        coord_bytes: 48,
    }
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[],
    }
}

fn is_deprecated_or_weak_curve_oid(oid: &str) -> bool {
    matches!(
        oid,
        "1.2.840.10045.3.1.1" // prime192v1 / P-192
            | "1.2.840.10045.3.1.2" // prime192v2
            | "1.2.840.10045.3.1.3" // prime192v3
            | "1.2.840.10045.3.1.4" // prime239v1 (non-NIST)
            | "1.3.132.0.8" // secp160r1
            | "1.3.132.0.30" // secp160r2
            | "1.3.132.0.31" // secp192k1
            | "1.3.132.0.32" // secp224k1
            | "1.3.132.0.6" // secp112r1
            | "1.3.132.0.7" // secp112r2
            | "1.3.132.0.28" // secp128r1
            | "1.3.132.0.29" // secp128r2
    )
}

fn audit_ed25519_key(raw: &[u8], findings: &mut Vec<Finding>) {
    // Low-order torsion points on Curve25519/Ed25519 in compressed 32-byte LE format.
    const SMALL_ORDER_ED25519: &[[u8; 32]] = &[
        [0u8; 32],
        [
            0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        [
            0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0x80,
        ],
        [
            0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0x80,
        ],
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ],
    ];
    if raw.len() != 32 || SMALL_ORDER_ED25519.iter().any(|bad| bad.as_slice() == raw) {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            "Ed25519 public key has invalid length or represents a low-order torsion point.".into(),
            "Reissue with a valid prime-order Ed25519 public key.",
            "Low-order or malformed Ed25519 keys fail cofactor validation and accept forged signatures.",
        ));
    }
}

fn audit_p521_public_key(raw_point: &[u8], findings: &mut Vec<Finding>) {
    const P521_COORD_BYTES: usize = 66;
    if raw_point.len() != 1 + 2 * P521_COORD_BYTES || raw_point[0] != 0x04 {
        if raw_point.is_empty() || (raw_point[0] != 0x02 && raw_point[0] != 0x03) {
            findings.push(crypto_finding(
                "critical",
                "invalid_ec_public_key",
                "P-521 EC public key point encoding is malformed.".into(),
                "Reissue with a valid SEC1 uncompressed P-521 point.",
                "Malformed P-521 EC SubjectPublicKeyInfo violates RFC 5480 / SEC1 point validation.",
            ));
        }
        return;
    }
    let p_p521 = BigNat::from_be_slice(
        &hex::decode("01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
            .expect("valid P-521 prime"),
    );
    let b_p521 = BigNat::from_be_slice(
        &hex::decode("0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00")
            .expect("valid P-521 b"),
    );
    let x = BigNat::from_be_slice(&raw_point[1..1 + P521_COORD_BYTES]);
    let y = BigNat::from_be_slice(&raw_point[1 + P521_COORD_BYTES..]);
    if x.cmp(&p_p521) != std::cmp::Ordering::Less
        || y.cmp(&p_p521) != std::cmp::Ordering::Less
        || (x.is_zero() && y.is_zero())
    {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            "P-521 EC public key coordinates are out of field range or represent the point at infinity.".into(),
            "Reissue the certificate with a valid P-521 keypair.",
            "Out-of-range or identity EC points violate NIST SP 800-56A public-key validation.",
        ));
        return;
    }
    // Check y^2 == x^3 - 3x + b (mod p)
    let lhs = y.mul(&y).rem(&p_p521);
    let x2 = x.mul(&x).rem(&p_p521);
    let x3 = x2.mul(&x).rem(&p_p521);
    let three_x = x.mul(&BigNat::from_u64(3)).rem(&p_p521);
    let rhs = x3
        .add(&p_p521)
        .sub(&three_x)
        .add(&b_p521)
        .rem(&p_p521);
    if lhs != rhs {
        findings.push(crypto_finding(
            "critical",
            "invalid_ec_public_key",
            "EC public key point does not lie on curve P-521 (invalid-curve point).".into(),
            "Revoke and reissue immediately with a validated P-521 keypair.",
            "Invalid-curve EC points violate NIST SP 800-56A / RFC 5480.",
        ));
    }
}

/// Pure-Rust Nemec et al. (ACM CCS 2017) ROCA (`CVE-2017-15361`) primorial subgroup check.
/// For ROCA RSA moduli N = p * q where p, q = k*M + 65537^a (mod M), N mod r_i belongs to <65537> mod r_i
/// for all primes r_i | M. Testing the 38 odd primorial primes <= 167 yields < 5e-14 false-positive rate.
pub fn matches_roca_fingerprint(mod_bytes: &[u8]) -> bool {
    const ROCA_PRIMES: [u16; 38] = [
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167,
    ];
    static TABLES: OnceLock<Vec<(u16, [bool; 167])>> = OnceLock::new();
    let tables = TABLES.get_or_init(|| {
        // Order most-filtering primes first (`11`, `13`, `17` reject fast on random keys).
        let mut ordered = ROCA_PRIMES.to_vec();
        ordered.sort_by_key(|&p| std::cmp::Reverse(p));
        ordered
            .into_iter()
            .filter_map(|p| {
                let g = (65537u32 % u32::from(p)) as u16;
                if g == 0 {
                    return None;
                }
                let mut allowed = [false; 167];
                let mut cur = 1u16 % p;
                for _ in 0..p {
                    if allowed[cur as usize] {
                        break;
                    }
                    allowed[cur as usize] = true;
                    cur = ((u32::from(cur) * u32::from(g)) % u32::from(p)) as u16;
                }
                Some((p, allowed))
            })
            .collect()
    });

    // Reject even moduli immediately.
    if mod_bytes.last().copied().unwrap_or(0) & 1 == 0 {
        return false;
    }
    for (p, allowed) in tables {
        let p_u64 = u64::from(*p);
        let mut rem = 0u64;
        for &byte in mod_bytes {
            rem = ((rem << 8) | u64::from(byte)) % p_u64;
        }
        if !allowed[rem as usize] {
            return false;
        }
    }
    true
}

/// Detect RSA moduli whose prime factors `p` and `q` lie dangerously close to `sqrt(N)` (`<= 8` Fermat steps).
fn is_fermat_close_prime_modulus(mod_bytes: &[u8]) -> bool {
    if mod_bytes.last().copied().unwrap_or(0) & 1 == 0 {
        return false;
    }
    let n = BigNat::from_be_slice(mod_bytes);
    let root = n.isqrt_fast();
    let root_sq = root.mul(&root);
    if root_sq == n {
        return true;
    }
    // Advance iteratively: (a+1)^2 - N = (a^2 - N) + 2a + 1 using cheap additions only.
    let one = BigNat::from_u64(1);
    let mut a = root.add(&one);
    let mut diff = root_sq.add(&root).add(&root).add(&one).sub(&n);
    for _ in 0..8 {
        if diff.is_perfect_square_fast() {
            return true;
        }
        diff = diff.add(&a).add(&a).add(&one);
        a = a.add(&one);
    }
    false
}

/// Find all RSA moduli (stripped big-endian bytes) sharing a prime factor `gcd(N_i, N_j) > 1`
/// across distinct moduli in the inventory using Bernstein's product-tree / remainder-tree batch GCD.
fn find_shared_rsa_prime_moduli_with_progress<'a, F: FnMut(&str, usize, usize)>(
    moduli: impl Iterator<Item = &'a Vec<u8>>,
    progress_cb: &mut F,
) -> HashSet<Vec<u8>> {
    let entries: Vec<(Vec<u8>, BigNat)> = moduli
        .map(|bytes| (bytes.clone(), BigNat::from_be_slice(bytes)))
        .filter(|(_, bn)| !bn.is_zero() && !bn.is_one() && bn.is_odd())
        .collect();
    if entries.len() < 2 {
        return HashSet::new();
    }
    // On edge WASM Workers (10 ms free-tier CPU cap), large multi-hundred-key product trees exceed
    // the edge CPU budget; native CLI, `serve`, and `mcp` run batch GCD across full inventories.
    if cfg!(target_arch = "wasm32") && entries.len() > 24 {
        return HashSet::new();
    }
    let mut vulnerable = HashSet::new();
    let chunks: Vec<&[(Vec<u8>, BigNat)]> = entries.chunks(256).collect();
    let total_chunks = chunks.len().max(1);
    for (chunk_idx, chunk) in chunks.into_iter().enumerate() {
        if chunk.len() < 2 {
            continue;
        }
        let nums: Vec<BigNat> = chunk.iter().map(|(_, bn)| bn.clone()).collect();
        let remainders = batch_gcd_remainders_with_progress(&nums, |done, total| {
            progress_cb(
                "Batch GCD",
                chunk_idx * total + done,
                total_chunks * total,
            );
        });
        for ((orig_bytes, n), rem) in chunk.iter().zip(remainders.into_iter()) {
            let quot = rem.div_rem(n).0;
            let g = quot.gcd(n);
            if !g.is_one() && g != *n {
                vulnerable.insert(orig_bytes.clone());
            }
        }
    }
    vulnerable
}

fn batch_gcd_remainders_with_progress<F: FnMut(usize, usize)>(
    nums: &[BigNat],
    mut progress_cb: F,
) -> Vec<BigNat> {
    let mut tree: Vec<Vec<BigNat>> = vec![nums.to_vec()];
    let expected_levels = (nums.len().next_power_of_two().trailing_zeros() as usize).max(1);
    let total_steps = expected_levels * 2;
    let mut step = 0usize;
    while tree.last().unwrap().len() > 1 {
        let prev = tree.last().unwrap();
        let mut next = Vec::with_capacity(prev.len().div_ceil(2));
        for pair in prev.chunks(2) {
            if pair.len() == 2 {
                next.push(pair[0].mul(&pair[1]));
            } else {
                next.push(pair[0].clone());
            }
        }
        tree.push(next);
        step += 1;
        progress_cb(step.min(total_steps), total_steps);
    }
    let mut rems = tree.pop().unwrap();
    for level in tree.into_iter().rev() {
        let mut next_rems = Vec::with_capacity(level.len());
        for (idx, item) in level.iter().enumerate() {
            let parent_rem = &rems[idx / 2];
            let sq = item.mul(item);
            next_rems.push(parent_rem.rem(&sq));
        }
        rems = next_rems;
        step += 1;
        progress_cb(step.min(total_steps), total_steps);
    }
    progress_cb(total_steps, total_steps);
    rems
}

/// Arbitrary-width unsigned integer helper (`u32` limbs, little-endian).
#[derive(Clone, Debug, PartialEq, Eq)]
struct BigNat {
    limbs: Vec<u32>,
}

impl BigNat {
    fn from_u64(v: u64) -> Self {
        let mut limbs = Vec::new();
        let lo = v as u32;
        let hi = (v >> 32) as u32;
        if hi != 0 {
            limbs.push(lo);
            limbs.push(hi);
        } else if lo != 0 {
            limbs.push(lo);
        }
        Self { limbs }
    }

    fn from_be_slice(bytes: &[u8]) -> Self {
        let trimmed = trim_leading_zeros(bytes);
        if trimmed.is_empty() {
            return Self { limbs: Vec::new() };
        }
        let mut limbs = Vec::with_capacity(trimmed.len().div_ceil(4));
        let mut i = trimmed.len();
        while i > 0 {
            let start = i.saturating_sub(4);
            let mut val = 0u32;
            for &b in &trimmed[start..i] {
                val = (val << 8) | u32::from(b);
            }
            limbs.push(val);
            i = start;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn trim(&mut self) {
        while matches!(self.limbs.last(), Some(0)) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn is_one(&self) -> bool {
        self.limbs.len() == 1 && self.limbs[0] == 1
    }

    fn is_odd(&self) -> bool {
        !self.limbs.is_empty() && (self.limbs[0] & 1) == 1
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
            None => 0,
        }
    }

    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i].cmp(&other.limbs[i]);
            }
        }
        std::cmp::Ordering::Equal
    }

    fn add(&self, other: &Self) -> Self {
        let max_len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(max_len + 1);
        let mut carry = 0u64;
        for i in 0..max_len {
            let a = u64::from(*self.limbs.get(i).unwrap_or(&0));
            let b = u64::from(*other.limbs.get(i).unwrap_or(&0));
            let sum = a + b + carry;
            out.push(sum as u32);
            carry = sum >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn sub(&self, other: &Self) -> Self {
        debug_assert!(self.cmp(other) != std::cmp::Ordering::Less);
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = i64::from(self.limbs[i]);
            let b = i64::from(*other.limbs.get(i).unwrap_or(&0));
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn from_limbs(slice: &[u32]) -> Self {
        let mut out = Self {
            limbs: slice.to_vec(),
        };
        out.trim();
        out
    }

    fn mul_schoolbook(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self { limbs: Vec::new() };
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = u64::from(a) * u64::from(b) + u64::from(out[i + j]) + carry;
                out[i + j] = prod as u32;
                carry = prod >> 32;
            }
            out[i + other.limbs.len()] = carry as u32;
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self { limbs: Vec::new() };
        }
        if self.limbs.len().min(other.limbs.len()) <= 32 {
            return self.mul_schoolbook(other);
        }
        let m = self.limbs.len().max(other.limbs.len()).div_ceil(2);
        let a_split = m.min(self.limbs.len());
        let b_split = m.min(other.limbs.len());
        let a0 = Self::from_limbs(&self.limbs[..a_split]);
        let a1 = Self::from_limbs(&self.limbs[a_split..]);
        let b0 = Self::from_limbs(&other.limbs[..b_split]);
        let b1 = Self::from_limbs(&other.limbs[b_split..]);

        let z0 = a0.mul(&b0);
        let z2 = a1.mul(&b1);
        let z1 = a0.add(&a1).mul(&b0.add(&b1)).sub(&z0).sub(&z2);

        let mut out = vec![0u32; self.limbs.len() + other.limbs.len() + 2];
        out[..z0.limbs.len()].copy_from_slice(&z0.limbs);
        for (src, shift) in [(&z1.limbs, m), (&z2.limbs, 2 * m)] {
            let mut carry = 0u64;
            for (i, &limb) in src.iter().enumerate() {
                let sum = u64::from(out[shift + i]) + u64::from(limb) + carry;
                out[shift + i] = sum as u32;
                carry = sum >> 32;
            }
            let mut pos = shift + src.len();
            while carry != 0 {
                let sum = u64::from(out[pos]) + carry;
                out[pos] = sum as u32;
                carry = sum >> 32;
                pos += 1;
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn shl1_add_bit(&mut self, bit: bool) {
        let mut carry = u32::from(bit);
        for limb in &mut self.limbs {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 {
            self.limbs.push(carry);
        }
        self.trim();
    }

    fn shl_bits(&self, bits: usize) -> Self {
        if self.is_zero() || bits == 0 {
            return self.clone();
        }
        let word_shift = bits / 32;
        let bit_shift = bits % 32;
        let mut limbs = vec![0u32; word_shift + self.limbs.len() + usize::from(bit_shift > 0)];
        if bit_shift == 0 {
            limbs[word_shift..word_shift + self.limbs.len()].copy_from_slice(&self.limbs);
        } else {
            let mut carry = 0u32;
            for (i, &limb) in self.limbs.iter().enumerate() {
                limbs[word_shift + i] = (limb << bit_shift) | carry;
                carry = limb >> (32 - bit_shift);
            }
            limbs[word_shift + self.limbs.len()] = carry;
        }
        let mut out = Self { limbs };
        out.trim();
        out
    }

    fn div_rem(&self, divisor: &Self) -> (Self, Self) {
        if divisor.is_zero() {
            return (Self { limbs: Vec::new() }, Self { limbs: Vec::new() });
        }
        if self.cmp(divisor) == std::cmp::Ordering::Less {
            return (Self { limbs: Vec::new() }, self.clone());
        }
        if divisor.limbs.len() == 1 {
            let d = u64::from(divisor.limbs[0]);
            let mut q_limbs = vec![0u32; self.limbs.len()];
            let mut rem = 0u64;
            for i in (0..self.limbs.len()).rev() {
                let cur = (rem << 32) | u64::from(self.limbs[i]);
                q_limbs[i] = (cur / d) as u32;
                rem = cur % d;
            }
            let mut q = Self { limbs: q_limbs };
            q.trim();
            return (q, Self::from_u64(rem));
        }

        // Knuth Algorithm D (base 2^32) for O(m*n) multi-limb division.
        let m = self.limbs.len();
        let n = divisor.limbs.len();
        let shift = divisor.limbs[n - 1].leading_zeros() as usize;
        let mut un = self.shl_bits(shift);
        un.limbs.resize(m + 1, 0);
        let vn = divisor.shl_bits(shift);

        let b = 1u128 << 32;
        let vn1 = u128::from(vn.limbs[n - 1]);
        let vn2 = u128::from(vn.limbs[n - 2]);
        let mut q_limbs = vec![0u32; m - n + 1];

        for j in (0..=m - n).rev() {
            let u2 = u128::from(un.limbs[j + n]);
            let u1 = u128::from(un.limbs[j + n - 1]);
            let u0 = u128::from(un.limbs[j + n - 2]);
            let num = (u2 << 32) | u1;
            let mut qhat = num / vn1;
            let mut rhat = num % vn1;
            while qhat >= b || qhat * vn2 > (rhat << 32) | u0 {
                qhat -= 1;
                rhat += vn1;
                if rhat >= b && qhat < b {
                    break;
                }
            }

            let qh = qhat as u64;
            let mut borrow: i128 = 0;
            for i in 0..n {
                let prod = u128::from(qh) * u128::from(vn.limbs[i]);
                let lo = (prod & 0xffff_ffff) as i128;
                let hi = (prod >> 32) as i128;
                let sub = i128::from(un.limbs[j + i]) - lo - borrow;
                un.limbs[j + i] = sub.rem_euclid(1 << 32) as u32;
                borrow = hi - sub.div_euclid(1 << 32);
            }
            let sub_top = i128::from(un.limbs[j + n]) - borrow;
            un.limbs[j + n] = sub_top as u32;
            if sub_top < 0 {
                qhat -= 1;
                let mut carry = 0u64;
                for i in 0..n {
                    let sum = u64::from(un.limbs[j + i]) + u64::from(vn.limbs[i]) + carry;
                    un.limbs[j + i] = sum as u32;
                    carry = sum >> 32;
                }
                un.limbs[j + n] = un.limbs[j + n].wrapping_add(carry as u32);
            }
            q_limbs[j] = qhat as u32;
        }

        let mut q = Self { limbs: q_limbs };
        q.trim();
        un.trim();
        un.shr(shift);
        (q, un)
    }

    fn rem(&self, divisor: &Self) -> Self {
        self.div_rem(divisor).1
    }

    fn mod64(&self, m: u64) -> u64 {
        let mut rem = 0u128;
        let m128 = u128::from(m);
        for &limb in self.limbs.iter().rev() {
            rem = ((rem << 32) | u128::from(limb)) % m128;
        }
        rem as u64
    }

    fn trailing_zeros(&self) -> usize {
        for (i, &limb) in self.limbs.iter().enumerate() {
            if limb != 0 {
                return i * 32 + limb.trailing_zeros() as usize;
            }
        }
        0
    }

    fn shr(&mut self, bits: usize) {
        if bits == 0 || self.is_zero() {
            return;
        }
        let word_shift = bits / 32;
        let bit_shift = bits % 32;
        if word_shift >= self.limbs.len() {
            self.limbs.clear();
            return;
        }
        if word_shift > 0 {
            self.limbs.drain(0..word_shift);
        }
        if bit_shift > 0 {
            let mut carry = 0u32;
            for limb in self.limbs.iter_mut().rev() {
                let next_carry = *limb << (32 - bit_shift);
                *limb = (*limb >> bit_shift) | carry;
                carry = next_carry;
            }
        }
        self.trim();
    }

    fn gcd(&self, other: &Self) -> Self {
        let mut a = self.clone();
        let mut b = other.clone();
        if a.is_zero() {
            return b;
        }
        if b.is_zero() {
            return a;
        }
        let shift = a.trailing_zeros().min(b.trailing_zeros());
        a.shr(a.trailing_zeros());
        loop {
            b.shr(b.trailing_zeros());
            if a.cmp(&b) == std::cmp::Ordering::Greater {
                std::mem::swap(&mut a, &mut b);
            }
            b = b.sub(&a);
            if b.is_zero() {
                break;
            }
        }
        for _ in 0..shift {
            a.shl1_add_bit(false);
        }
        a
    }

    /// Fast Newton-Raphson integer square root: `floor(sqrt(self))`.
    fn isqrt_fast(&self) -> Self {
        if self.is_zero() {
            return Self::from_u64(0);
        }
        let bits = self.bit_len();
        let u64_isqrt = |n: u64| -> u64 {
            if n < 2 {
                return n;
            }
            let mut x = 1u64 << (64 - n.leading_zeros()).div_ceil(2);
            loop {
                let next = (x + n / x) >> 1;
                if next >= x {
                    return x;
                }
                x = next;
            }
        };
        if bits <= 64 {
            let mut v = u64::from(self.limbs[0]);
            if self.limbs.len() > 1 {
                v |= u64::from(self.limbs[1]) << 32;
            }
            return Self::from_u64(u64_isqrt(v));
        }

        // Shift right by an even number of bits so the top fits in u64, giving >= 31 exact bits.
        let s = bits.saturating_sub(64).div_ceil(2);
        let mut top = self.clone();
        top.shr(2 * s);
        let mut top_u64 = u64::from(*top.limbs.first().unwrap_or(&0));
        if top.limbs.len() > 1 {
            top_u64 |= u64::from(top.limbs[1]) << 32;
        }
        // Strict upper bound >= floor(sqrt(self)) ensures monotonic downward convergence.
        let mut x = Self::from_u64(u64_isqrt(top_u64) + 1).shl_bits(s);
        loop {
            let (q, _) = self.div_rem(&x);
            let mut next = x.add(&q);
            next.shr(1);
            if next.cmp(&x) != std::cmp::Ordering::Less {
                return x;
            }
            x = next;
        }
    }

    fn is_perfect_square_fast(&self) -> bool {
        if self.is_zero() {
            return true;
        }
        let r64 = self.mod64(64);
        if !matches!(r64, 0 | 1 | 4 | 9 | 16 | 17 | 25 | 33 | 36 | 41 | 49 | 57) {
            return false;
        }
        // Combined small-prime quadratic-residue filter (~99.9% instant rejection in O(limbs)).
        let r9 = self.mod64(9);
        if !matches!(r9, 0 | 1 | 4 | 7) {
            return false;
        }
        let r5 = self.mod64(5);
        if !matches!(r5, 0 | 1 | 4) {
            return false;
        }
        let r7 = self.mod64(7);
        if !matches!(r7, 0 | 1 | 2 | 4) {
            return false;
        }
        let r11 = self.mod64(11);
        if !matches!(r11, 0 | 1 | 3 | 4 | 5 | 9) {
            return false;
        }
        let r13 = self.mod64(13);
        if !matches!(r13, 0 | 1 | 3 | 4 | 9 | 10 | 12) {
            return false;
        }
        let s = self.isqrt_fast();
        s.mul(&s) == *self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bignat_div_rem_matches_invariant_across_edge_cases() {
        let cases: Vec<(Vec<u32>, Vec<u32>)> = vec![
            (vec![0], vec![1]),
            (vec![12345], vec![67]),
            (vec![0xffff_ffff, 0xffff_ffff], vec![0xffff_ffff]),
            // Trigger qhat == B / add-back edge cases in Knuth Algorithm D
            (vec![1, 0, 0xffff_ffff], vec![2, 0xffff_ffff]),
            (vec![0, 0, 0x8000_0000], vec![0xffff_ffff, 0x7fff_ffff]),
            (vec![0xdead_beef, 0xcafe_babe, 0x1234_5678, 0x9abc_def0], vec![0x1111_2222, 0x3333_4444]),
            (vec![1, 2, 3, 4, 5, 6, 7], vec![8, 9, 10]),
            (vec![0xffff_ffff; 16], vec![0xffff_fffe, 0xffff_ffff, 0x0000_0001]),
        ];
        for (a_limbs, b_limbs) in cases {
            let mut a = BigNat { limbs: a_limbs };
            a.trim();
            let mut b = BigNat { limbs: b_limbs };
            b.trim();
            let (q, r) = a.div_rem(&b);
            assert_eq!(r.cmp(&b), std::cmp::Ordering::Less, "remainder must be < divisor");
            assert_eq!(q.mul(&b).add(&r), a, "q*b + r must equal a");
        }
    }

    #[test]
    fn bignat_isqrt_fast_exact_across_small_and_large_inputs() {
        for n in 0u64..=1000 {
            let bn = BigNat::from_u64(n);
            let s = bn.isqrt_fast();
            let s_sq = s.mul(&s);
            let s1 = s.add(&BigNat::from_u64(1));
            assert!(s_sq.cmp(&bn) != std::cmp::Ordering::Greater, "s^2 <= {n}");
            assert!(s1.mul(&s1).cmp(&bn) == std::cmp::Ordering::Greater, "(s+1)^2 > {n}");
        }
        // Large 1024-bit and 2048-bit square & near-square checks
        let big = BigNat { limbs: vec![0xdead_beef; 32] };
        let sq = big.mul(&big);
        assert_eq!(sq.isqrt_fast(), big);
        let sq_minus_1 = sq.sub(&BigNat::from_u64(1));
        assert_eq!(sq_minus_1.isqrt_fast(), big.sub(&BigNat::from_u64(1)));
        let sq_plus_1 = sq.add(&BigNat::from_u64(1));
        assert_eq!(sq_plus_1.isqrt_fast(), big);
    }

    #[test]
    fn bignat_karatsuba_mul_matches_schoolbook() {
        for (la, lb) in [(33, 33), (35, 90), (96, 40), (128, 128)] {
            let a = BigNat {
                limbs: (0..la).map(|i| (i as u32).wrapping_mul(0x9e37_79b9) ^ 0xdead_beef).collect(),
            };
            let b = BigNat {
                limbs: (0..lb).map(|i| (i as u32).wrapping_mul(0x85eb_ca6b) ^ 0xcafe_babe).collect(),
            };
            assert_eq!(a.mul(&b), a.mul_schoolbook(&b), "mismatch for {la}x{lb}");
        }
    }
}
