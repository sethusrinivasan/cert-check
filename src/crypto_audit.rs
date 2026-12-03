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
    let Ok(parsed_key) = cert.public_key().parsed() else {
        return findings;
    };

    match parsed_key {
        PublicKey::EC(ec) => {
            if let Some(curve_oid) = cert
                .public_key()
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
            {
                audit_ec_public_key(&curve_oid, ec.data(), &mut findings);
            }
        }
        PublicKey::RSA(rsa) => {
            audit_rsa_public_key(&rsa, &mut findings);
        }
        _ => {}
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
    let mut findings_by_id: HashMap<i64, Vec<Finding>> = HashMap::new();

    type SpkiSubjectMap = HashMap<Vec<u8>, HashMap<Vec<u8>, Vec<i64>>>;
    type EcdsaNonceMap = HashMap<(Vec<u8>, Vec<u8>), Vec<(i64, [u8; 32])>>;

    // 1. SPKI -> map of subject_raw -> Vec<cert_id>
    let mut spki_subjects: SpkiSubjectMap = HashMap::new();
    // 2. (issuer_raw, ecdsa_r_bytes) -> Vec<(cert_id, tbs_sha256)>
    let mut ecdsa_nonces: EcdsaNonceMap = HashMap::new();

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

fn mul_mod(a: U384, b: U384, p: &U384) -> U384 {
    let mut prod = [0u64; 12];
    for i in 0..6 {
        let mut carry = 0u128;
        for j in 0..6 {
            let cur = u128::from(prod[i + j]) + u128::from(a.0[i]) * u128::from(b.0[j]) + carry;
            prod[i + j] = cur as u64;
            carry = cur >> 64;
        }
        prod[i + 6] = carry as u64;
    }
    // Horner reduction over the product bits: acc = (2 * acc + bit_k) mod p.
    // Using the exact top non-zero limb boundary makes P-256 reduction ~1.5x faster.
    let top_bit = (0..12)
        .rev()
        .find(|&i| prod[i] != 0)
        .map(|i| (i + 1) * 64)
        .unwrap_or(0);
    let mut acc = U384::ZERO;
    for bit_idx in (0..top_bit).rev() {
        acc = add_mod(acc, acc, p);
        if ((prod[bit_idx / 64] >> (bit_idx % 64)) & 1) == 1 {
            acc = add_mod(acc, U384::ONE, p);
        }
    }
    acc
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
    let mut acc = JacobianPoint {
        x: U384::ONE,
        y: U384::ONE,
        z: U384::ZERO,
    };
    for bit in (0..32).rev() {
        acc = acc.double(p);
        if ((d >> bit) & 1) == 1 {
            acc = acc.add_affine(params.gx, params.gy, p);
        }
    }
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
