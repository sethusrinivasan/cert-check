//! Cryptographic key-weakness and inventory-wide anomaly checks inspired by
//! `paranoid_crypto` and post-mortem analysis of `CVE-2026-111943` (eMudhra/emSign).
//!
//! Organized by domain:
//! - [`ec`]: NIST P-256 / P-384 small-scalar & invalid-curve checks, P-521, and Ed25519
//! - [`rsa`]: ROCA, Fermat close-prime, small-factor, exponent, and cross-inventory batch GCD
//! - [`bignat`]: Pure-Rust arbitrary-precision integer arithmetic

mod bignat;
mod ec;
mod ec_field;
mod rsa;

use der_parser::der::parse_der_sequence;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use x509_parser::{prelude::*, public_key::PublicKey};

use crate::model::Finding;

pub use ec::{
    scalar_mult_base_uncompressed, sweep_compact_ec_targets_range, sweep_ec_small_scalars_range,
    sweep_ec_small_scalars_range_with_progress, CompactEcTarget, ScalarSweepResult,
};
pub use rsa::matches_roca_fingerprint;

/// Run per-certificate cryptographic weakness checks on a parsed X.509 certificate.
pub fn audit_certificate_key(cert: &X509Certificate<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let spki = cert.public_key();
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    let Ok(parsed_key) = spki.parsed() else {
        if alg_oid == "1.3.101.112" {
            ec::audit_ed25519_key(spki.subject_public_key.data.as_ref(), &mut findings);
        }
        return findings;
    };

    match parsed_key {
        PublicKey::EC(ec_key) => {
            if let Some(params) = spki.algorithm.parameters.as_ref() {
                match params.as_oid() {
                    Ok(curve_oid) => {
                        let oid_str = curve_oid.to_id_string();
                        if ec::is_deprecated_or_weak_curve_oid(&oid_str) {
                            findings.push(crypto_finding(
                                "high",
                                "nonstandard_ec_curve",
                                format!(
                                    "Elliptic-curve certificate uses a weak or non-standard named curve ({oid_str})."
                                ),
                                "Reissue with NIST P-256, P-384, or Ed25519.",
                                "Deprecated or undersized curves violate RFC 5480 / NIST SP 800-57 / CA/B Forum profiles.",
                            ));
                        } else {
                            ec::audit_ec_public_key(&oid_str, ec_key.data(), &mut findings);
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
        PublicKey::RSA(rsa_key) => {
            rsa::audit_rsa_public_key(&rsa_key, &mut findings);
        }
        _ => {
            if alg_oid == "1.3.101.112" {
                ec::audit_ed25519_key(spki.subject_public_key.data.as_ref(), &mut findings);
            }
        }
    }

    findings
}

/// Evaluate inventory-wide cryptographic anomalies across multiple certificates:
/// 1. Cross-inventory RSA shared-prime batch GCD (`gcd(N_i, N_j) > 1`).
/// 2. Same SPKI reused across distinct Subject DNs.
/// 3. Repeated ECDSA signature `r` coordinate across distinct certificates from the same issuer.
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

    let mut spki_subjects: SpkiSubjectMap = HashMap::new();
    let mut ecdsa_nonces: EcdsaNonceMap = HashMap::new();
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

        if let Ok(PublicKey::RSA(rsa_key)) = cert.public_key().parsed() {
            let trimmed = trim_leading_zeros(rsa_key.modulus);
            if trimmed.len() >= 32 {
                rsa_moduli_map.entry(trimmed.to_vec()).or_default().push(*id);
            }
        }

        if is_ecdsa_sig_oid(&cert.signature_algorithm.algorithm.to_id_string()) {
            if let Some(r_bytes) = extract_ecdsa_r(cert.signature_value.data.as_ref()) {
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
            rsa::find_shared_rsa_prime_moduli_with_progress(rsa_moduli_map.keys(), &mut progress_cb)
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
    let trimmed = trim_leading_zeros(r);
    Some(if trimmed.is_empty() {
        vec![0]
    } else {
        trimmed.to_vec()
    })
}

pub(super) fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[],
    }
}

pub(super) fn crypto_finding(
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
