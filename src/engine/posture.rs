//! Core per-certificate posture checks shared by CLI, Web, MCP, and WASM scans.

use ::time::{Duration, OffsetDateTime};
use x509_parser::prelude::*;

use crate::{
    chain::Blocklist,
    crypto_audit::audit_certificate_key,
    model::Finding,
    x509::{
        extract_certificate_facts, is_known_critical_extension_oid, is_weak_signature_algorithm,
        rule_metadata,
    },
};

/// Inspect a single DER certificate at `now` against built-in posture rules,
/// blocklists, and `crypto_audit` checks.
pub fn inspect_certificate_at(
    der: &[u8],
    blocklist: &Blocklist,
    min_rsa_bits: u32,
    allow_revocation_unknown: bool,
    now: OffsetDateTime,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let (rem, cert) = match parse_x509_certificate(der) {
        Ok(value) => value,
        Err(error) => {
            findings.push(builtin_finding(
                "critical",
                "parse_error",
                format!("Certificate could not be parsed: {error}"),
                "Replace the malformed certificate and verify the source bundle.",
            ));
            return findings;
        }
    };
    if !rem.is_empty() {
        findings.push(builtin_finding(
            "critical",
            "parse_error",
            format!(
                "Certificate DER encoding contains {} trailing unparsed byte(s).",
                rem.len()
            ),
            "Replace the malformed certificate and ensure strict DER encoding.",
        ));
        return findings;
    }

    let facts = extract_certificate_facts(der, &cert);

    if blocklist.matches(&facts.fingerprint_sha256, &facts.spki_fingerprint_sha256) {
        findings.push(builtin_finding(
            "critical",
            "blocked_certificate",
            "Certificate or its public key (SPKI) is present in the configured distrust blocklist."
                .into(),
            "Remove it from trust stores and replace dependent leaf/intermediate certificates.",
        ));
    }

    if facts.not_before_ts > now.unix_timestamp() {
        findings.push(builtin_finding(
            "high",
            "not_yet_valid",
            "Certificate validity begins in the future.".into(),
            "Correct system time or deploy the certificate only after its validity window begins.",
        ));
    }

    if facts.not_after_ts <= now.unix_timestamp() {
        findings.push(builtin_finding(
            "critical",
            "expired",
            "Certificate has expired.".into(),
            "Replace the certificate immediately and update every dependent endpoint or trust store.",
        ));
    } else if facts.not_after_ts <= (now + Duration::days(30)).unix_timestamp() {
        findings.push(builtin_finding(
            "high",
            "expires_within_30_days",
            "Certificate expires within 30 days.".into(),
            "Renew and deploy the replacement before the expiry date; verify all chain members.",
        ));
    }

    if is_weak_signature_algorithm(
        &facts.signature_algorithm,
        facts.signature_algorithm_parameters_hex.as_deref(),
    ) {
        findings.push(builtin_finding(
            "critical",
            "weak_signature_algorithm",
            format!(
                "Certificate uses a deprecated signature algorithm ({} / {}).",
                facts.signature_algorithm_name, facts.signature_algorithm
            ),
            "Reissue from a CA using SHA-256 or stronger modern signing algorithms.",
        ));
    }

    if matches!(
        facts.key_algorithm.as_str(),
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10"
    ) && facts.key_size_bits > 0
        && facts.key_size_bits < min_rsa_bits as usize
    {
        findings.push(builtin_finding(
            "high",
            "weak_rsa_key",
            format!(
                "RSA public key is only {} bits (policy minimum: {} bits).",
                facts.key_size_bits, min_rsa_bits
            ),
            "Reissue with an RSA key meeting policy or use a modern elliptic-curve key.",
        ));
    } else if facts.key_algorithm == "1.2.840.10045.2.1"
        && facts.key_size_bits > 0
        && facts.key_size_bits < 224
    {
        findings.push(builtin_finding(
            "high",
            "weak_ec_key",
            format!(
                "Elliptic-curve public key is only {} bits (below 224-bit security minimum).",
                facts.key_size_bits
            ),
            "Reissue with NIST P-256, P-384, or Ed25519.",
        ));
    }

    let malformed_bc = cert.basic_constraints().is_err()
        || cert.extensions().iter().any(|ext| {
            ext.oid.to_id_string() == "2.5.29.19"
                && !matches!(ext.parsed_extension(), ParsedExtension::BasicConstraints(_))
        });
    let malformed_ku = cert.key_usage().is_err()
        || cert.extensions().iter().any(|ext| {
            ext.oid.to_id_string() == "2.5.29.15"
                && !matches!(ext.parsed_extension(), ParsedExtension::KeyUsage(_))
        });
    let ca_has_ku_without_sign = facts.is_ca
        && !facts.key_usage.is_empty()
        && !facts.key_usage.iter().any(|u| u == "key_cert_sign");
    if malformed_bc || malformed_ku || ca_has_ku_without_sign {
        findings.push(builtin_finding(
            "medium",
            "missing_constraints",
            "Certificate Basic Constraints or Key Usage extensions are malformed or omit keyCertSign on a CA.".into(),
            "Review CA/profile configuration and require valid Basic Constraints and Key Usage.",
        ));
    }

    let unknown_critical: Vec<&str> = facts
        .critical_extension_oids
        .iter()
        .map(String::as_str)
        .filter(|oid| !is_known_critical_extension_oid(oid))
        .collect();
    if !unknown_critical.is_empty() {
        findings.push(builtin_finding(
            "high",
            "unrecognized_critical_extension",
            format!(
                "Certificate marks unrecognized extension OID(s) as critical: {}.",
                unknown_critical.join(", ")
            ),
            "Fail closed per RFC 5280 section 4.2 or verify the extension semantics in target relying parties.",
        ));
    }

    findings.extend(audit_certificate_key(&cert));

    if !allow_revocation_unknown {
        findings.push(builtin_finding(
            "medium",
            "revocation_not_verified",
            "Online OCSP/CRL status was not verified by this offline scan.".into(),
            "Run with a network-enabled revocation provider and require fail-closed validation for high-risk deployments.",
        ));
    }

    findings
}

/// Construct a built-in finding enriched with authoritative metadata from `src/x509.rs`.
pub fn builtin_finding(
    severity: &str,
    code: &str,
    message: String,
    remediation: &str,
) -> Finding {
    let (classification_basis, evidence) = rule_metadata(code);
    Finding {
        severity: severity.into(),
        code: code.into(),
        message,
        remediation: remediation.into(),
        classification_basis,
        evidence,
    }
}

/// Map a severity label to a numeric rank (`0` = most severe).
pub fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}
