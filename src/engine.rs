//! Pure-Rust certificate evaluation engine shared across native CLI scans,
//! local Web/MCP servers, and Cloudflare Workers WASM builds.

use ::time::{Duration, OffsetDateTime};
use anyhow::{bail, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

use crate::{
    bundle::parse_bytes,
    chain::{Blocklist, ChainValidator},
    crypto_audit::{
        audit_certificate_key, audit_inventory_anomalies, sweep_compact_ec_targets_range,
        sweep_ec_small_scalars_range, CompactEcTarget,
    },
    model::{
        CertificateInput, CertificatePopulationMetrics, CertificateReport, ChainMetrics,
        ExpiryMetrics, Finding, FindingSummary, Report, ReportMetrics, SeverityCounts,
        SourceProvenance, Status,
    },
    x509::{
        extract_certificate_facts, is_known_critical_extension_oid, is_weak_signature_algorithm,
        is_weak_signature_oid, rule_metadata, ParsedCertificateFacts,
    },
};

/// Options for pure-Rust in-memory certificate scanning (used by MCP, Web UI, and WASM).
#[derive(Debug, Clone)]
pub struct InMemoryScanOptions {
    pub source_label: String,
    pub source_kind: String,
    pub now_unix: i64,
    pub min_rsa_bits: u32,
    pub allow_revocation_unknown: bool,
    pub policy_presets: Vec<String>,
    pub check_timeout_secs: u64,
    pub exhaustive_ec_sweep: bool,
    pub exhaustive_ec_max_scalar: u32,
    pub chain_context_bytes: Option<Vec<u8>>,
}

impl Default for InMemoryScanOptions {
    fn default() -> Self {
        Self {
            source_label: "in-memory".into(),
            source_kind: "api".into(),
            now_unix: 0,
            min_rsa_bits: 2048,
            allow_revocation_unknown: true,
            policy_presets: Vec::new(),
            check_timeout_secs: 60,
            exhaustive_ec_sweep: false,
            exhaustive_ec_max_scalar: 65_535,
            chain_context_bytes: None,
        }
    }
}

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

/// Available built-in policy presets mirroring `checks/*.lua` for Web, MCP, and WASM execution.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyPresetInfo {
    pub id: &'static str,
    pub file: &'static str,
    pub description: &'static str,
}

/// Return metadata for all built-in policy presets.
pub fn available_policy_presets() -> Vec<PolicyPresetInfo> {
    vec![
        PolicyPresetInfo {
            id: "deep-posture",
            file: "checks/deep-posture.lua",
            description: "Algorithm-aware key sizing, non-65537 RSA exponent, CA KeyUsage, leaf SAN, revocation endpoints, and embedded SCT checks.",
        },
        PolicyPresetInfo {
            id: "tls-baseline-2026",
            file: "checks/tls-baseline-2026.lua",
            description: "CA/B Forum 2026 TLS leaf lifetime caps (200d/398d), >= 64-bit serial entropy, leaf CA KeyUsage misuse, wildcard/SAN fan-out, and anyEKU.",
        },
        PolicyPresetInfo {
            id: "ca-hygiene",
            file: "checks/ca-hygiene.lua",
            description: "RFC 5280 critical BasicConstraints, unconstrained intermediate CAs lacking pathLenConstraint/NameConstraints, and multi-purpose CA EKU mixing.",
        },
        PolicyPresetInfo {
            id: "pqc-nsa-advisory",
            file: "checks/pqc-nsa-advisory.lua",
            description: "Flags non-quantum-resistant classical certificates as HIGH per NSA CSA PP-26-4956 / Article 4662430 (CNSA 2.0).",
        },
        PolicyPresetInfo {
            id: "firmware-workload",
            file: "checks/firmware-workload.lua",
            description: "Code-signing / firmware root key thresholds (>= 3072-bit RSA or P-384) and SPIFFE / mTLS workload SVID hygiene.",
        },
        PolicyPresetInfo {
            id: "ca-owner",
            file: "checks/ca-owner.lua",
            description: "Governance reminder requiring explicit CA ownership and trust-store scope.",
        },
    ]
}

/// Evaluate a named built-in policy preset against extracted certificate facts.
pub fn evaluate_policy_preset(preset: &str, facts: &ParsedCertificateFacts) -> Result<Vec<Finding>> {
    match preset {
        "deep-posture" => Ok(eval_deep_posture(facts)),
        "tls-baseline-2026" => Ok(eval_tls_baseline_2026(facts)),
        "ca-hygiene" => Ok(eval_ca_hygiene(facts)),
        "pqc-nsa-advisory" => Ok(eval_pqc_nsa_advisory(facts)),
        "firmware-workload" => Ok(eval_firmware_and_workload(facts)),
        "ca-owner" => Ok(eval_ca_owner(facts)),
        other => bail!("unknown policy preset '{other}'"),
    }
}

fn eval_deep_posture(facts: &ParsedCertificateFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    if is_weak_signature_oid(&facts.signature_algorithm) {
        findings.push(Finding {
            severity: "critical".into(),
            code: "deprecated_signature_algorithm".into(),
            message: format!(
                "Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm ({})",
                facts.signature_algorithm
            ),
            remediation: "Reissue the certificate with SHA-256 or a stronger approved signature algorithm.".into(),
            classification_basis: "Policy rejects MD2, MD4, MD5, and SHA-1 certificate signatures because collision attacks weaken authenticity assurances.".into(),
            evidence: vec![
                "RFC 5280 signatureAlgorithm field".into(),
                "Certificate signature algorithm OID".into(),
            ],
        });
    }

    let alg = facts.key_algorithm.as_str();
    let is_rsa_or_dsa = matches!(
        alg,
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" | "1.2.840.10040.4.1"
    );
    let is_ec = alg == "1.2.840.10045.2.1";
    if is_rsa_or_dsa && facts.key_size_bits > 0 && facts.key_size_bits < 2048 {
        findings.push(Finding {
            severity: "high".into(),
            code: "insufficient_public_key_size".into(),
            message: format!(
                "RSA/DSA public key ({} bits) is below the 2048-bit policy minimum",
                facts.key_size_bits
            ),
            remediation: "Reissue with an RSA >= 2048-bit key or an approved elliptic-curve key (P-256/P-384/Ed25519).".into(),
            classification_basis: "Policy requires at least 2048 bits for RSA and DSA public keys.".into(),
            evidence: vec![
                format!("SPKI algorithm OID {alg}"),
                format!("Measured public key bit length: {}", facts.key_size_bits),
            ],
        });
    } else if is_ec && facts.key_size_bits > 0 && facts.key_size_bits < 256 {
        findings.push(Finding {
            severity: "high".into(),
            code: "insufficient_public_key_size".into(),
            message: format!(
                "Elliptic-curve public key ({} bits) is below the 256-bit policy minimum",
                facts.key_size_bits
            ),
            remediation: "Reissue with P-256 (256-bit), P-384 (384-bit), or Ed25519.".into(),
            classification_basis: "Policy requires at least a 256-bit curve (e.g., NIST P-256) for ECDSA certificates.".into(),
            evidence: vec![
                format!("SPKI algorithm OID {alg}"),
                format!("Measured EC key bit length: {}", facts.key_size_bits),
            ],
        });
    }

    if let Some(exp) = facts.rsa_exponent {
        if exp != 65537 {
            findings.push(Finding {
                severity: "medium".into(),
                code: "nonstandard_rsa_exponent".into(),
                message: format!("RSA public key uses a non-standard exponent ({exp})"),
                remediation: "Review the key-generation profile and reissue if policy requires exponent 65537.".into(),
                classification_basis: "Policy treats RSA exponents other than 65537 as requiring review.".into(),
                evidence: vec![format!("RFC 3279 RSAPublicKey exponent={exp}")],
            });
        }
    }

    if facts.is_ca && facts.key_usage.is_empty() {
        findings.push(Finding {
            severity: "high".into(),
            code: "ca_missing_key_usage".into(),
            message: "CA certificate has no parsed Key Usage values".into(),
            remediation: "Require explicit keyCertSign/CRLSign policy on CA certificates.".into(),
            classification_basis: "RFC 5280 CA usage control requiring explicit Key Usage on CA certificates.".into(),
            evidence: vec!["RFC 5280 section 4.2.1.3 Key Usage extension".into()],
        });
    } else if facts.is_ca && !facts.key_usage.iter().any(|u| u == "key_cert_sign") {
        findings.push(Finding {
            severity: "high".into(),
            code: "ca_cannot_sign_certificates".into(),
            message: "CA certificate does not permit keyCertSign".into(),
            remediation: "Correct the CA Key Usage extension or remove the certificate from the trust hierarchy.".into(),
            classification_basis: "A CA that cannot assert keyCertSign is inconsistent with certificate path-signing use.".into(),
            evidence: vec![
                "RFC 5280 Key Usage extension".into(),
                "Parsed key_usage values".into(),
            ],
        });
    }

    if !facts.is_ca && facts.san_dns_names.is_empty() {
        findings.push(Finding {
            severity: "medium".into(),
            code: "leaf_missing_san".into(),
            message: "Non-CA certificate has no DNS Subject Alternative Name".into(),
            remediation: "Use SAN-based identity and include the intended DNS names in the reissued certificate.".into(),
            classification_basis: "Modern TLS identity validation uses Subject Alternative Name rather than the legacy Common Name.".into(),
            evidence: vec![
                "RFC 5280 Subject Alternative Name extension".into(),
                "Parsed san_dns_names values".into(),
            ],
        });
    }

    if !facts.is_ca
        && facts.authority_info_access.is_empty()
        && facts.crl_distribution_points.is_empty()
    {
        findings.push(Finding {
            severity: "low".into(),
            code: "no_revocation_endpoints".into(),
            message: "Non-CA certificate exposes no AIA or CRL Distribution Point".into(),
            remediation: "Confirm an alternate revocation/status mechanism or reissue with reachable discovery endpoints.".into(),
            classification_basis: "The scanner cannot discover OCSP or CRL status when both standard endpoint extensions are absent.".into(),
            evidence: vec!["RFC 5280 Authority Information Access and CRL Distribution Points extensions".into()],
        });
    }

    if !facts.is_ca && facts.sct_timestamps.is_empty() {
        findings.push(Finding {
            severity: "low".into(),
            code: "no_embedded_sct".into(),
            message: "Leaf certificate has no embedded Signed Certificate Timestamp".into(),
            remediation: "Confirm CT coverage through the deployment and issuance records.".into(),
            classification_basis: "Informational policy; absence of embedded SCT is not proof of missing CT compliance.".into(),
            evidence: vec!["RFC 6962 SignedCertificateTimestampList extension (1.3.6.1.4.1.11129.2.4.2)".into()],
        });
    }

    findings
}

fn eval_tls_baseline_2026(facts: &ParsedCertificateFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    if facts.is_ca {
        return findings;
    }

    let validity_days = (facts.not_after_ts - facts.not_before_ts) as f64 / 86400.0;
    if validity_days > 398.0 {
        findings.push(Finding {
            severity: "high".into(),
            code: "tls_lifetime_exceeds_398d".into(),
            message: format!(
                "Leaf certificate validity spans {:.0} days (exceeds 398-day BR maximum)",
                validity_days
            ),
            remediation: "Reissue with an automated ACME/CLM short-lived TLS profile (<= 200 days).".into(),
            classification_basis: "Long-lived leaf certificates increase compromise windows and fail CA/B Forum TLS Baseline Requirements section 6.3.2.".into(),
            evidence: vec!["CA/B Forum TLS Baseline Requirements, section 6.3.2 (Validity Period)".into()],
        });
    } else if validity_days > 200.0 {
        findings.push(Finding {
            severity: "medium".into(),
            code: "tls_lifetime_exceeds_200d".into(),
            message: format!(
                "Leaf certificate validity spans {:.0} days (exceeds 2026 200-day target)",
                validity_days
            ),
            remediation: "Migrate renewal automation to <= 200-day (or <= 90-day) certificate lifetimes.".into(),
            classification_basis: "CA/B Forum Ballot SC-081v3 reduces maximum TLS leaf validity to 200 days starting March 2026.".into(),
            evidence: vec!["CA/B Forum Ballot SC-081v3 (200-day maximum TLS subscriber lifetime schedule)".into()],
        });
    } else if validity_days > 100.0 {
        findings.push(Finding {
            severity: "low".into(),
            code: "tls_lifetime_exceeds_100d".into(),
            message: format!(
                "Leaf certificate validity spans {:.0} days (exceeds 2027 100-day CA/B Forum SC-081v3 milestone toward 47 days)",
                validity_days
            ),
            remediation: "Prepare ACME/automation pipelines for 100-day (2027) and 47-day (2029) TLS lifetimes.".into(),
            classification_basis: "CA/B Forum Ballot SC-081v3 schedules further reductions to 100 days (2027) and 47 days (2029).".into(),
            evidence: vec!["CA/B Forum Ballot SC-081v3 lifecycle schedule".into()],
        });
    }

    let serial_octets = if facts.serial_number.trim().is_empty() {
        0
    } else {
        facts.serial_number.split(':').count()
    };
    if serial_octets > 0 && serial_octets < 8 {
        findings.push(Finding {
            severity: "medium".into(),
            code: "low_serial_entropy".into(),
            message: format!(
                "Leaf serial number is only {serial_octets} octet(s), below the 64-bit (8-octet) baseline"
            ),
            remediation: "Verify CA serial generation uses >= 64 bits of CSPRNG output to prevent sequential collision/prediction.".into(),
            classification_basis: "Short or sequential serial numbers fail modern public-PKI entropy requirements.".into(),
            evidence: vec!["CA/B Forum TLS Baseline Requirements, section 7.1 (Serial Number >= 64 bits CSPRNG)".into()],
        });
    }

    if facts
        .key_usage
        .iter()
        .any(|u| u == "key_cert_sign" || u == "crl_sign")
    {
        findings.push(Finding {
            severity: "high".into(),
            code: "leaf_with_ca_key_usage".into(),
            message: "Non-CA leaf certificate asserts keyCertSign or cRLSign in Key Usage".into(),
            remediation: "Reissue with subscriber Key Usage bits only (digitalSignature / keyEncipherment).".into(),
            classification_basis: "RFC 5280 section 4.2.1.3 prohibits keyCertSign on end-entity certificates.".into(),
            evidence: vec!["RFC 5280, section 4.2.1.3 (Key Usage)".into()],
        });
    }

    for dns in &facts.san_dns_names {
        let star_count = dns.matches('*').count();
        if dns == "*" || star_count > 1 {
            findings.push(Finding {
                severity: "high".into(),
                code: "malformed_or_broad_wildcard_san".into(),
                message: format!("Certificate contains an overly broad or multi-wildcard DNS SAN: {dns}"),
                remediation: "Replace with specific hostnames or single-label left-most wildcards.".into(),
                classification_basis: "Multi-wildcard or bare-wildcard SANs violate RFC 6125 / CA/B Forum wildcard issuance rules.".into(),
                evidence: vec!["RFC 6125 / CA/B Forum BR section 3.2.2.6 (Wildcard Domain Validation)".into()],
            });
            break;
        }
    }

    if facts.san_dns_names.len() > 50 {
        findings.push(Finding {
            severity: "low".into(),
            code: "large_san_fanout".into(),
            message: format!(
                "Certificate bundles {} DNS SANs on one keypair",
                facts.san_dns_names.len()
            ),
            remediation: "Split unrelated services onto separate certificates to reduce key-compromise blast radius.".into(),
            classification_basis: "Large multi-domain SAN certificates couple availability and revocation blast radius across many services.".into(),
            evidence: vec!["NIST SP 800-57 key isolation guidance".into()],
        });
    }

    for dns in &facts.san_dns_names {
        let lower = dns.to_ascii_lowercase();
        let trimmed = lower.trim_end_matches('.');
        let is_non_public = !trimmed.contains('.')
            || trimmed.ends_with(".local")
            || trimmed.ends_with(".internal")
            || trimmed.ends_with(".corp")
            || trimmed.ends_with(".home.arpa")
            || trimmed.ends_with(".localhost")
            || trimmed.ends_with(".lan");
        if is_non_public {
            findings.push(Finding {
                severity: "high".into(),
                code: "non_public_san_namespace".into(),
                message: format!("Certificate exposes internal or non-public DNS SAN: {dns}"),
                remediation: "Remove internal/reserved hostnames from publicly trusted TLS certificates or segregate to a private CA.".into(),
                classification_basis: "CA/B Forum Baseline Requirements section 7.1.4.2.1 prohibits internal names and reserved TLDs in public TLS certificates.".into(),
                evidence: vec!["CA/B Forum TLS Baseline Requirements, section 7.1.4.2.1 (Internal Names)".into()],
            });
            break;
        }
    }

    for ip_str in &facts.san_ip_addresses {
        if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
            let is_private = match ip {
                std::net::IpAddr::V4(v4) => {
                    v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
                }
                std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
            };
            if is_private {
                findings.push(Finding {
                    severity: "high".into(),
                    code: "non_public_san_namespace".into(),
                    message: format!("Certificate contains private/reserved IP SAN: {ip_str}"),
                    remediation: "Remove RFC 1918 / loopback / link-local IP addresses from subscriber SAN extensions.".into(),
                    classification_basis: "Reserved and private IPs must not appear in publicly trusted TLS certificates.".into(),
                    evidence: vec!["CA/B Forum TLS Baseline Requirements, section 7.1.4.2.1 (Reserved IPs)".into()],
                });
                break;
            }
        }
    }

    if facts
        .extended_key_usage_oids
        .iter()
        .any(|oid| oid == "2.5.29.37.0")
    {
        findings.push(Finding {
            severity: "medium".into(),
            code: "leaf_any_eku".into(),
            message: "Leaf certificate asserts anyExtendedKeyUsage (2.5.29.37.0)".into(),
            remediation: "Restrict leaf Extended Key Usage to explicit purposes such as id-kp-serverAuth.".into(),
            classification_basis: "anyExtendedKeyUsage allows a TLS leaf key to be misused across unrelated PKI contexts.".into(),
            evidence: vec!["RFC 5280, section 4.2.1.12 (Extended Key Usage)".into()],
        });
    }

    findings
}

fn eval_ca_hygiene(facts: &ParsedCertificateFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !facts.is_ca {
        return findings;
    }

    if facts.extension_oids.iter().any(|o| o == "2.5.29.19")
        && !facts
            .critical_extension_oids
            .iter()
            .any(|o| o == "2.5.29.19")
    {
        findings.push(Finding {
            severity: "high".into(),
            code: "ca_basic_constraints_not_critical".into(),
            message: "CA BasicConstraints extension (2.5.29.19) is not marked critical".into(),
            remediation: "Reissue the CA certificate with BasicConstraints marked critical=true.".into(),
            classification_basis: "RFC 5280 section 4.2.1.9 mandates that BasicConstraints be marked critical in all conforming CA certificates.".into(),
            evidence: vec!["RFC 5280, section 4.2.1.9 (Basic Constraints criticality requirement)".into()],
        });
    }

    let has_name_constraints = facts.extension_oids.iter().any(|o| o == "2.5.29.30");
    if !facts.self_issued && facts.path_len_constraint.is_none() && !has_name_constraints {
        findings.push(Finding {
            severity: "medium".into(),
            code: "unconstrained_intermediate_ca".into(),
            message: "Intermediate CA omits both pathLenConstraint and NameConstraints (2.5.29.30)".into(),
            remediation: "Constrain subordinate CAs with pathLenConstraint=0 (when issuing leaves only) and/or NameConstraints.".into(),
            classification_basis: "Unconstrained subordinate CAs increase blast radius if compromised (as highlighted by intermediate CA incidents such as CVE-2026-111943).".into(),
            evidence: vec![
                "RFC 5280, sections 4.2.1.9 (pathLenConstraint) and 4.2.1.10 (Name Constraints)".into(),
                "CA/B Forum TLS Baseline Requirements section 7.1.2.2".into(),
            ],
        });
    }

    let has_server_auth = facts
        .extended_key_usage_oids
        .iter()
        .any(|o| o == "1.3.6.1.5.5.7.3.1");
    let has_code_signing = facts
        .extended_key_usage_oids
        .iter()
        .any(|o| o == "1.3.6.1.5.5.7.3.3");
    let has_email = facts
        .extended_key_usage_oids
        .iter()
        .any(|o| o == "1.3.6.1.5.5.7.3.4");
    if has_server_auth && (has_code_signing || has_email) {
        findings.push(Finding {
            severity: "medium".into(),
            code: "ca_multipurpose_eku".into(),
            message: "CA certificate combines TLS serverAuth with codeSigning or emailProtection EKU".into(),
            remediation: "Separate TLS, code-signing, and S/MIME issuing hierarchies onto dedicated single-purpose CAs.".into(),
            classification_basis: "Modern browser root programs require dedicated single-purpose CA hierarchies to isolate revocation and policy scope.".into(),
            evidence: vec!["Google Chrome Root Program Policy / Mozilla Root Store Policy (Dedicated TLS PKI hierarchies)".into()],
        });
    }

    findings
}

fn eval_pqc_nsa_advisory(facts: &ParsedCertificateFacts) -> Vec<Finding> {
    const PQC_KEY_OIDS: &[&str] = &[
        "2.16.840.1.101.3.4.3.17",
        "2.16.840.1.101.3.4.3.18",
        "2.16.840.1.101.3.4.3.19",
        "2.16.840.1.101.3.4.4.1",
        "2.16.840.1.101.3.4.4.2",
        "2.16.840.1.101.3.4.4.3",
        "1.2.840.113549.1.9.16.3.17",
        "1.3.6.1.5.5.7.6.34",
        "1.3.6.1.5.5.7.6.35",
        "0.4.0.127.0.15.1.1.13.0",
        "0.4.0.127.0.15.1.1.13.1",
        "0.4.0.127.0.15.1.1.14.0",
        "0.4.0.127.0.15.1.1.14.1",
        "2.16.840.1.101.3.4.3.20",
        "2.16.840.1.101.3.4.3.21",
        "2.16.840.1.101.3.4.3.22",
        "2.16.840.1.101.3.4.3.23",
        "2.16.840.1.101.3.4.3.24",
        "2.16.840.1.101.3.4.3.25",
        "2.16.840.1.101.3.4.3.26",
        "2.16.840.1.101.3.4.3.27",
        "2.16.840.1.101.3.4.3.28",
        "2.16.840.1.101.3.4.3.29",
        "2.16.840.1.101.3.4.3.30",
        "2.16.840.1.101.3.4.3.31",
    ];
    const PQC_SIG_OIDS: &[&str] = &[
        "2.16.840.1.101.3.4.3.17",
        "2.16.840.1.101.3.4.3.18",
        "2.16.840.1.101.3.4.3.19",
        "2.16.840.1.101.3.4.3.32",
        "2.16.840.1.101.3.4.3.33",
        "2.16.840.1.101.3.4.3.34",
        "1.2.840.113549.1.9.16.3.17",
        "1.3.6.1.5.5.7.6.34",
        "1.3.6.1.5.5.7.6.35",
        "2.16.840.1.101.3.4.3.20",
        "2.16.840.1.101.3.4.3.21",
        "2.16.840.1.101.3.4.3.22",
        "2.16.840.1.101.3.4.3.23",
        "2.16.840.1.101.3.4.3.24",
        "2.16.840.1.101.3.4.3.25",
        "2.16.840.1.101.3.4.3.26",
        "2.16.840.1.101.3.4.3.27",
        "2.16.840.1.101.3.4.3.28",
        "2.16.840.1.101.3.4.3.29",
        "2.16.840.1.101.3.4.3.30",
        "2.16.840.1.101.3.4.3.31",
    ];

    let key_pqc = PQC_KEY_OIDS.contains(&facts.key_algorithm.as_str());
    let sig_pqc = PQC_SIG_OIDS.contains(&facts.signature_algorithm.as_str());
    if key_pqc && sig_pqc {
        return Vec::new();
    }

    let mut details = Vec::new();
    if !key_pqc {
        details.push(format!(
            "public key OID {} ({} bits)",
            facts.key_algorithm, facts.key_size_bits
        ));
    }
    if !sig_pqc {
        details.push(format!("signature OID {}", facts.signature_algorithm));
    }

    vec![Finding {
        severity: "high".into(),
        code: "non_pqc_classical_cryptography".into(),
        message: format!(
            "Certificate relies on non-quantum-resistant classical cryptography ({}) and is not compliant with the NSA CNSA 2.0 post-quantum transition advisory.",
            details.join(", ")
        ),
        remediation: "Inventory and transition this PKI hierarchy to NSA CNSA 2.0 / NIST post-quantum algorithms (ML-DSA-87 / ML-DSA-65, ML-KEM-1024, or LMS/XMSS) per NSA Advisory Article 4662430.".into(),
        classification_basis: "High per NSA CSA PP-26-4956 (Dec 2026) and NSA Advisory Article 4662430 advising immediate cryptographic inventory, PKI modernization, and transition to CNSA 2.0 post-quantum algorithms.".into(),
        evidence: vec![
            "NSA CSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (Dec 2026)".into(),
            "NSA Press Release (2026-12-02, Article 4662430): Immediate Transition to Post-Quantum Cryptography".into(),
            "CNSA 2.0 Algorithm Suite (ML-DSA-87, ML-KEM-1024, LMS/XMSS)".into(),
            format!(
                "SPKI OID: {} | Signature OID: {}",
                facts.key_algorithm, facts.signature_algorithm
            ),
        ],
    }]
}

fn eval_firmware_and_workload(facts: &ParsedCertificateFacts) -> Vec<Finding> {
    let mut findings = Vec::new();
    let has_code_signing = facts
        .extended_key_usage_oids
        .iter()
        .any(|o| o == "1.3.6.1.5.5.7.3.3");
    let validity_days = (facts.not_after_ts - facts.not_before_ts) as f64 / 86400.0;
    let is_long_lived_root = facts.is_ca && validity_days > (365.25 * 25.0);

    let weak_rsa = matches!(
        facts.key_algorithm.as_str(),
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10"
    ) && facts.key_size_bits > 0
        && facts.key_size_bits < 3072;
    let weak_ec_for_signing = facts.key_algorithm == "1.2.840.10045.2.1"
        && facts.key_size_bits > 0
        && facts.key_size_bits < 384;

    if (has_code_signing || is_long_lived_root) && (weak_rsa || weak_ec_for_signing) {
        findings.push(Finding {
            severity: "high".into(),
            code: "firmware_code_signing_weak_key".into(),
            message: format!(
                "Code-signing or long-lived firmware/root certificate uses {} ({} bits), below CNSA/firmware 3072-bit RSA / P-384 target",
                facts.key_algorithm_name, facts.key_size_bits
            ),
            remediation: "Reissue firmware/code-signing CAs and artifacts with RSA >= 3072 bits, P-384, or CNSA 2.0 LMS/ML-DSA.".into(),
            classification_basis: "Long-lived code-signing and UEFI/hardware trust anchors require >= 128/192-bit classical strength ahead of post-quantum migration.".into(),
            evidence: vec!["CA/B Forum Code Signing Baseline Requirements section 6.1.5 / CNSA 2.0".into()],
        });
    }

    let has_spiffe = facts
        .san_uri_names
        .iter()
        .any(|u| u.to_ascii_lowercase().starts_with("spiffe://"));
    if has_spiffe {
        let has_wildcard_dns = facts.san_dns_names.iter().any(|d| d.contains('*'));
        if has_wildcard_dns || validity_days > 30.0 {
            findings.push(Finding {
                severity: "high".into(),
                code: "workload_identity_policy_violation".into(),
                message: format!(
                    "SPIFFE/mTLS workload certificate violates strict SVID hygiene (wildcard_dns={}, validity={:.0}d)",
                    has_wildcard_dns, validity_days
                ),
                remediation: "Issue short-lived (<= 30 day) workload X509-SVIDs without wildcard DNS SANs.".into(),
                classification_basis: "SPIFFE X509-SVID standards require ephemeral short-lived certificates bound to non-wildcard workload identities.".into(),
                evidence: vec!["SPIFFE X509-SVID Specification".into()],
            });
        }
    }

    findings
}

fn eval_ca_owner(facts: &ParsedCertificateFacts) -> Vec<Finding> {
    if !facts.is_ca {
        return Vec::new();
    }
    vec![Finding {
        severity: "medium".into(),
        code: "custom_ca_owner_required".into(),
        message: "CA certificate requires an explicit owner and trust-store scope".into(),
        remediation: "Record the owning team, approved consumers, and expiry review date.".into(),
        classification_basis: "CA certificates govern downstream trust paths and must have documented ownership, scope, and rotation accountability.".into(),
        evidence: vec![
            "RFC 5280 Basic Constraints cA=true observed on certificate".into(),
            "User-supplied governance policy (checks/ca-owner.lua)".into(),
        ],
    }]
}

/// Evaluate raw PEM/DER/JSON certificate bytes completely in memory and return a canonical `Report`.
pub fn evaluate_in_memory_bundle(
    bundle_bytes: &[u8],
    trust_store_bytes: Option<&[u8]>,
    blocklist: &Blocklist,
    opts: &InMemoryScanOptions,
) -> Result<Report> {
    let inputs = parse_bytes(&opts.source_label, bundle_bytes)?;
    let trust_roots = match trust_store_bytes {
        Some(bytes) if !bytes.is_empty() => Some(parse_bytes("trust-store", bytes)?),
        _ => None,
    };

    // Deduplicate by raw DER hash/bytes in deterministic insertion order.
    let mut deduped: Vec<CertificateInput> = Vec::new();
    let mut seen_der: HashSet<Vec<u8>> = HashSet::new();
    for item in inputs {
        if seen_der.insert(item.der.clone()) {
            deduped.push(item);
        }
    }

    let now_dt = OffsetDateTime::from_unix_timestamp(opts.now_unix)
        .unwrap_or_else(|_| OffsetDateTime::from_unix_timestamp(0).expect("unix epoch"));
    let generated_at = now_dt
        .format(&::time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| opts.now_unix.to_string());

    let mut inventory_ders: Vec<Vec<u8>> = deduped.iter().map(|c| c.der.clone()).collect();
    if let Some(ctx_bytes) = opts.chain_context_bytes.as_deref().filter(|b| !b.is_empty()) {
        if let Ok(ctx_certs) = parse_bytes("chain-context", ctx_bytes) {
            for item in ctx_certs {
                if !seen_der.contains(&item.der) {
                    inventory_ders.push(item.der);
                }
            }
        }
    }
    let validator = ChainValidator::from_roots(
        trust_roots
            .as_deref()
            .map(|roots| ("trust-store", roots)),
        &inventory_ders,
    )?;

    let indexed_ders: Vec<(i64, Vec<u8>)> = deduped
        .iter()
        .enumerate()
        .map(|(i, c)| ((i + 1) as i64, c.der.clone()))
        .collect();
    let inventory_anomalies = audit_inventory_anomalies(&indexed_ders);
    let sweep_result = if opts.exhaustive_ec_sweep && !indexed_ders.is_empty() {
        let max_d = opts.exhaustive_ec_max_scalar.max(513);
        let budget_ms = Some(opts.check_timeout_secs.max(1).saturating_mul(1000));
        Some(sweep_ec_small_scalars_range(&indexed_ders, 513, max_d, budget_ms))
    } else {
        None
    };

    let mut cert_reports = Vec::with_capacity(deduped.len());
    let mut total_findings_count = 0usize;

    for (idx, item) in deduped.iter().enumerate() {
        let cert_id = (idx + 1) as i64;
        let mut findings = inspect_certificate_at(
            &item.der,
            blocklist,
            opts.min_rsa_bits,
            opts.allow_revocation_unknown,
            now_dt,
        );
        let chain_eval = validator.evaluate(&item.der, blocklist, opts.now_unix);
        findings.extend(chain_eval.findings);
        if let Some(extra) = inventory_anomalies.get(&cert_id) {
            findings.extend(extra.clone());
        }
        if let Some(ref sweep) = sweep_result {
            if let Some(hits) = sweep.matches.get(&cert_id) {
                findings.extend(hits.clone());
            }
            if idx == 0 && sweep.timed_out {
                findings.push(builtin_finding(
                    "medium",
                    "check_timed_out",
                    format!(
                        "Exhaustive EC small-scalar sweep reached {}s timeout at d = {} and yielded to subsequent checks.",
                        opts.check_timeout_secs.max(1),
                        sweep.last_checked_d
                    ),
                    "Increase --check-timeout-secs (or Web UI Per-Check Timeout) to resume scanning higher scalar ranges.",
                ));
            }
        }

        let parsed = parse_x509_certificate(&item.der).ok();
        let facts = parsed
            .as_ref()
            .filter(|(rem, _)| rem.is_empty())
            .map(|(_, cert)| extract_certificate_facts(&item.der, cert));

        if let Some(ref facts) = facts {
            for preset in &opts.policy_presets {
                #[cfg(not(target_arch = "wasm32"))]
                let policy_start = std::time::Instant::now();
                let preset_findings = evaluate_policy_preset(preset, facts)?;
                #[cfg(not(target_arch = "wasm32"))]
                if policy_start.elapsed().as_secs() >= opts.check_timeout_secs.max(1) {
                    findings.push(builtin_finding(
                        "medium",
                        "check_timed_out",
                        format!(
                            "Policy check '{preset}' exceeded {}s per-check timeout budget.",
                            opts.check_timeout_secs.max(1)
                        ),
                        "Increase --check-timeout-secs or simplify policy checks.",
                    ));
                    continue;
                }
                findings.extend(preset_findings);
            }
        }

        let mut dedup_findings = Vec::new();
        let mut seen_keys = HashSet::new();
        for f in findings {
            if seen_keys.insert((f.severity.clone(), f.code.clone(), f.message.clone())) {
                dedup_findings.push(f);
            }
        }
        total_findings_count += dedup_findings.len();

        let (
            fp,
            spki_fp,
            subject,
            issuer,
            not_before,
            not_after,
            is_ca,
            self_issued,
            serial,
            version,
            key_alg,
            key_alg_name,
            key_bits,
            rsa_exp,
            sig_alg,
            sig_alg_name,
            ext_oids,
            crit_oids,
            san_dns,
            key_usage,
            eku_oids,
            path_len,
        ) = if let Some(f) = facts {
            (
                f.fingerprint_sha256,
                f.spki_fingerprint_sha256,
                f.subject,
                f.issuer,
                f.not_before,
                f.not_after,
                f.is_ca,
                f.self_issued,
                f.serial_number,
                f.certificate_version,
                f.key_algorithm,
                f.key_algorithm_name,
                f.key_size_bits,
                f.rsa_exponent,
                f.signature_algorithm,
                f.signature_algorithm_name,
                f.extension_oids,
                f.critical_extension_oids,
                f.san_dns_names,
                f.key_usage,
                f.extended_key_usage_oids,
                f.path_len_constraint,
            )
        } else {
            (
                format!("unparsed-{}", idx + 1),
                String::new(),
                "unparseable".into(),
                "unparseable".into(),
                String::new(),
                String::new(),
                false,
                false,
                String::new(),
                String::new(),
                String::new(),
                "unknown".into(),
                0,
                None,
                String::new(),
                "unknown".into(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                None,
            )
        };

        cert_reports.push(CertificateReport {
            id: (idx + 1) as i64,
            label: item.label.clone(),
            fingerprint_sha256: fp,
            spki_fingerprint_sha256: spki_fp,
            subject,
            issuer,
            not_before,
            not_after,
            is_ca,
            self_issued,
            chain_status: chain_eval.chain_status,
            issuer_fingerprint_sha256: chain_eval.issuer_fingerprint_sha256,
            chain_depth: chain_eval.chain_depth,
            serial_number: serial,
            certificate_version: version,
            der_size_bytes: item.der.len(),
            key_algorithm: key_alg,
            key_algorithm_name: key_alg_name,
            key_size_bits: key_bits,
            rsa_exponent: rsa_exp,
            signature_algorithm: sig_alg,
            signature_algorithm_name: sig_alg_name,
            extension_oids: ext_oids,
            critical_extension_oids: crit_oids,
            san_dns_names: san_dns,
            key_usage,
            extended_key_usage_oids: eku_oids,
            path_len_constraint: path_len,
            findings: dedup_findings,
        });
    }

    let metrics = compute_metrics(&cert_reports, &deduped, opts.now_unix);
    let finding_summary = compute_finding_summary(&cert_reports);
    let total = cert_reports.len() as i64;

    Ok(Report {
        generated_at: generated_at.clone(),
        is_partial: false,
        completion_percent: 100.0,
        source: opts.source_label.clone(),
        source_kind: opts.source_kind.clone(),
        source_captured_at: generated_at.clone(),
        sources: vec![SourceProvenance {
            source: opts.source_label.clone(),
            source_kind: opts.source_kind.clone(),
            captured_at: generated_at,
            certificate_count: total,
        }],
        status: Status {
            imported: total,
            scanned: total,
            pending: 0,
            findings: total_findings_count as i64,
            is_partial: false,
            completion_percent: 100.0,
            total_runs: 1,
            last_run: None,
        },
        metrics,
        finding_summary,
        certificates: cert_reports,
    })
}

/// Extract compact NIST P-256 / P-384 targets from PEM/DER/JSON certificates once for chunked scalar sweeps.
pub fn extract_compact_ec_targets(bundle_bytes: &[u8]) -> Result<Vec<CompactEcTarget>> {
    use sha2::{Digest, Sha256};

    let inputs = parse_bytes("scalar-sweep", bundle_bytes)?;
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    for item in inputs {
        if !seen.insert(item.der.clone()) {
            continue;
        }
        let Ok((rem, cert)) = parse_x509_certificate(&item.der) else {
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
        let curve = match curve_oid.as_str() {
            "1.2.840.10045.3.1.7" if raw_point.len() == 65 && raw_point[0] == 0x04 => "P-256",
            "1.3.132.0.34" if raw_point.len() == 97 && raw_point[0] == 0x04 => "P-384",
            _ => continue,
        };
        targets.push(CompactEcTarget {
            fingerprint_sha256: hex::encode(Sha256::digest(&item.der)),
            curve: curve.to_string(),
            point_hex: hex::encode(raw_point),
        });
    }
    Ok(targets)
}

/// Sweep pre-extracted `CompactEcTarget` values across `start_d..start_d+count-1`.
pub fn sweep_ec_scalar_targets(
    targets: &[CompactEcTarget],
    start_d: u32,
    count: u32,
    timeout_secs: u64,
    include_targets: bool,
) -> serde_json::Value {
    let safe_start = start_d.max(513);
    let clamped_count = if cfg!(target_arch = "wasm32") {
        count.clamp(1, 1024)
    } else {
        count.clamp(1, 8192)
    };
    let end_d = safe_start.saturating_add(clamped_count - 1);
    let budget_ms = Some(timeout_secs.max(1).saturating_mul(1000));
    let (hits, last_checked_d, timed_out, p256_targets, p384_targets) =
        sweep_compact_ec_targets_range(targets, safe_start, end_d, budget_ms);

    let matches_json: Vec<serde_json::Value> = hits
        .into_iter()
        .map(|(fp, finding)| {
            serde_json::json!({
                "fingerprint_sha256": fp,
                "finding": finding,
            })
        })
        .collect();

    let mut out = serde_json::json!({
        "checked_from": safe_start,
        "last_checked_d": last_checked_d,
        "timed_out": timed_out,
        "p256_targets": p256_targets,
        "p384_targets": p384_targets,
        "matches": matches_json,
    });
    if include_targets {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("targets".into(), serde_json::to_value(targets).unwrap_or_default());
        }
    }
    out
}

/// Run a bounded EC small-scalar sweep slice (`start_d..end_d`) over PEM/DER/JSON certificates.
/// Used by chunked HTTP/WASM endpoints (`/api/scalar-sweep`) so browsers can enforce fair per-check timeouts.
pub fn sweep_ec_scalar_chunk(
    bundle_bytes: &[u8],
    start_d: u32,
    count: u32,
    timeout_secs: u64,
) -> Result<serde_json::Value> {
    let targets = extract_compact_ec_targets(bundle_bytes)?;
    Ok(sweep_ec_scalar_targets(&targets, start_d, count, timeout_secs, false))
}

fn compute_metrics(
    certs: &[CertificateReport],
    inputs: &[CertificateInput],
    now_ts: i64,
) -> ReportMetrics {
    let mut severity_occurrences = SeverityCounts::default();
    let mut affected_by_sev = SeverityCounts::default();
    let mut population = CertificatePopulationMetrics {
        total: certs.len(),
        ..Default::default()
    };
    let mut expiry = ExpiryMetrics::default();
    let mut chain = ChainMetrics::default();
    let mut key_algorithms: BTreeMap<String, usize> = BTreeMap::new();
    let mut signature_algorithms: BTreeMap<String, usize> = BTreeMap::new();
    let in_30 = now_ts + 30 * 86400;
    let in_90 = now_ts + 90 * 86400;

    for (idx, cert) in certs.iter().enumerate() {
        if cert.findings.is_empty() {
            population.compliant_count += 1;
        }
        let mut cert_sevs: BTreeSet<&str> = BTreeSet::new();
        for f in &cert.findings {
            match f.severity.as_str() {
                "critical" => {
                    severity_occurrences.critical += 1;
                    cert_sevs.insert("critical");
                }
                "high" => {
                    severity_occurrences.high += 1;
                    cert_sevs.insert("high");
                }
                "medium" => {
                    severity_occurrences.medium += 1;
                    cert_sevs.insert("medium");
                }
                "low" => {
                    severity_occurrences.low += 1;
                    cert_sevs.insert("low");
                }
                _ => {}
            }
        }
        if cert_sevs.contains("critical") {
            affected_by_sev.critical += 1;
        }
        if cert_sevs.contains("high") {
            affected_by_sev.high += 1;
        }
        if cert_sevs.contains("medium") {
            affected_by_sev.medium += 1;
        }
        if cert_sevs.contains("low") {
            affected_by_sev.low += 1;
        }

        if cert.subject == "unparseable" {
            population.unparseable_count += 1;
        } else {
            if cert.is_ca {
                population.ca_count += 1;
            } else {
                population.leaf_count += 1;
            }
            if cert.self_issued {
                population.self_issued_count += 1;
            }
        }

        if let Some(raw) = inputs.get(idx) {
            if let Ok((rem, parsed)) = parse_x509_certificate(&raw.der) {
                if rem.is_empty() {
                    let facts = extract_certificate_facts(&raw.der, &parsed);
                    if facts.not_after_ts <= now_ts {
                        expiry.expired += 1;
                    } else if facts.not_before_ts > now_ts {
                        expiry.not_yet_valid += 1;
                    } else if facts.not_after_ts <= in_30 {
                        expiry.expires_within_30_days += 1;
                    } else if facts.not_after_ts <= in_90 {
                        expiry.expires_within_90_days += 1;
                    } else {
                        expiry.valid_beyond_90_days += 1;
                    }
                }
            }
        }

        match cert.chain_status.as_str() {
            "trusted_root" => chain.trusted_root += 1,
            "chained_to_trust_store" => chain.chained_to_trust_store += 1,
            "self_signed_unanchored" => chain.self_signed_unanchored += 1,
            "chained_unanchored" => chain.chained_unanchored += 1,
            "self_signed_untrusted" => chain.self_signed_untrusted += 1,
            "chained_untrusted_root" => chain.chained_untrusted_root += 1,
            "broken_chain" => chain.broken_chain += 1,
            _ => chain.pending_or_unparseable += 1,
        }

        *key_algorithms
            .entry(cert.key_algorithm_name.clone())
            .or_insert(0) += 1;
        *signature_algorithms
            .entry(cert.signature_algorithm_name.clone())
            .or_insert(0) += 1;
    }

    ReportMetrics {
        severity_occurrences,
        affected_certificates_by_severity: affected_by_sev,
        certificates: population,
        expiry,
        chain,
        key_algorithms,
        signature_algorithms,
    }
}

fn compute_finding_summary(certs: &[CertificateReport]) -> Vec<FindingSummary> {
    struct Accum {
        severity: String,
        code: String,
        occurrence_count: usize,
        affected_certs: HashSet<i64>,
        message: String,
        remediation: String,
        classification_basis: String,
        evidence: Vec<String>,
    }

    let mut map: HashMap<(String, String), Accum> = HashMap::new();
    for cert in certs {
        for f in &cert.findings {
            let key = (f.severity.clone(), f.code.clone());
            let entry = map.entry(key).or_insert_with(|| Accum {
                severity: f.severity.clone(),
                code: f.code.clone(),
                occurrence_count: 0,
                affected_certs: HashSet::new(),
                message: f.message.clone(),
                remediation: f.remediation.clone(),
                classification_basis: f.classification_basis.clone(),
                evidence: f.evidence.clone(),
            });
            entry.occurrence_count += 1;
            entry.affected_certs.insert(cert.id);
        }
    }

    let mut summary: Vec<FindingSummary> = map
        .into_values()
        .map(|a| FindingSummary {
            severity: a.severity,
            code: a.code,
            occurrence_count: a.occurrence_count,
            affected_certificate_count: a.affected_certs.len(),
            message: a.message,
            remediation: a.remediation,
            classification_basis: a.classification_basis,
            evidence: a.evidence,
        })
        .collect();
    summary.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| a.code.cmp(&b.code))
    });
    summary
}

/// Renders a support/disclosure-ready Markdown security report from a `Report`.
pub fn render_markdown(report: &Report) -> String {
    let m = &report.metrics;
    let mut lines = vec![
        "# Certificate & Trust-Store Security Report".to_string(),
        String::new(),
        "## 1. Source Provenance & Scan Summary".to_string(),
        format!("- **Primary Source:** `{}` (`{}`)", report.source, report.source_kind),
        format!("- **Captured (UTC):** {}", report.source_captured_at),
        format!("- **Report Generated (UTC):** {}", report.generated_at),
        format!(
            "- **Inventory Scanned:** {} / {} (Compliant: {}, Total Findings: {}, Pending: {})",
            report.status.scanned,
            report.status.imported,
            m.certificates.compliant_count,
            report.status.findings,
            report.status.pending
        ),
        format!(
            "- **Severity Breakdown (Occurrences / Affected Certs):** Critical={} ({}), High={} ({}), Medium={} ({}), Low={} ({})",
            m.severity_occurrences.critical,
            m.affected_certificates_by_severity.critical,
            m.severity_occurrences.high,
            m.affected_certificates_by_severity.high,
            m.severity_occurrences.medium,
            m.affected_certificates_by_severity.medium,
            m.severity_occurrences.low,
            m.affected_certificates_by_severity.low,
        ),
    ];

    if report.sources.len() > 1 {
        lines.push("- **Discovered Sources:**".to_string());
        for src in &report.sources {
            lines.push(format!(
                "  - `{}` (`{}`, {} certificate(s), captured {})",
                src.source, src.source_kind, src.certificate_count, src.captured_at
            ));
        }
    }

    lines.push(String::new());
    lines.push("## 2. Executive Finding Summary".to_string());
    if report.finding_summary.is_empty() {
        lines.push("No security or policy findings were detected in this scan.".to_string());
    } else {
        let mut summaries: Vec<_> = report.finding_summary.iter().collect();
        summaries.sort_by_key(|item| (severity_rank(&item.severity), item.code.as_str()));
        for item in summaries {
            lines.push(format!(
                "- **[{}] `{}`** — {} occurrence(s) across {} certificate(s): {}",
                item.severity.to_uppercase(),
                item.code,
                item.occurrence_count,
                item.affected_certificate_count,
                item.message
            ));
            lines.push(format!("  - **Basis:** {}", item.classification_basis));
            lines.push(format!("  - **Recommended Action:** {}", item.remediation));
            if !item.evidence.is_empty() {
                lines.push(format!("  - **References:** {}", item.evidence.join("; ")));
            }
        }
    }

    let affected: Vec<_> = report
        .certificates
        .iter()
        .filter(|cert| !cert.findings.is_empty())
        .collect();
    lines.push(String::new());
    lines.push(format!(
        "## 3. Affected Certificates & Technical Evidence ({})",
        affected.len()
    ));
    if affected.is_empty() {
        lines.push("All scanned certificates passed without findings.".to_string());
    } else {
        for cert in affected {
            lines.push(String::new());
            lines.push(format!("### `{}`", cert.subject));
            lines.push(format!("- **Origin Label:** `{}`", cert.label));
            lines.push(format!("- **Issuer:** `{}`", cert.issuer));
            lines.push(format!("- **Cert SHA-256:** `{}`", cert.fingerprint_sha256));
            lines.push(format!("- **SPKI SHA-256:** `{}`", cert.spki_fingerprint_sha256));
            lines.push(format!(
                "- **Serial:** `{}` | **Validity:** `{}` to `{}`",
                cert.serial_number, cert.not_before, cert.not_after
            ));
            lines.push(format!(
                "- **Key / Signature:** `{}` / `{}` | **CA:** `{}` | **Chain Status:** `{}`",
                cert.key_algorithm_name,
                cert.signature_algorithm_name,
                cert.is_ca,
                cert.chain_status
            ));
            if !cert.key_usage.is_empty() {
                lines.push(format!("- **Key Usage:** `{}`", cert.key_usage.join(", ")));
            }
            lines.push("- **Findings:**".to_string());
            let mut findings: Vec<_> = cert.findings.iter().collect();
            findings.sort_by_key(|f| (severity_rank(&f.severity), f.code.as_str()));
            for f in findings {
                lines.push(format!(
                    "  - **[{}] `{}`**: {} (Action: {})",
                    f.severity.to_uppercase(),
                    f.code,
                    f.message,
                    f.remediation
                ));
            }
        }
    }

    lines.push(String::new());
    lines.push("---".to_string());
    lines.push("Generated by `cert-check`.".to_string());
    lines.join("\n")
}
