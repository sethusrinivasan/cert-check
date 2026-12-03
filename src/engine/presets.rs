//! Pure-Rust built-in policy presets mirroring `checks/*.lua` for Web, MCP, and WASM execution.

use anyhow::{bail, Result};
use serde::Serialize;

use crate::{
    model::Finding,
    x509::{is_weak_signature_oid, ParsedCertificateFacts},
};

/// Metadata describing a built-in policy preset and its corresponding `checks/*.lua` script.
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
