//! Shared X.509 certificate metadata extraction and built-in rule evidence.
//!
//! Having a single extraction module guarantees that the JSON/HTML reports,
//! built-in posture rules, trust-chain validator, and Lua `cert` policy table
//! observe identical cryptographic and extension facts.

use der_parser::der::parse_der_sequence;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, Ipv6Addr};
use x509_parser::{prelude::*, public_key::PublicKey};

/// Complete normalized facts extracted from a parsed DER X.509 certificate.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ParsedCertificateFacts {
    pub fingerprint_sha256: String,
    pub spki_fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub not_before_ts: i64,
    pub not_after_ts: i64,
    pub is_ca: bool,
    pub self_issued: bool,
    pub serial_number: String,
    pub certificate_version: String,
    pub der_size_bytes: usize,
    pub key_algorithm: String,
    pub key_algorithm_name: String,
    pub key_size_bits: usize,
    pub rsa_exponent: Option<u64>,
    pub signature_algorithm: String,
    pub signature_algorithm_name: String,
    pub signature_algorithm_parameters_hex: Option<String>,
    pub public_key_der_hex: String,
    pub public_key_bits_hex: String,
    pub signature_value_hex: String,
    pub extension_oids: Vec<String>,
    pub critical_extension_oids: Vec<String>,
    pub san_dns_names: Vec<String>,
    pub san_ip_addresses: Vec<String>,
    pub san_uri_names: Vec<String>,
    pub san_rfc822_names: Vec<String>,
    pub common_names: Vec<String>,
    pub key_usage: Vec<String>,
    pub extended_key_usage_oids: Vec<String>,
    pub path_len_constraint: Option<u32>,
    pub authority_info_access: Vec<AccessDescriptionFact>,
    pub crl_distribution_points: Vec<String>,
    pub subject_key_identifier_hex: Option<String>,
    pub authority_key_identifier_hex: Option<String>,
    pub certificate_policy_oids: Vec<String>,
    pub sct_timestamps: Vec<String>,
    pub extensions: Vec<ExtensionFact>,
}

/// Normalized Authority Information Access (AIA) entry.
#[derive(Debug, Clone, Serialize)]
pub struct AccessDescriptionFact {
    pub method_oid: String,
    pub location: String,
}

/// Normalized raw and debug view of a single X.509 extension.
#[derive(Debug, Clone, Serialize)]
pub struct ExtensionFact {
    pub oid: String,
    pub critical: bool,
    pub value_hex: String,
    pub parsed_debug: String,
}

/// Extract normalized facts from raw DER bytes and a parsed `X509Certificate`.
pub fn extract_certificate_facts(der: &[u8], cert: &X509Certificate<'_>) -> ParsedCertificateFacts {
    let key_alg_oid = cert.public_key().algorithm.algorithm.to_id_string();
    let sig_alg_oid = cert.signature_algorithm.algorithm.to_id_string();
    let parsed_key = cert.public_key().parsed().ok();

    let rsa_exponent = parsed_key.as_ref().and_then(|key| match key {
        PublicKey::RSA(rsa) => rsa.try_exponent().ok(),
        _ => None,
    });

    let key_size_bits = compute_key_size_bits(cert, parsed_key.as_ref(), &key_alg_oid);

    let mut san_dns_names = Vec::new();
    let mut san_ip_addresses = Vec::new();
    let mut san_uri_names = Vec::new();
    let mut san_rfc822_names = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                match name {
                    GeneralName::DNSName(value) => san_dns_names.push((*value).to_string()),
                    GeneralName::URI(value) => san_uri_names.push((*value).to_string()),
                    GeneralName::RFC822Name(value) => san_rfc822_names.push((*value).to_string()),
                    GeneralName::IPAddress(bytes) => {
                        if let Some(formatted) = format_ip_bytes(bytes) {
                            san_ip_addresses.push(formatted);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let common_names = cert
        .subject()
        .iter_common_name()
        .filter_map(|cn| cn.as_str().ok().map(str::to_string))
        .collect();

    let key_usage = cert
        .extensions()
        .iter()
        .flat_map(|ext| match ext.parsed_extension() {
            ParsedExtension::KeyUsage(usage) => {
                let flags = [
                    (usage.digital_signature(), "digital_signature"),
                    (usage.non_repudiation(), "non_repudiation"),
                    (usage.key_encipherment(), "key_encipherment"),
                    (usage.data_encipherment(), "data_encipherment"),
                    (usage.key_agreement(), "key_agreement"),
                    (usage.key_cert_sign(), "key_cert_sign"),
                    (usage.crl_sign(), "crl_sign"),
                    (usage.encipher_only(), "encipher_only"),
                    (usage.decipher_only(), "decipher_only"),
                ];
                flags
                    .into_iter()
                    .filter(|(enabled, _)| *enabled)
                    .map(|(_, name)| name.to_string())
                    .collect::<Vec<_>>()
            }
            _ => Vec::new(),
        })
        .collect();

    let extended_key_usage_oids = cert
        .extensions()
        .iter()
        .flat_map(|ext| match ext.parsed_extension() {
            ParsedExtension::ExtendedKeyUsage(usage) => {
                let mut values = Vec::new();
                if usage.any {
                    values.push("2.5.29.37.0".into());
                }
                if usage.server_auth {
                    values.push("1.3.6.1.5.5.7.3.1".into());
                }
                if usage.client_auth {
                    values.push("1.3.6.1.5.5.7.3.2".into());
                }
                if usage.code_signing {
                    values.push("1.3.6.1.5.5.7.3.3".into());
                }
                if usage.email_protection {
                    values.push("1.3.6.1.5.5.7.3.4".into());
                }
                if usage.time_stamping {
                    values.push("1.3.6.1.5.5.7.3.8".into());
                }
                if usage.ocsp_signing {
                    values.push("1.3.6.1.5.5.7.3.9".into());
                }
                values.extend(usage.other.iter().map(|oid| oid.to_id_string()));
                values
            }
            _ => Vec::new(),
        })
        .collect();

    let basic_constraints = cert.basic_constraints().ok().flatten();
    let is_ca = basic_constraints
        .as_ref()
        .map(|bc| bc.value.ca)
        .unwrap_or(false);
    let path_len_constraint = basic_constraints
        .as_ref()
        .and_then(|bc| bc.value.path_len_constraint);

    let authority_info_access = cert
        .extensions()
        .iter()
        .flat_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityInfoAccess(aia) => aia
                .iter()
                .map(|access| AccessDescriptionFact {
                    method_oid: access.access_method.to_id_string(),
                    location: general_name_text(&access.access_location),
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect();

    let crl_distribution_points = cert
        .extensions()
        .iter()
        .flat_map(|ext| match ext.parsed_extension() {
            ParsedExtension::CRLDistributionPoints(points) => points
                .iter()
                .flat_map(|point| {
                    point
                        .distribution_point
                        .as_ref()
                        .map(|distribution| match distribution {
                            DistributionPointName::FullName(names) => {
                                names.iter().map(general_name_text).collect::<Vec<_>>()
                            }
                            _ => Vec::new(),
                        })
                        .unwrap_or_default()
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect();

    let subject_key_identifier_hex = cert.extensions().iter().find_map(|ext| {
        match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(value) => Some(hex::encode(value.0)),
            _ => None,
        }
    });

    let authority_key_identifier_hex = cert.extensions().iter().find_map(|ext| {
        match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(value) => {
                value.key_identifier.as_ref().map(|id| hex::encode(id.0))
            }
            _ => None,
        }
    });

    let certificate_policy_oids = cert
        .extensions()
        .iter()
        .flat_map(|ext| match ext.parsed_extension() {
            ParsedExtension::CertificatePolicies(policies) => policies
                .iter()
                .map(|policy| policy.policy_id.to_id_string())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect();

    let sct_timestamps = cert
        .extensions()
        .iter()
        .flat_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SCT(scts) => scts
                .iter()
                .map(|sct| sct.timestamp.to_string())
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect();

    let extensions = cert
        .extensions()
        .iter()
        .map(|ext| ExtensionFact {
            oid: ext.oid.to_id_string(),
            critical: ext.critical,
            value_hex: hex::encode(ext.value),
            parsed_debug: format!("{:?}", ext.parsed_extension()),
        })
        .collect();

    ParsedCertificateFacts {
        fingerprint_sha256: hex::encode(Sha256::digest(der)),
        spki_fingerprint_sha256: hex::encode(Sha256::digest(cert.public_key().raw)),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: cert.validity().not_before.to_string(),
        not_after: cert.validity().not_after.to_string(),
        not_before_ts: cert.validity().not_before.timestamp(),
        not_after_ts: cert.validity().not_after.timestamp(),
        is_ca,
        self_issued: cert.subject() == cert.issuer(),
        serial_number: cert.tbs_certificate.raw_serial_as_string(),
        certificate_version: format!("{:?}", cert.tbs_certificate.version),
        der_size_bytes: der.len(),
        key_algorithm_name: friendly_key_algorithm(&key_alg_oid, key_size_bits),
        key_algorithm: key_alg_oid,
        key_size_bits,
        rsa_exponent,
        signature_algorithm_name: friendly_signature_algorithm(&sig_alg_oid),
        signature_algorithm: sig_alg_oid,
        signature_algorithm_parameters_hex: cert
            .signature_algorithm
            .parameters
            .as_ref()
            .map(|value| hex::encode(value.data)),
        public_key_der_hex: hex::encode(cert.public_key().raw),
        public_key_bits_hex: hex::encode(cert.public_key().subject_public_key.data.as_ref()),
        signature_value_hex: hex::encode(cert.signature_value.data.as_ref()),
        extension_oids: cert
            .extensions()
            .iter()
            .map(|ext| ext.oid.to_id_string())
            .collect(),
        critical_extension_oids: cert
            .extensions()
            .iter()
            .filter(|ext| ext.critical)
            .map(|ext| ext.oid.to_id_string())
            .collect(),
        san_dns_names,
        san_ip_addresses,
        san_uri_names,
        san_rfc822_names,
        common_names,
        key_usage,
        extended_key_usage_oids,
        path_len_constraint,
        authority_info_access,
        crl_distribution_points,
        subject_key_identifier_hex,
        authority_key_identifier_hex,
        certificate_policy_oids,
        sct_timestamps,
        extensions,
    }
}

/// Format an X.509 `GeneralName` into a consistent tagged string representation.
pub fn general_name_text(name: &GeneralName<'_>) -> String {
    match name {
        GeneralName::DNSName(value) => format!("dns:{value}"),
        GeneralName::RFC822Name(value) => format!("email:{value}"),
        GeneralName::URI(value) => format!("uri:{value}"),
        GeneralName::IPAddress(value) => format!("ip:{}", hex::encode(value)),
        GeneralName::DirectoryName(value) => format!("directory:{value}"),
        GeneralName::RegisteredID(value) => format!("registered_id:{}", value.to_id_string()),
        other => format!("{other:?}"),
    }
}

/// Compute the exact cryptographic bit length of an unsigned big-endian integer,
/// stripping any DER positive-sign leading `0x00` padding bytes.
pub fn unsigned_int_bit_len(bytes: &[u8]) -> usize {
    let trimmed = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => return 0,
    };
    (trimmed.len() - 1) * 8 + (8 - trimmed[0].leading_zeros() as usize)
}

/// Determine the public key bit length across RSA, EC, DSA, and EdDSA keys.
fn compute_key_size_bits(
    cert: &X509Certificate<'_>,
    parsed_key: Option<&PublicKey<'_>>,
    key_alg_oid: &str,
) -> usize {
    match parsed_key {
        Some(PublicKey::RSA(rsa)) => unsigned_int_bit_len(rsa.modulus),
        Some(PublicKey::EC(ec)) => {
            // Prefer named curve OID bit size (e.g. P-521 = 521 bits rather than 528).
            if let Some(curve_bits) = cert
                .public_key()
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .and_then(|oid| curve_bit_size(&oid.to_id_string()))
            {
                curve_bits
            } else {
                ec.key_size()
            }
        }
        Some(PublicKey::DSA(y)) => {
            // DSA strength is governed by prime parameter `p` when present.
            if let Some(p_bits) = dsa_prime_bit_len(cert) {
                p_bits
            } else {
                unsigned_int_bit_len(y)
            }
        }
        Some(other) => {
            let bits = other.key_size();
            if bits > 0 {
                bits
            } else {
                eddsa_bit_size(key_alg_oid)
            }
        }
        None => eddsa_bit_size(key_alg_oid),
    }
}

fn curve_bit_size(oid: &str) -> Option<usize> {
    match oid {
        "1.2.840.10045.3.1.1" => Some(192), // prime192v1 / P-192
        "1.3.132.0.33" => Some(224),        // secp224r1 / P-224
        "1.2.840.10045.3.1.7" => Some(256), // prime256v1 / P-256
        "1.3.132.0.34" => Some(384),        // secp384r1 / P-384
        "1.3.132.0.35" => Some(521),        // secp521r1 / P-521
        "1.3.132.0.10" => Some(256),        // secp256k1
        _ => None,
    }
}

fn eddsa_bit_size(oid: &str) -> usize {
    match oid {
        "1.3.101.110" | "1.3.101.112" => 256, // X25519 / Ed25519
        "1.3.101.111" => 448,                 // X448
        "1.3.101.113" => 456,                 // Ed448
        _ => 0,
    }
}

fn dsa_prime_bit_len(cert: &X509Certificate<'_>) -> Option<usize> {
    let params = cert.public_key().algorithm.parameters.as_ref()?;
    let (_, seq) = parse_der_sequence(params.data).ok()?;
    let items = seq.as_sequence().ok()?;
    let p_bytes = items.first()?.as_slice().ok()?;
    let bits = unsigned_int_bit_len(p_bytes);
    (bits > 0).then_some(bits)
}

/// Human-readable label for a key algorithm OID and bit length (used in metrics).
pub fn friendly_key_algorithm(oid: &str, bits: usize) -> String {
    let family = match oid {
        "1.2.840.113549.1.1.1" => "rsa",
        "1.2.840.113549.1.1.10" => "rsa-pss",
        "1.2.840.10045.2.1" => "ec",
        "1.2.840.10040.4.1" => "dsa",
        "1.3.101.112" => "ed25519",
        "1.3.101.113" => "ed448",
        "1.3.101.110" => "x25519",
        "1.3.101.111" => "x448",
        "2.16.840.1.101.3.4.3.17" => "ml-dsa-44",
        "2.16.840.1.101.3.4.3.18" => "ml-dsa-65",
        "2.16.840.1.101.3.4.3.19" => "ml-dsa-87",
        "2.16.840.1.101.3.4.4.1" => "ml-kem-512",
        "2.16.840.1.101.3.4.4.2" => "ml-kem-768",
        "2.16.840.1.101.3.4.4.3" => "ml-kem-1024",
        "1.2.840.113549.1.9.16.3.17" => "hss-lms",
        "" => "unknown",
        other => other,
    };
    if bits > 0 {
        format!("{family}-{bits}")
    } else {
        family.to_string()
    }
}

/// Human-readable label for a signature algorithm OID (used in metrics).
pub fn friendly_signature_algorithm(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.2" => "md2WithRSAEncryption".into(),
        "1.2.840.113549.1.1.3" => "md4WithRSAEncryption".into(),
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption".into(),
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption".into(),
        "1.3.14.3.2.29" => "sha1WithRSASignature".into(),
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption".into(),
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption".into(),
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption".into(),
        "1.2.840.113549.1.1.10" => "rsassaPss".into(),
        "1.2.840.10040.4.3" => "dsaWithSha1".into(),
        "1.2.840.10045.4.1" => "ecdsaWithSHA1".into(),
        "1.2.840.10045.4.3.2" => "ecdsaWithSHA256".into(),
        "1.2.840.10045.4.3.3" => "ecdsaWithSHA384".into(),
        "1.2.840.10045.4.3.4" => "ecdsaWithSHA512".into(),
        "1.3.101.112" => "Ed25519".into(),
        "1.3.101.113" => "Ed448".into(),
        "" => "unknown".into(),
        other => other.to_string(),
    }
}

/// Format 4-byte IPv4 or 16-byte IPv6 SAN address bytes cleanly.
pub fn format_ip_bytes(bytes: &[u8]) -> Option<String> {
    match bytes.len() {
        4 => Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            Some(Ipv6Addr::from(octets).to_string())
        }
        _ => None,
    }
}

/// Return true if `oid` is a standardized NIST / IETF Post-Quantum (CNSA 2.0) key or signature OID.
pub fn is_pqc_algorithm_oid(oid: &str) -> bool {
    matches!(
        oid,
        "2.16.840.1.101.3.4.3.17" // ML-DSA-44
            | "2.16.840.1.101.3.4.3.18" // ML-DSA-65
            | "2.16.840.1.101.3.4.3.19" // ML-DSA-87
            | "2.16.840.1.101.3.4.3.20" // SLH-DSA-SHA2-128s
            | "2.16.840.1.101.3.4.3.21" // SLH-DSA-SHA2-128f
            | "2.16.840.1.101.3.4.3.22" // SLH-DSA-SHA2-192s
            | "2.16.840.1.101.3.4.3.23" // SLH-DSA-SHA2-192f
            | "2.16.840.1.101.3.4.3.24" // SLH-DSA-SHA2-256s
            | "2.16.840.1.101.3.4.3.25" // SLH-DSA-SHA2-256f
            | "2.16.840.1.101.3.4.3.26" // SLH-DSA-SHAKE-128s
            | "2.16.840.1.101.3.4.3.27" // SLH-DSA-SHAKE-128f
            | "2.16.840.1.101.3.4.3.28" // SLH-DSA-SHAKE-192s
            | "2.16.840.1.101.3.4.3.29" // SLH-DSA-SHAKE-192f
            | "2.16.840.1.101.3.4.3.30" // SLH-DSA-SHAKE-256s
            | "2.16.840.1.101.3.4.3.31" // SLH-DSA-SHAKE-256f
            | "2.16.840.1.101.3.4.4.1" // ML-KEM-512
            | "2.16.840.1.101.3.4.4.2" // ML-KEM-768
            | "2.16.840.1.101.3.4.4.3" // ML-KEM-1024
            | "1.2.840.113549.1.9.16.3.17" // id-alg-hss-lms-hashsig
            | "0.4.0.127.0.15.1.1.13.0" // id-alg-xmss
            | "0.4.0.127.0.15.1.1.14.0" // id-alg-xmss-mt
    )
}

/// Return true if `oid` is a critical extension recognized by cert-check's RFC 5280 engine.
pub fn is_known_critical_extension_oid(oid: &str) -> bool {
    matches!(
        oid,
        "2.5.29.15" // KeyUsage
            | "2.5.29.17" // SubjectAlternativeName
            | "2.5.29.18" // IssuerAlternativeName
            | "2.5.29.19" // BasicConstraints
            | "2.5.29.30" // NameConstraints
            | "2.5.29.31" // CRLDistributionPoints
            | "2.5.29.32" // CertificatePolicies
            | "2.5.29.33" // PolicyMappings
            | "2.5.29.35" // AuthorityKeyIdentifier
            | "2.5.29.36" // PolicyConstraints
            | "2.5.29.37" // ExtendedKeyUsage
            | "2.5.29.54" // InhibitAnyPolicy
            | "1.3.6.1.5.5.7.1.1" // AuthorityInfoAccess
            | "1.3.6.1.5.5.7.1.24" // TLS Feature (Must-Staple)
            | "1.3.6.1.4.1.11129.2.4.2" // CT Precertificate SCTs
    )
}

/// Return true if `oid` is a deprecated MD2, MD4, MD5, or SHA-1 signature algorithm,
/// including `RSASSA-PSS` wrapping SHA-1/MD5/MD4/MD2 parameters.
pub fn is_weak_signature_algorithm(oid: &str, params_hex: Option<&str>) -> bool {
    if is_weak_signature_oid(oid) {
        return true;
    }
    if oid == "1.2.840.113549.1.1.10" {
        if let Some(hex_params) = params_hex {
            let lower = hex_params.to_ascii_lowercase();
            // Check DER OID value encodings inside RSASSA-PSS-params SEQUENCE:
            // SHA-1 (1.3.14.3.2.26 -> 06052b0e03021a), MD5 (06082a864886f70d0205),
            // MD4 (06082a864886f70d0204), MD2 (06082a864886f70d0202).
            return lower.contains("06052b0e03021a")
                || lower.contains("06082a864886f70d0205")
                || lower.contains("06082a864886f70d0204")
                || lower.contains("06082a864886f70d0202");
        }
    }
    false
}

/// Return true if `oid` is a deprecated MD2, MD4, MD5, or SHA-1 signature algorithm.
pub fn is_weak_signature_oid(oid: &str) -> bool {
    matches!(
        oid,
        "1.2.840.113549.1.1.2" // md2WithRSAEncryption
            | "1.2.840.113549.1.1.3" // md4WithRSAEncryption
            | "1.2.840.113549.1.1.4" // md5WithRSAEncryption
            | "1.2.840.113549.1.1.5" // sha1WithRSAEncryption
            | "1.3.14.3.2.29" // sha1WithRSASignature
            | "1.2.840.10040.4.3" // id-dsa-with-sha1
            | "1.2.840.10045.4.1" // ecdsa-with-SHA1
    )
}

/// Authoritative rationale and standards/technical evidence for built-in finding codes.
pub fn rule_metadata(code: &str) -> (String, Vec<String>) {
    match code {
        "parse_error" => (
            "Critical because malformed or trailing-garbage DER certificate input cannot be safely validated.".into(),
            vec![
                "RFC 5280 ASN.1 DER X.509 Certificate syntax".into(),
                "Strict x509-parser DER decoding of the stored certificate bytes".into(),
            ],
        ),
        "blocked_certificate" => (
            "Critical because the configured distrust blocklist explicitly identifies this certificate or its public key (SPKI) as distrusted.".into(),
            vec![
                "RFC 5280 trust-path processing and explicit distrust enforcement".into(),
                "Operator-supplied distrust blocklist passed with --blocklist".into(),
            ],
        ),
        "blocked_chain_ancestor" => (
            "Critical because an issuing CA in this certificate's chain appears on the configured distrust blocklist (by certificate or SPKI digest).".into(),
            vec![
                "RFC 5280 certification path validation".into(),
                "Operator-supplied distrust blocklist passed with --blocklist".into(),
            ],
        ),
        "not_yet_valid" => (
            "High because the certificate is outside its validity interval and should not be accepted yet.".into(),
            vec![
                "RFC 5280, sections 4.1.2.5 and 6.1.3".into(),
                "X.509 validity.notBefore field observed in the scanned certificate".into(),
            ],
        ),
        "expired" => (
            "Critical because an expired certificate is outside its validity interval during TLS path validation.".into(),
            vec![
                "RFC 5280, sections 4.1.2.5 and 6.1.3".into(),
                "X.509 validity.notAfter field observed in the scanned certificate".into(),
            ],
        ),
        "expires_within_30_days" => (
            "High because near-term expiry creates a predictable outage and emergency-renewal risk.".into(),
            vec![
                "RFC 5280, sections 4.1.2.5 and 6.1.3".into(),
                "X.509 validity.notAfter field within 30 days of scan timestamp".into(),
            ],
        ),
        "weak_signature_algorithm" => (
            "Critical because the certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm susceptible to collision attacks.".into(),
            vec![
                "RFC 5280 certificate signatureAlgorithm processing".into(),
                "NIST SP 800-131A Rev. 2 / CA/B Forum deprecated hash policy".into(),
            ],
        ),
        "weak_rsa_key" => (
            "High because the RSA modulus is below the configured minimum key-size policy.".into(),
            vec![
                "Configured --min-rsa-bits threshold".into(),
                "NIST SP 800-57 Part 1 key-management guidance".into(),
            ],
        ),
        "weak_ec_key" => (
            "High because the elliptic-curve key size is below the 224-bit security minimum.".into(),
            vec![
                "NIST SP 800-57 Part 1 / RFC 5480 elliptic-curve strength guidance".into(),
            ],
        ),
        "missing_constraints" => (
            "Medium because required CA/profile extensions are malformed or omit mandatory Basic Constraints / Key Usage assertions.".into(),
            vec![
                "RFC 5280, sections 4.2.1.3 (Key Usage) and 4.2.1.9 (Basic Constraints)".into(),
            ],
        ),
        "revocation_not_verified" => (
            "Medium because an offline scan has no evidence that OCSP or CRL status is current.".into(),
            vec![
                "RFC 5280, sections 6.3 and 6.3.3: CRL/OCSP status processing".into(),
            ],
        ),
        "invalid_chain_signature" => (
            "Critical because cryptographic signature verification against the claimed issuer public key failed.".into(),
            vec![
                "RFC 5280, section 6.1.3(a)(1) cryptographic signature verification".into(),
                "ring signature verification via x509-parser".into(),
            ],
        ),
        "invalid_self_signature" => (
            "Critical because a self-issued certificate failed cryptographic self-signature verification.".into(),
            vec![
                "RFC 5280, section 6.1.3(a)(1) signature verification".into(),
            ],
        ),
        "chain_constraint_violation" => (
            "High because an issuing CA in the chain violates Basic Constraints, Key Usage (keyCertSign), or pathLenConstraint.".into(),
            vec![
                "RFC 5280, sections 4.2.1.3, 4.2.1.9, and 6.1.4(k)-(n)".into(),
            ],
        ),
        "expired_chain_issuer" => (
            "High because an intermediate or root issuer in the resolved chain is outside its validity interval.".into(),
            vec![
                "RFC 5280, section 6.1.3(a)(2) validity check across every chain certificate".into(),
            ],
        ),
        "broken_chain" => (
            "High because the certificate's issuing CA could not be resolved in the scanned inventory or configured trust store.".into(),
            vec![
                "RFC 5280, section 6.1 certification path construction".into(),
            ],
        ),
        "untrusted_root" => (
            "High because a trust store was configured and this self-signed certificate is not present in it.".into(),
            vec![
                "RFC 5280, section 6.1 trust anchor matching against --trust-store".into(),
            ],
        ),
        "untrusted_chain" => (
            "High because the resolved certificate chain terminates at a root CA outside the configured --trust-store.".into(),
            vec![
                "RFC 5280, section 6.1 trust anchor matching against --trust-store".into(),
            ],
        ),
        "custom_check_error" => (
            "High because a failed custom control cannot be interpreted as a passing compliance result.".into(),
            vec![
                "Custom Lua policy execution error recorded by cert-check".into(),
            ],
        ),
        "low_entropy_ec_key" => (
            "Critical because the ECDSA public key Q = d*G resolves to a tiny private scalar d, permitting immediate key recovery and arbitrary certificate forgery without breaking ECDLP.".into(),
            vec![
                "NIST SP 800-56A Rev. 3, section 5.6.1.2 (EC domain parameter and private-key entropy validation)".into(),
                "RFC 5480 (Elliptic Curve Cryptography Subject Public Key Information)".into(),
                "CVE-2026-111943 / AWS Security Bulletin 2026-150-AWS / RHSB-2026-012 (eMudhra P-384 small-scalar key incident)".into(),
                "cert-check O(1) small-scalar table check (d <= 512 on NIST P-256 and P-384)".into(),
            ],
        ),
        "invalid_ec_public_key" => (
            "Critical because the EC public key fails SEC1/RFC 5480 validation (out-of-range coordinate, point at infinity, or off-curve point susceptible to invalid-curve attacks).".into(),
            vec![
                "NIST SP 800-56A Rev. 3, section 5.6.2.3.3 (ECC Full Public-Key Validation Routine)".into(),
                "RFC 5480, section 2.2 (Subject Public Key)".into(),
            ],
        ),
        "degenerate_rsa_key" | "weak_rsa_small_factor" | "weak_rsa_exponent" => (
            "Critical because the RSA public key violates fundamental algebraic invariants (trivial/composite small-factor modulus or invalid exponent), enabling trivial factorization or signature forgery.".into(),
            vec![
                "NIST SP 800-56B Rev. 2, section 6.3 (RSA Key Pair Generation and Validation)".into(),
                "RFC 8017 (PKCS #1 v2.2 RSA Cryptography Specifications)".into(),
            ],
        ),
        "low_rsa_exponent" => (
            "Medium because RSA exponent e=3 increases exposure to low-exponent padding/broadcast weaknesses compared to the standard e=65537 profile.".into(),
            vec![
                "NIST SP 800-56B Rev. 2, section 6.2 (RSA Public Exponent selection)".into(),
                "CA/B Forum Baseline Requirements, section 6.1.5 (Key Sizes and Parameters)".into(),
            ],
        ),
        "duplicate_key_across_subjects" => (
            "Medium because the exact same SubjectPublicKeyInfo (SPKI) is shared across distinct Subject Distinguished Names, violating key-separation hygiene and increasing compromise blast radius.".into(),
            vec![
                "NIST SP 800-57 Part 1 Rev. 5, section 5.2 (Key Usage and Separation)".into(),
                "Cross-inventory SPKI SHA-256 comparison performed by cert-check".into(),
            ],
        ),
        "ecdsa_nonce_reuse" => (
            "Critical because two ECDSA signatures from the same issuer share an identical `r` coordinate over distinct TBS payloads, indicating nonce `k` reuse that algebraically leaks the issuer's private scalar.".into(),
            vec![
                "RFC 6979 (Deterministic Usage of DSA and ECDSA)".into(),
                "FIPS 186-5, section 6.4 (ECDSA Signature Generation ephemeral k uniqueness)".into(),
                "Cross-inventory DER Ecdsa-Sig-Value (r, s) comparison performed by cert-check".into(),
            ],
        ),
        "roca_vulnerable_rsa_key" => (
            "Critical because the RSA modulus matches the Infineon ROCA (CVE-2017-15361) structured prime fingerprint, allowing Coppersmith factorization in practical time without guessing factors.".into(),
            vec![
                "CVE-2017-15361 / Nemec et al. (ACM CCS 2017) ROCA primorial subgroup fingerprint".into(),
                "NIST SP 800-56B Rev. 2 RSA Key Validation".into(),
            ],
        ),
        "shared_rsa_prime_factor" => (
            "Critical because two distinct RSA moduli in the scanned inventory share a non-trivial greatest common divisor gcd(N1, N2) > 1, directly factoring both keys.".into(),
            vec![
                "Cross-inventory RSA pairwise GCD analysis performed by cert-check".into(),
                "Heninger et al. / Lenstra et al. shared-prime PRNG entropy failure class".into(),
            ],
        ),
        "fermat_factorizable_rsa_key" => (
            "Critical because the RSA modulus has primes p and q close enough to sqrt(N) that Fermat factorization factors the modulus near-instantly.".into(),
            vec![
                "NIST SP 800-56B Rev. 2, section 6.3.1 (Minimum prime separation |p - q|)".into(),
                "Fermat square-root proximity test in cert-check".into(),
            ],
        ),
        "nonstandard_ec_curve" => (
            "High because the elliptic-curve certificate uses explicit parameters or a deprecated/undersized curve outside approved named curves (P-256, P-384, P-521).".into(),
            vec![
                "RFC 5480, section 2.1.1 (Unrestricted Named Curve identifiers required)".into(),
                "NIST SP 800-57 / CA/B Forum Baseline Requirements section 6.1.5".into(),
            ],
        ),
        "name_constraint_violation" => (
            "Critical because a certificate's DNS, IP, URI, or RFC822 identity violates an issuing CA's permitted or excluded NameConstraints subtree.".into(),
            vec![
                "RFC 5280, sections 4.2.1.10 and 6.1.3(b)-(c) (Name Constraints enforcement)".into(),
            ],
        ),
        "unrecognized_critical_extension" => (
            "High because RFC 5280 requires rejecting certificates carrying unrecognized critical extensions whose semantics cannot be enforced.".into(),
            vec![
                "RFC 5280, section 4.2 (Certificate Extensions criticality semantics)".into(),
            ],
        ),
        "chain_eku_mismatch" => (
            "High because an issuing CA explicitly restricts Extended Key Usage (EKU) OIDs outside the child certificate's asserted EKU purposes.".into(),
            vec![
                "RFC 5280, section 4.2.1.12 / CA/B Forum Baseline Requirements EKU path scoping".into(),
            ],
        ),
        "revoked_certificate" => (
            "Critical because live OCSP responder or downloaded CRL status confirms this certificate serial number has been revoked.".into(),
            vec![
                "RFC 6960 (OCSP) / RFC 5280, section 6.3 (CRL processing)".into(),
            ],
        ),
        "stale_revocation_data" => (
            "Medium because the fetched OCSP response or CRL nextUpdate timestamp is in the past, creating stale revocation blind spots.".into(),
            vec![
                "RFC 5280, section 6.3.3 / RFC 6960 freshness check".into(),
            ],
        ),
        "non_public_san_namespace" => (
            "High because the certificate contains a private, reserved, internal (.local/.internal/.corp), single-label, or RFC 1918 IP SAN.".into(),
            vec![
                "CA/B Forum TLS Baseline Requirements, section 7.1.4.2.1 (Internal Names)".into(),
                "RFC 6762 / ICANN Reserved Domains".into(),
            ],
        ),
        "tls_lifetime_exceeds_100d" => (
            "Low readiness advisory because the leaf validity exceeds 100 days (ahead of the CA/B Forum Ballot SC-081v3 2027/2029 100d->47d lifecycle schedule).".into(),
            vec![
                "CA/B Forum Ballot SC-081v3 (Progressive reduction toward 47-day TLS validity)".into(),
            ],
        ),
        "firmware_code_signing_weak_key" => (
            "High because long-lived code-signing, UEFI, or hardware-attestation roots/leaves fall below 3072-bit RSA / 384-bit EC CNSA security targets.".into(),
            vec![
                "CNSA 2.0 / CA/B Forum Code Signing Baseline Requirements section 6.1.5".into(),
            ],
        ),
        "workload_identity_policy_violation" => (
            "High because a SPIFFE/mTLS workload certificate uses wildcard SANs or excessive lifetime contrary to zero-trust workload SVID hygiene.".into(),
            vec![
                "SPIFFE X509-SVID Specification (Strict URI SAN identity and short-lived TTL)".into(),
            ],
        ),
        "check_timed_out" => (
            "Medium because an exhaustive check reached its configured per-check timeout budget and yielded so subsequent checks could proceed cleanly.".into(),
            vec![
                "Per-check timeout isolation guard (--check-timeout-secs / Web UI Check Timeout)".into(),
            ],
        ),
        _ => (
            "User-defined policy classification; review the custom check and its governing policy.".into(),
            vec!["User-supplied Lua policy artifact executed by cert-check".into()],
        ),
    }
}
