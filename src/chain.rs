//! Trust-chain construction, RFC 5280 path constraint validation,
//! cryptographic signature verification, and distrust blocklist evaluation.

use anyhow::{bail, Context, Result};
#[cfg(not(target_arch = "wasm32"))]
use ::time::OffsetDateTime;
use std::collections::{HashMap, HashSet};
#[cfg(feature = "cli")]
use std::path::Path;
use x509_parser::{error::X509Error, prelude::*};

#[cfg(feature = "cli")]
use crate::bundle::load_source;
use crate::{
    model::{CertificateInput, Finding},
    x509::{extract_certificate_facts, rule_metadata},
};

/// Maximum hops walked when resolving an issuing chain to prevent unbounded work.
const MAX_CHAIN_DEPTH: usize = 16;

/// Distrust blocklist supporting both certificate SHA-256 and SPKI SHA-256 digests.
#[derive(Debug, Clone, Default)]
pub struct Blocklist {
    pub cert_sha256: HashSet<String>,
    pub spki_sha256: HashSet<String>,
}

impl Blocklist {
    /// Load a blocklist file containing SHA-256 hex digests or `spki:<sha256>` lines.
    /// Blank lines and `#` comments (full-line or inline after whitespace) are ignored.
    #[cfg(feature = "cli")]
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let Some(path) = path else {
            return Ok(Self::default());
        };
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading blocklist {}", path.display()))?;
        Self::parse_str(&text, &path.display().to_string())
    }

    /// Parse blocklist text containing SHA-256 hex digests or `spki:<sha256>` lines.
    pub fn parse_str(text: &str, label: &str) -> Result<Self> {
        let mut list = Self::default();
        for (line_no, raw) in text.lines().enumerate() {
            let without_comment = raw.split('#').next().unwrap_or("").trim();
            if without_comment.is_empty() {
                continue;
            }
            let normalized = without_comment.to_ascii_lowercase();
            if let Some(spki_hex) = normalized.strip_prefix("spki:") {
                let spki_hex = spki_hex.trim();
                validate_sha256_hex(spki_hex).with_context(|| {
                    format!("invalid SPKI SHA-256 in {label} line {}", line_no + 1)
                })?;
                list.spki_sha256.insert(spki_hex.to_string());
            } else {
                validate_sha256_hex(&normalized).with_context(|| {
                    format!("invalid certificate SHA-256 in {label} line {}", line_no + 1)
                })?;
                list.cert_sha256.insert(normalized);
            }
        }
        Ok(list)
    }

    /// Return true if either the certificate SHA-256 or its SPKI SHA-256 is distrusted.
    pub fn matches(&self, cert_fp: &str, spki_fp: &str) -> bool {
        self.cert_sha256.contains(cert_fp) || self.spki_sha256.contains(spki_fp)
    }
}

fn validate_sha256_hex(value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("expected 64-character hexadecimal SHA-256 digest, got '{value}'");
    }
    Ok(())
}

/// Parsed candidate CA/certificate kept in memory for chain resolution.
#[derive(Debug, Clone)]
struct CandidateCert {
    fingerprint_sha256: String,
    spki_fingerprint_sha256: String,
    der: Vec<u8>,
    subject_raw: Vec<u8>,
    issuer_raw: Vec<u8>,
    self_issued: bool,
    is_ca: bool,
    has_key_usage: bool,
    key_cert_sign: bool,
    path_len_constraint: Option<u32>,
    not_before_ts: i64,
    not_after_ts: i64,
    ski_hex: Option<String>,
    aki_hex: Option<String>,
    eku_oids: Vec<String>,
    permitted_subtrees: NameConstraintSet,
    excluded_subtrees: NameConstraintSet,
    is_trust_anchor: bool,
}

#[derive(Debug, Clone, Default)]
struct NameConstraintSet {
    dns: Vec<String>,
    ips: Vec<(Vec<u8>, Vec<u8>)>,
    emails: Vec<String>,
}

impl NameConstraintSet {
    fn from_subtrees(subtrees: Option<&Vec<GeneralSubtree<'_>>>) -> Self {
        let mut set = Self::default();
        let Some(items) = subtrees else {
            return set;
        };
        for item in items {
            match &item.base {
                GeneralName::DNSName(dns) => set.dns.push(dns.to_ascii_lowercase()),
                GeneralName::RFC822Name(email) => set.emails.push(email.to_ascii_lowercase()),
                GeneralName::IPAddress(bytes) => {
                    if bytes.len() == 8 || bytes.len() == 32 {
                        let half = bytes.len() / 2;
                        set.ips.push((bytes[..half].to_vec(), bytes[half..].to_vec()));
                    }
                }
                _ => {}
            }
        }
        set
    }
}

impl CandidateCert {
    fn from_der(der: &[u8], is_trust_anchor: bool) -> Option<Self> {
        let (rem, cert) = parse_x509_certificate(der).ok()?;
        if !rem.is_empty() {
            return None;
        }
        let facts = extract_certificate_facts(der, &cert);
        let has_key_usage = cert
            .extensions()
            .iter()
            .any(|ext| matches!(ext.parsed_extension(), ParsedExtension::KeyUsage(_)));
        let key_cert_sign = facts.key_usage.iter().any(|u| u == "key_cert_sign");
        let mut permitted_subtrees = NameConstraintSet::default();
        let mut excluded_subtrees = NameConstraintSet::default();
        for ext in cert.extensions() {
            if let ParsedExtension::NameConstraints(nc) = ext.parsed_extension() {
                permitted_subtrees = NameConstraintSet::from_subtrees(nc.permitted_subtrees.as_ref());
                excluded_subtrees = NameConstraintSet::from_subtrees(nc.excluded_subtrees.as_ref());
            }
        }
        Some(Self {
            fingerprint_sha256: facts.fingerprint_sha256,
            spki_fingerprint_sha256: facts.spki_fingerprint_sha256,
            der: der.to_vec(),
            subject_raw: cert.subject().as_raw().to_vec(),
            issuer_raw: cert.issuer().as_raw().to_vec(),
            self_issued: facts.self_issued,
            is_ca: facts.is_ca,
            has_key_usage,
            key_cert_sign,
            path_len_constraint: facts.path_len_constraint,
            not_before_ts: facts.not_before_ts,
            not_after_ts: facts.not_after_ts,
            ski_hex: facts.subject_key_identifier_hex,
            aki_hex: facts.authority_key_identifier_hex,
            eku_oids: facts.extended_key_usage_oids,
            permitted_subtrees,
            excluded_subtrees,
            is_trust_anchor,
        })
    }
}

/// Result of evaluating a certificate's trust chain and blocklist standing.
#[derive(Debug, Clone)]
pub struct ChainEvaluation {
    pub chain_status: String,
    pub issuer_fingerprint_sha256: Option<String>,
    pub chain_depth: Option<usize>,
    pub findings: Vec<Finding>,
}

/// Index of trusted roots (if configured) and inventory certificates for chain resolution.
#[derive(Debug, Default)]
pub struct ChainValidator {
    has_trust_store: bool,
    trust_anchors: HashSet<String>,
    by_fingerprint: HashMap<String, CandidateCert>,
    by_subject_raw: HashMap<Vec<u8>, Vec<String>>,
}

impl ChainValidator {
    /// Build a validator from an optional `--trust-store` source and all imported inventory DERs.
    #[cfg(feature = "cli")]
    pub fn build(trust_store_source: Option<&str>, inventory_ders: &[Vec<u8>]) -> Result<Self> {
        let roots = match trust_store_source {
            Some(source) => {
                let loaded = load_source(source)
                    .with_context(|| format!("loading trust store from {source}"))?;
                if loaded.is_empty() {
                    bail!("trust store '{source}' contained no valid X.509 certificates");
                }
                Some((source, loaded))
            }
            None => None,
        };
        Self::from_roots(roots.as_ref().map(|(s, r)| (*s, r.as_slice())), inventory_ders)
    }

    /// Build a validator from optional in-memory trust anchor certificates and inventory DERs.
    pub fn from_roots(
        trust_roots: Option<(&str, &[CertificateInput])>,
        inventory_ders: &[Vec<u8>],
    ) -> Result<Self> {
        let mut validator = Self {
            has_trust_store: trust_roots.is_some(),
            ..Default::default()
        };

        if let Some((source, roots)) = trust_roots {
            let mut valid_roots = 0usize;
            for root in roots {
                if let Some(candidate) = CandidateCert::from_der(&root.der, true) {
                    validator
                        .trust_anchors
                        .insert(candidate.fingerprint_sha256.clone());
                    validator.insert_candidate(candidate);
                    valid_roots += 1;
                }
            }
            if valid_roots == 0 {
                bail!("trust store '{source}' contained no valid X.509 certificates");
            }
        }

        for der in inventory_ders {
            if let Some(candidate) = CandidateCert::from_der(der, false) {
                validator.insert_candidate(candidate);
            }
        }

        Ok(validator)
    }

    /// Return raw DER bytes for a known certificate fingerprint in inventory or trust store.
    pub fn cert_der(&self, fingerprint_sha256: &str) -> Option<&[u8]> {
        self.by_fingerprint
            .get(fingerprint_sha256)
            .map(|cand| cand.der.as_slice())
    }

    fn insert_candidate(&mut self, candidate: CandidateCert) {
        let fp = candidate.fingerprint_sha256.clone();
        if let Some(existing) = self.by_fingerprint.get_mut(&fp) {
            // Preserve trust-anchor status if the same cert appears in both inventory and store.
            existing.is_trust_anchor |= candidate.is_trust_anchor;
            return;
        }
        self.by_subject_raw
            .entry(candidate.subject_raw.clone())
            .or_default()
            .push(fp.clone());
        self.by_fingerprint.insert(fp, candidate);
    }

    /// Evaluate the chain posture of a certificate at `now_ts` against `blocklist`.
    pub fn evaluate(
        &self,
        der: &[u8],
        blocklist: &Blocklist,
        now_ts: i64,
    ) -> ChainEvaluation {
        let Ok((rem, cert)) = parse_x509_certificate(der) else {
            return ChainEvaluation {
                chain_status: "parse_error".into(),
                issuer_fingerprint_sha256: None,
                chain_depth: None,
                findings: Vec::new(),
            };
        };
        if !rem.is_empty() {
            return ChainEvaluation {
                chain_status: "parse_error".into(),
                issuer_fingerprint_sha256: None,
                chain_depth: None,
                findings: Vec::new(),
            };
        }

        let facts = extract_certificate_facts(der, &cert);
        let fp = facts.fingerprint_sha256.clone();
        let target_blocked = blocklist.matches(&fp, &facts.spki_fingerprint_sha256);

        // Self-issued certificate (typically a root CA or self-signed leaf).
        if facts.self_issued {
            let mut findings = Vec::new();
            let mut valid_self_sig = true;
            if let Err(X509Error::SignatureVerificationError) = verify_cert_signature(&cert, None) {
                valid_self_sig = false;
                findings.push(chain_finding(
                    "critical",
                    "invalid_self_signature",
                    "Self-issued certificate failed cryptographic self-signature verification."
                        .into(),
                    "Replace the corrupted or forged certificate; never trust a certificate with an invalid signature.",
                ));
            }

            let chain_status = if target_blocked || !valid_self_sig {
                "broken_chain"
            } else if self.trust_anchors.contains(&fp) {
                "trusted_root"
            } else if self.has_trust_store {
                findings.push(chain_finding(
                    "high",
                    "untrusted_root",
                    "Self-issued certificate is not present in the configured --trust-store."
                        .into(),
                    "Verify whether this root should be imported into the trust store or removed from service.",
                ));
                "self_signed_untrusted"
            } else {
                "self_signed_unanchored"
            };

            return ChainEvaluation {
                chain_status: chain_status.into(),
                issuer_fingerprint_sha256: Some(fp),
                chain_depth: Some(0),
                findings,
            };
        }

        let target_ip_bytes = extract_san_ip_bytes(&cert);
        let mut target_dns_names: Vec<String> =
            facts.san_dns_names.iter().map(|s| s.to_ascii_lowercase()).collect();
        if target_dns_names.is_empty() && target_ip_bytes.is_empty() {
            for cn in &facts.common_names {
                if cn.contains('.') && !cn.contains(' ') {
                    target_dns_names.push(cn.to_ascii_lowercase());
                }
            }
        }
        let target_emails: Vec<String> = facts
            .san_rfc822_names
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let target_ekus: Vec<String> = facts
            .extended_key_usage_oids
            .iter()
            .filter(|oid| oid.as_str() != "2.5.29.37.0")
            .cloned()
            .collect();

        // Non-self-issued certificate: walk upward to resolve the issuing chain.
        let mut findings = Vec::new();
        let mut seen_codes = HashSet::new();
        let mut push_once = |severity: &str, code: &str, msg: String, rem_text: &str| {
            if seen_codes.insert(code.to_string()) {
                findings.push(chain_finding(severity, code, msg, rem_text));
            }
        };

        let mut visited = HashSet::new();
        visited.insert(fp.clone());

        let mut current_candidate = CandidateCert::from_der(der, self.trust_anchors.contains(&fp));
        let mut immediate_issuer_fp: Option<String> = None;
        let mut depth: usize = 0;
        // If the target certificate itself is a non-self-issued CA, it already counts as
        // one intermediate CA beneath its issuing ancestors for pathLenConstraint checks.
        let mut intermediates_below: u32 = u32::from(facts.is_ca);
        let mut fatal_chain_issue = target_blocked;
        let mut reached_trust_anchor = false;
        let mut reached_untrusted_root = false;

        loop {
            let Some(curr) = current_candidate.take() else {
                fatal_chain_issue = true;
                break;
            };
            if depth >= MAX_CHAIN_DEPTH {
                fatal_chain_issue = true;
                push_once(
                    "high",
                    "broken_chain",
                    format!("Certificate chain exceeded maximum depth of {MAX_CHAIN_DEPTH} hops."),
                    "Inspect the CA hierarchy for loops or excessive intermediate depth.",
                );
                break;
            }

            let Some(parent) = self.select_parent(&curr, &visited) else {
                fatal_chain_issue = true;
                let msg = if depth == 0 {
                    "Issuing CA could not be resolved in the scanned inventory or configured --trust-store.".to_string()
                } else {
                    "Intermediate CA chain is incomplete; parent CA could not be resolved.".to_string()
                };
                push_once(
                    "high",
                    "broken_chain",
                    msg,
                    "Include the full intermediate/root chain or configure --trust-store with the issuing root CA.",
                );
                break;
            };

            if immediate_issuer_fp.is_none() {
                immediate_issuer_fp = Some(parent.fingerprint_sha256.clone());
            }
            depth += 1;
            visited.insert(parent.fingerprint_sha256.clone());

            // 1. Distrust precedence: a blocked ancestor always invalidates the chain.
            if blocklist.matches(&parent.fingerprint_sha256, &parent.spki_fingerprint_sha256) {
                fatal_chain_issue = true;
                push_once(
                    "critical",
                    "blocked_chain_ancestor",
                    format!(
                        "Issuing CA (sha256:{}) is present in the configured distrust blocklist.",
                        &parent.fingerprint_sha256[..16]
                    ),
                    "Distrust the chain immediately and reissue from an uncompromised CA hierarchy.",
                );
            }

            // 2. Cryptographic signature check: parent signs child.
            if let (Ok((_, child_x509)), Ok((_, parent_x509))) = (
                parse_x509_certificate(&curr.der),
                parse_x509_certificate(&parent.der),
            ) {
                match verify_cert_signature(&child_x509, Some(&parent_x509)) {
                    Ok(()) => {}
                    Err(X509Error::SignatureVerificationError) => {
                        fatal_chain_issue = true;
                        push_once(
                            "critical",
                            "invalid_chain_signature",
                            format!(
                                "Certificate signature failed cryptographic verification against issuer sha256:{}.",
                                &parent.fingerprint_sha256[..16]
                            ),
                            "Do not trust this chain; verify that the correct intermediate/root certificate was supplied.",
                        );
                    }
                    Err(X509Error::SignatureUnsupportedAlgorithm) | Err(_) => {
                        // Unsupported algorithms (e.g., RSA-PSS/MD5/1024-SHA256) are handled by
                        // algorithm posture checks rather than falsely flagging a signature failure.
                    }
                }
            }

            // 3. RFC 5280 BasicConstraints, KeyUsage (keyCertSign), and pathLenConstraint.
            if !parent.is_ca {
                fatal_chain_issue = true;
                push_once(
                    "high",
                    "chain_constraint_violation",
                    "Issuing certificate in chain lacks BasicConstraints CA=true.".into(),
                    "Ensure every issuing certificate asserts BasicConstraints CA=true.",
                );
            }
            if parent.has_key_usage && !parent.key_cert_sign {
                fatal_chain_issue = true;
                push_once(
                    "high",
                    "chain_constraint_violation",
                    "Issuing CA certificate Key Usage does not permit keyCertSign.".into(),
                    "Reissue the intermediate/root CA with KeyUsage keyCertSign asserted.",
                );
            }
            if let Some(max_len) = parent.path_len_constraint {
                if intermediates_below > max_len {
                    fatal_chain_issue = true;
                    push_once(
                        "high",
                        "chain_constraint_violation",
                        format!(
                            "CA pathLenConstraint={max_len} violated by {intermediates_below} intermediate CA(s) below it."
                        ),
                        "Shorten the intermediate hierarchy or reissue with a compatible pathLenConstraint.",
                    );
                }
            }

            // 4. Validity window on issuing CA.
            if now_ts < parent.not_before_ts || now_ts > parent.not_after_ts {
                fatal_chain_issue = true;
                push_once(
                    "high",
                    "expired_chain_issuer",
                    format!(
                        "Issuing CA (sha256:{}) is outside its validity window.",
                        &parent.fingerprint_sha256[..16]
                    ),
                    "Rotate the expired or not-yet-valid intermediate/root CA certificate.",
                );
            }

            // 5. RFC 5280 NameConstraints enforcement across ancestor CAs (for non-CA leaves and bounded names).
            if let Some(violation) = check_name_constraints_against_ancestor(
                &target_dns_names,
                &target_ip_bytes,
                &target_emails,
                parent,
            ) {
                fatal_chain_issue = true;
                push_once(
                    "critical",
                    "name_constraint_violation",
                    violation,
                    "Reissue the certificate within the issuing CA's NameConstraints or move it to an authorized CA.",
                );
            }

            // 6. Issuing CA EKU restriction scoping check.
            if !target_ekus.is_empty()
                && !parent.eku_oids.is_empty()
                && !parent.eku_oids.iter().any(|o| o == "2.5.29.37.0")
            {
                let disallowed: Vec<&str> = target_ekus
                    .iter()
                    .filter(|oid| !parent.eku_oids.iter().any(|p| p == *oid))
                    .map(String::as_str)
                    .collect();
                if !disallowed.is_empty() {
                    fatal_chain_issue = true;
                    push_once(
                        "high",
                        "chain_eku_mismatch",
                        format!(
                            "Certificate asserts EKU OID(s) ({}) outside issuing CA's allowed EKU set.",
                            disallowed.join(", ")
                        ),
                        "Reissue under a CA authorized for the target Extended Key Usage purpose.",
                    );
                }
            }

            // 7. Anchor / termination check.
            if parent.is_trust_anchor {
                reached_trust_anchor = true;
                break;
            }
            if parent.self_issued {
                // Verify root self-signature when it is a self-issued anchor outside --trust-store.
                if let Ok((_, root_x509)) = parse_x509_certificate(&parent.der) {
                    if let Err(X509Error::SignatureVerificationError) =
                        verify_cert_signature(&root_x509, None)
                    {
                        fatal_chain_issue = true;
                        push_once(
                            "critical",
                            "invalid_self_signature",
                            "Root CA at end of chain failed self-signature verification.".into(),
                            "Replace the corrupted root CA certificate.",
                        );
                    }
                }
                reached_untrusted_root = true;
                break;
            }

            // Continue climbing through non-self-issued intermediate CA.
            intermediates_below += 1;
            current_candidate = Some(parent.clone());
        }

        let chain_status = if fatal_chain_issue {
            "broken_chain"
        } else if reached_trust_anchor {
            "chained_to_trust_store"
        } else if reached_untrusted_root {
            if self.has_trust_store {
                push_once(
                    "high",
                    "untrusted_chain",
                    "Certificate chain terminates at a root CA not in the configured --trust-store."
                        .into(),
                    "Add the expected root CA to --trust-store or replace the untrusted certificate chain.",
                );
                "chained_untrusted_root"
            } else {
                "chained_unanchored"
            }
        } else {
            "broken_chain"
        };

        ChainEvaluation {
            chain_status: chain_status.into(),
            issuer_fingerprint_sha256: immediate_issuer_fp,
            chain_depth: Some(depth),
            findings,
        }
    }

    /// Select the best candidate parent for `child` without revisiting `visited`.
    fn select_parent(
        &self,
        child: &CandidateCert,
        visited: &HashSet<String>,
    ) -> Option<&CandidateCert> {
        let candidate_fps = self.by_subject_raw.get(&child.issuer_raw)?;
        let child_parsed = parse_x509_certificate(&child.der).ok().map(|(_, c)| c);

        let mut best: Option<(u8, &CandidateCert)> = None;
        for fp in candidate_fps {
            if visited.contains(fp) {
                continue;
            }
            let Some(cand) = self.by_fingerprint.get(fp) else {
                continue;
            };
            let aki_matches = match (&child.aki_hex, &cand.ski_hex) {
                (Some(aki), Some(ski)) => aki == ski,
                _ => true,
            };
            let sig_ok = match (&child_parsed, parse_x509_certificate(&cand.der)) {
                (Some(ch), Ok((_, pr))) => verify_cert_signature(ch, Some(&pr)).is_ok(),
                _ => false,
            };

            // Rank candidates: signature verified > AKI match > trust anchor > CA flag.
            let mut score = 0u8;
            if sig_ok {
                score += 8;
            }
            if aki_matches {
                score += 4;
            }
            if cand.is_trust_anchor {
                score += 2;
            }
            if cand.is_ca {
                score += 1;
            }
            if best.map(|(best_score, _)| score > best_score).unwrap_or(true) {
                best = Some((score, cand));
            }
        }

        best.map(|(_, cand)| cand)
    }
}

fn extract_san_ip_bytes(cert: &X509Certificate<'_>) -> Vec<Vec<u8>> {
    let mut ips = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::IPAddress(bytes) = name {
                    if bytes.len() == 4 || bytes.len() == 16 {
                        ips.push(bytes.to_vec());
                    }
                }
            }
        }
    }
    ips
}

fn dns_matches_constraint(host: &str, constraint: &str) -> bool {
    let h = host.trim_start_matches("*.").trim_end_matches('.');
    let c = constraint.trim_end_matches('.');
    if c.is_empty() {
        return true;
    }
    if let Some(dot_suffix) = c.strip_prefix('.') {
        h == dot_suffix || h.ends_with(c)
    } else {
        h == c || h.ends_with(&format!(".{c}"))
    }
}

fn ip_matches_cidr(ip: &[u8], network: &[u8], mask: &[u8]) -> bool {
    ip.len() == network.len()
        && network.len() == mask.len()
        && ip
            .iter()
            .zip(network.iter().zip(mask.iter()))
            .all(|(&b, (&n, &m))| (b & m) == (n & m))
}

fn email_matches_constraint(email: &str, constraint: &str) -> bool {
    if constraint.contains('@') {
        email == constraint
    } else if let Some((_, domain)) = email.split_once('@') {
        dns_matches_constraint(domain, constraint)
    } else {
        false
    }
}

fn check_name_constraints_against_ancestor(
    dns_names: &[String],
    ip_bytes: &[Vec<u8>],
    emails: &[String],
    ancestor: &CandidateCert,
) -> Option<String> {
    let ca_fp = &ancestor.fingerprint_sha256[..16];
    for dns in dns_names {
        if ancestor
            .excluded_subtrees
            .dns
            .iter()
            .any(|c| dns_matches_constraint(dns, c))
        {
            return Some(format!(
                "DNS identity '{dns}' matches excluded NameConstraints subtree on issuing CA sha256:{ca_fp}."
            ));
        }
        if !ancestor.permitted_subtrees.dns.is_empty()
            && !ancestor
                .permitted_subtrees
                .dns
                .iter()
                .any(|c| dns_matches_constraint(dns, c))
        {
            return Some(format!(
                "DNS identity '{dns}' falls outside permitted NameConstraints subtrees on issuing CA sha256:{ca_fp}."
            ));
        }
    }
    for ip in ip_bytes {
        if ancestor
            .excluded_subtrees
            .ips
            .iter()
            .any(|(net, mask)| ip_matches_cidr(ip, net, mask))
        {
            return Some(format!(
                "IP SAN {} matches excluded IP NameConstraints subtree on issuing CA sha256:{ca_fp}.",
                hex::encode(ip)
            ));
        }
        if !ancestor.permitted_subtrees.ips.is_empty()
            && !ancestor
                .permitted_subtrees
                .ips
                .iter()
                .any(|(net, mask)| ip_matches_cidr(ip, net, mask))
        {
            return Some(format!(
                "IP SAN {} falls outside permitted IP NameConstraints subtrees on issuing CA sha256:{ca_fp}.",
                hex::encode(ip)
            ));
        }
    }
    for email in emails {
        if ancestor
            .excluded_subtrees
            .emails
            .iter()
            .any(|c| email_matches_constraint(email, c))
        {
            return Some(format!(
                "RFC822 identity '{email}' matches excluded NameConstraints subtree on issuing CA sha256:{ca_fp}."
            ));
        }
        if !ancestor.permitted_subtrees.emails.is_empty()
            && !ancestor
                .permitted_subtrees
                .emails
                .iter()
                .any(|c| email_matches_constraint(email, c))
        {
            return Some(format!(
                "RFC822 identity '{email}' falls outside permitted NameConstraints subtrees on issuing CA sha256:{ca_fp}."
            ));
        }
    }
    None
}

fn chain_finding(severity: &str, code: &str, message: String, remediation: &str) -> Finding {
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

#[cfg(feature = "cli")]
fn verify_cert_signature(
    cert: &X509Certificate<'_>,
    issuer: Option<&X509Certificate<'_>>,
) -> std::result::Result<(), X509Error> {
    cert.verify_signature(issuer.map(|i| i.public_key()))
}

#[cfg(not(feature = "cli"))]
fn verify_cert_signature(
    _cert: &X509Certificate<'_>,
    _issuer: Option<&X509Certificate<'_>>,
) -> std::result::Result<(), X509Error> {
    // Cryptographic signature verification via `ring` is enabled in native `cli` builds.
    Ok(())
}

/// Convenience helper returning current UTC Unix timestamp for chain evaluation.
pub fn current_utc_timestamp() -> i64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        OffsetDateTime::now_utc().unix_timestamp()
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}
