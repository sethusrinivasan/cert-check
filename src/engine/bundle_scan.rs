//! Stateless in-memory bundle scanning, EC scalar-sweep chunking, and metrics aggregation
//! used by the Web UI, MCP server, and Cloudflare Workers WASM builds.

use ::time::OffsetDateTime;
use anyhow::Result;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use x509_parser::{prelude::*, public_key::PublicKey};

use super::{
    posture::{builtin_finding, inspect_certificate_at, severity_rank},
    presets::evaluate_policy_preset,
};
use crate::{
    bundle::parse_bytes,
    chain::{Blocklist, ChainValidator},
    crypto_audit::{
        audit_inventory_anomalies, sweep_compact_ec_targets_range, sweep_ec_small_scalars_range,
        CompactEcTarget,
    },
    model::{
        CertificateInput, CertificatePopulationMetrics, CertificateReport, ChainMetrics,
        ExpiryMetrics, FindingSummary, Report, ReportMetrics, SeverityCounts, SourceProvenance,
        Status,
    },
    x509::extract_certificate_facts,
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

/// Evaluate raw PEM/DER/JSON certificate bytes completely in memory and return a canonical [`Report`].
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

    // Deduplicate by raw DER bytes in deterministic insertion order.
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
    if let Some(ctx_bytes) = opts
        .chain_context_bytes
        .as_deref()
        .filter(|b| !b.is_empty())
    {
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
        Some(sweep_ec_small_scalars_range(
            &indexed_ders,
            513,
            max_d,
            budget_ms,
        ))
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

/// Sweep pre-extracted [`CompactEcTarget`] values across `start_d..start_d+count-1`.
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
            obj.insert(
                "targets".into(),
                serde_json::to_value(targets).unwrap_or_default(),
            );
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
    Ok(sweep_ec_scalar_targets(
        &targets,
        start_d,
        count,
        timeout_secs,
        false,
    ))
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
