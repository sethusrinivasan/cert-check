//! SQLite persistence layer for content-addressed certificates, findings,
//! resumable scan state, and scan-run telemetry.

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use crate::{
    model::{
        CertificateInput, CertificatePopulationMetrics, CertificateReport, ChainMetrics,
        ExpiryMetrics, Finding, FindingSummary, Report, ReportMetrics, ScanRunMetrics,
        SeverityCounts, SourceProvenance, Status,
    },
    x509::{extract_certificate_facts, rule_metadata},
};

/// Persisted scan outcome for a single certificate written during a batch commit.
#[derive(Debug, Clone)]
pub struct ScanOutcome {
    pub certificate_id: i64,
    pub chain_status: String,
    pub issuer_fingerprint_sha256: Option<String>,
    pub chain_depth: Option<usize>,
    pub findings: Vec<Finding>,
}

/// Progress snapshot persisted to `scan_runs` at batch checkpoints and run completion.
#[derive(Debug, Clone, Copy)]
pub struct RunProgress {
    pub duration_ms: u128,
    pub scanned: usize,
    pub findings: usize,
    pub errors: usize,
    pub last_certificate_id: Option<i64>,
}

/// Wrapper around the SQLite inventory and findings database.
pub struct Database {
    pub conn: Connection,
}

impl Database {
    /// Open or initialize the SQLite database in WAL mode with foreign keys enabled.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS certificates (
                id INTEGER PRIMARY KEY,
                source TEXT NOT NULL,
                source_kind TEXT NOT NULL,
                label TEXT NOT NULL,
                der BLOB NOT NULL,
                fingerprint TEXT NOT NULL UNIQUE,
                state TEXT NOT NULL DEFAULT 'pending',
                chain_status TEXT NOT NULL DEFAULT 'pending',
                issuer_fingerprint TEXT,
                chain_depth INTEGER,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                scanned_at TEXT
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY,
                certificate_id INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
                severity TEXT NOT NULL,
                code TEXT NOT NULL,
                message TEXT NOT NULL,
                remediation TEXT NOT NULL,
                classification_basis TEXT NOT NULL DEFAULT '',
                evidence_json TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS scan_runs (
                id INTEGER PRIMARY KEY,
                status TEXT NOT NULL DEFAULT 'running',
                started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_checkpoint_at TEXT,
                completed_at TEXT,
                duration_ms INTEGER NOT NULL DEFAULT 0,
                target_count INTEGER NOT NULL DEFAULT 0,
                scanned INTEGER NOT NULL DEFAULT 0,
                findings INTEGER NOT NULL DEFAULT 0,
                errors INTEGER NOT NULL DEFAULT 0,
                last_certificate_id INTEGER,
                policy_summary TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS findings_cert_idx ON findings(certificate_id);
            CREATE INDEX IF NOT EXISTS certificates_state_idx ON certificates(state);",
        )?;

        // Idempotent additive migrations for pre-existing databases.
        let migrations = [
            "ALTER TABLE findings ADD COLUMN classification_basis TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE findings ADD COLUMN evidence_json TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE certificates ADD COLUMN chain_status TEXT NOT NULL DEFAULT 'pending'",
            "ALTER TABLE certificates ADD COLUMN issuer_fingerprint TEXT",
            "ALTER TABLE certificates ADD COLUMN chain_depth INTEGER",
            "ALTER TABLE scan_runs ADD COLUMN status TEXT NOT NULL DEFAULT 'completed'",
            "ALTER TABLE scan_runs ADD COLUMN last_checkpoint_at TEXT",
            "ALTER TABLE scan_runs ADD COLUMN duration_ms INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE scan_runs ADD COLUMN target_count INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE scan_runs ADD COLUMN last_certificate_id INTEGER",
            "ALTER TABLE scan_runs ADD COLUMN policy_summary TEXT NOT NULL DEFAULT ''",
        ];
        for sql in migrations {
            let _ = conn.execute(sql, []);
        }

        Ok(Self { conn })
    }

    /// Import certificates into the inventory, deduplicating by SHA-256 fingerprint.
    pub fn import_certificates(
        &self,
        source: &str,
        kind: &str,
        certs: &[CertificateInput],
    ) -> Result<usize> {
        let tx = self.conn.unchecked_transaction()?;
        let mut inserted = 0;
        for cert in certs {
            let fingerprint = hex::encode(Sha256::digest(&cert.der));
            inserted += tx.execute(
                "INSERT OR IGNORE INTO certificates(source, source_kind, label, der, fingerprint)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![source, kind, cert.label, cert.der, fingerprint],
            )?;
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// Return all certificates currently in `pending` state in deterministic ID order.
    pub fn pending(&self) -> Result<Vec<(i64, Vec<u8>)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, der FROM certificates WHERE state = 'pending' ORDER BY id")?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Return raw DER bytes for every imported certificate (used to build the chain index).
    pub fn all_ders(&self) -> Result<Vec<Vec<u8>>> {
        let mut stmt = self.conn.prepare("SELECT der FROM certificates ORDER BY id")?;
        let rows = stmt
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Return `(id, der)` for every imported certificate (used for cross-inventory crypto audits).
    pub fn all_certificates(&self) -> Result<Vec<(i64, Vec<u8>)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, der FROM certificates ORDER BY id")?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Atomically reset all certificates to `pending` and clear stale findings for `--rescan`.
    pub fn reset_for_rescan(&self) -> Result<usize> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM findings", [])?;
        let updated = tx.execute(
            "UPDATE certificates
             SET state = 'pending',
                 chain_status = 'pending',
                 issuer_fingerprint = NULL,
                 chain_depth = NULL,
                 scanned_at = NULL",
            [],
        )?;
        tx.commit()?;
        Ok(updated)
    }

    /// Return true if the database currently holds any non-AWS certificates.
    pub fn has_non_aws_certificates(&self) -> Result<bool> {
        let exists: i64 = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM certificates WHERE source_kind NOT LIKE 'aws-%')",
            [],
            |row| row.get(0),
        )?;
        Ok(exists != 0)
    }

    /// Remove all certificates, findings, and scan runs so a dedicated snapshot DB
    /// reflects only the latest live collection.
    pub fn clear_inventory(&self) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM findings", [])?;
        tx.execute("DELETE FROM certificates", [])?;
        tx.execute("DELETE FROM scan_runs", [])?;
        tx.commit()?;
        Ok(())
    }

    /// Persist a batch of scanned certificates and their findings in one atomic transaction.
    ///
    /// Writing in batches gives resumable progress on interruption without paying a
    /// transaction-per-certificate fsync penalty.
    pub fn save_scan_batch(&self, outcomes: &[ScanOutcome]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut del_stmt =
                tx.prepare_cached("DELETE FROM findings WHERE certificate_id = ?1")?;
            let mut ins_stmt = tx.prepare_cached(
                "INSERT INTO findings(
                    certificate_id, severity, code, message, remediation, classification_basis, evidence_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            let mut upd_stmt = tx.prepare_cached(
                "UPDATE certificates
                 SET state = 'scanned',
                     chain_status = ?2,
                     issuer_fingerprint = ?3,
                     chain_depth = ?4,
                     scanned_at = CURRENT_TIMESTAMP
                 WHERE id = ?1",
            )?;

            for outcome in outcomes {
                del_stmt.execute(params![outcome.certificate_id])?;
                for finding in &outcome.findings {
                    ins_stmt.execute(params![
                        outcome.certificate_id,
                        finding.severity,
                        finding.code,
                        finding.message,
                        finding.remediation,
                        finding.classification_basis,
                        serde_json::to_string(&finding.evidence)?
                    ])?;
                }
                let depth_i64 = outcome.chain_depth.map(|d| d as i64);
                upd_stmt.execute(params![
                    outcome.certificate_id,
                    outcome.chain_status,
                    outcome.issuer_fingerprint_sha256,
                    depth_i64,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Idempotently attach a cross-inventory finding (e.g., `ecdsa_nonce_reuse`) to an
    /// already-scanned certificate when a newly ingested sibling exposes the anomaly.
    pub fn ensure_finding(&self, certificate_id: i64, finding: &Finding) -> Result<()> {
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM findings
                WHERE certificate_id = ?1 AND code = ?2 AND message = ?3
            )",
            params![certificate_id, finding.code, finding.message],
            |r| r.get(0),
        )?;
        if !exists {
            self.conn.execute(
                "INSERT INTO findings(
                    certificate_id, severity, code, message, remediation, classification_basis, evidence_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    certificate_id,
                    finding.severity,
                    finding.code,
                    finding.message,
                    finding.remediation,
                    finding.classification_basis,
                    serde_json::to_string(&finding.evidence)?
                ],
            )?;
        }
        Ok(())
    }

    /// Mark any stale `'running'` scan runs as `'interrupted'`, record a new `'running'` run,
    /// and return its row ID.
    pub fn start_run(&self, target_count: usize, policy_summary: &str) -> Result<i64> {
        self.conn.execute(
            "UPDATE scan_runs SET status = 'interrupted' WHERE status = 'running'",
            [],
        )?;
        self.conn.execute(
            "INSERT INTO scan_runs(status, target_count, policy_summary, last_checkpoint_at)
             VALUES ('running', ?1, ?2, CURRENT_TIMESTAMP)",
            params![target_count as i64, policy_summary],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Persist a mid-scan checkpoint so concurrent `status` and `report` calls see live progress.
    pub fn checkpoint_run(&self, run_id: i64, progress: RunProgress) -> Result<()> {
        self.conn.execute(
            "UPDATE scan_runs
             SET last_checkpoint_at = CURRENT_TIMESTAMP,
                 duration_ms = ?1,
                 scanned = ?2,
                 findings = ?3,
                 errors = ?4,
                 last_certificate_id = ?5
             WHERE id = ?6",
            params![
                progress.duration_ms.min(i64::MAX as u128) as i64,
                progress.scanned as i64,
                progress.findings as i64,
                progress.errors as i64,
                progress.last_certificate_id,
                run_id
            ],
        )?;
        Ok(())
    }

    /// Finalize a scan run as `'completed'` or `'interrupted'` with final telemetry.
    pub fn finish_run(&self, run_id: i64, status: &str, progress: RunProgress) -> Result<()> {
        self.conn.execute(
            "UPDATE scan_runs
             SET status = ?1,
                 last_checkpoint_at = CURRENT_TIMESTAMP,
                 completed_at = CURRENT_TIMESTAMP,
                 duration_ms = ?2,
                 scanned = ?3,
                 findings = ?4,
                 errors = ?5,
                 last_certificate_id = ?6
             WHERE id = ?7",
            params![
                status,
                progress.duration_ms.min(i64::MAX as u128) as i64,
                progress.scanned as i64,
                progress.findings as i64,
                progress.errors as i64,
                progress.last_certificate_id,
                run_id
            ],
        )?;
        Ok(())
    }

    /// Query current inventory counts and the most recent scan run telemetry.
    pub fn status(&self) -> Result<Status> {
        let imported: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM certificates", [], |r| r.get(0))?;
        let scanned: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM certificates WHERE state = 'scanned'",
            [],
            |r| r.get(0),
        )?;
        let pending: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM certificates WHERE state = 'pending'",
            [],
            |r| r.get(0),
        )?;
        let findings: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))?;
        let total_runs: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM scan_runs", [], |r| r.get(0))?;

        let last_run = self
            .conn
            .query_row(
                "SELECT id, status, started_at, last_checkpoint_at, completed_at,
                        duration_ms, target_count, scanned, findings, errors,
                        last_certificate_id, policy_summary
                 FROM scan_runs
                 ORDER BY id DESC
                 LIMIT 1",
                [],
                |r| {
                    let duration_ms: i64 = r.get(5)?;
                    let run_scanned: i64 = r.get(7)?;
                    let certs_per_second = if duration_ms > 0 {
                        (run_scanned as f64) / (duration_ms as f64 / 1000.0)
                    } else {
                        0.0
                    };
                    Ok(ScanRunMetrics {
                        id: r.get(0)?,
                        status: r.get(1)?,
                        started_at: r.get(2)?,
                        last_checkpoint_at: r.get(3)?,
                        completed_at: r.get(4)?,
                        duration_ms,
                        target_count: r.get(6)?,
                        scanned: run_scanned,
                        findings: r.get(8)?,
                        errors: r.get(9)?,
                        last_certificate_id: r.get(10)?,
                        certs_per_second: (certs_per_second * 100.0).round() / 100.0,
                        policy_summary: r.get(11)?,
                    })
                },
            )
            .optional()?;

        let completion_percent = if imported > 0 {
            ((scanned as f64 / imported as f64) * 1000.0).round() / 10.0
        } else {
            100.0
        };

        Ok(Status {
            imported,
            scanned,
            pending,
            findings,
            is_partial: pending > 0,
            completion_percent,
            total_runs,
            last_run,
        })
    }

    /// Build the full report, finding summary, and posture metrics from persisted state.
    pub fn report(&self) -> Result<Report> {
        let mut prov_stmt = self.conn.prepare(
            "SELECT source, source_kind, MIN(created_at), COUNT(*)
             FROM certificates
             GROUP BY source, source_kind
             ORDER BY MIN(id)",
        )?;
        let sources = prov_stmt
            .query_map([], |r| {
                Ok(SourceProvenance {
                    source: r.get(0)?,
                    source_kind: r.get(1)?,
                    captured_at: r.get(2)?,
                    certificate_count: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        let (primary_source, primary_kind, primary_captured) = sources
            .first()
            .map(|s| {
                (
                    s.source.clone(),
                    s.source_kind.clone(),
                    s.captured_at.clone(),
                )
            })
            .unwrap_or_else(|| ("unknown".into(), "unknown".into(), "unknown".into()));

        let now_ts = chrono::Utc::now().timestamp();
        let in_30_days = now_ts + 30 * 86_400;
        let in_90_days = now_ts + 90 * 86_400;

        let mut stmt = self.conn.prepare(
            "SELECT id, label, fingerprint, der, chain_status, issuer_fingerprint, chain_depth
             FROM certificates
             ORDER BY id",
        )?;
        let mut finding_stmt = self.conn.prepare(
            "SELECT severity, code, message, remediation, classification_basis, evidence_json
             FROM findings
             WHERE certificate_id = ?1
             ORDER BY id",
        )?;

        let mut certificates = Vec::new();
        let mut metrics = ReportMetrics {
            certificates: CertificatePopulationMetrics::default(),
            expiry: ExpiryMetrics::default(),
            chain: ChainMetrics::default(),
            severity_occurrences: SeverityCounts::default(),
            affected_certificates_by_severity: SeverityCounts::default(),
            key_algorithms: BTreeMap::new(),
            signature_algorithms: BTreeMap::new(),
        };

        let cert_rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        for (id, label, fingerprint, der, chain_status, issuer_fingerprint, chain_depth) in cert_rows
        {
            metrics.certificates.total += 1;

            let findings = finding_stmt
                .query_map(params![id], |r| {
                    let code: String = r.get(1)?;
                    let stored_basis: String = r.get(4)?;
                    let stored_evidence: String = r.get(5)?;
                    let (fallback_basis, fallback_evidence) = rule_metadata(&code);
                    Ok(Finding {
                        severity: r.get(0)?,
                        code,
                        message: r.get(2)?,
                        remediation: r.get(3)?,
                        classification_basis: if stored_basis.is_empty() {
                            fallback_basis
                        } else {
                            stored_basis
                        },
                        evidence: if stored_evidence == "[]" || stored_evidence.is_empty() {
                            fallback_evidence
                        } else {
                            serde_json::from_str(&stored_evidence).unwrap_or(fallback_evidence)
                        },
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let mut cert_severities = BTreeSet::new();
            for finding in &findings {
                increment_severity(&mut metrics.severity_occurrences, &finding.severity);
                cert_severities.insert(finding.severity.as_str());
            }
            for sev in cert_severities {
                increment_severity(&mut metrics.affected_certificates_by_severity, sev);
            }
            if findings.is_empty() && chain_status != "pending" {
                metrics.certificates.compliant_count += 1;
            }

            increment_chain_metric(&mut metrics.chain, &chain_status);

            let parsed = x509_parser::parse_x509_certificate(&der)
                .ok()
                .and_then(|(rem, cert)| rem.is_empty().then_some(cert));

            if let Some(cert) = parsed {
                let facts = extract_certificate_facts(&der, &cert);
                if facts.is_ca {
                    metrics.certificates.ca_count += 1;
                } else {
                    metrics.certificates.leaf_count += 1;
                }
                if facts.self_issued {
                    metrics.certificates.self_issued_count += 1;
                }

                if facts.not_before_ts > now_ts {
                    metrics.expiry.not_yet_valid += 1;
                } else if facts.not_after_ts <= now_ts {
                    metrics.expiry.expired += 1;
                } else if facts.not_after_ts <= in_30_days {
                    metrics.expiry.expires_within_30_days += 1;
                } else if facts.not_after_ts <= in_90_days {
                    metrics.expiry.expires_within_90_days += 1;
                } else {
                    metrics.expiry.valid_beyond_90_days += 1;
                }

                *metrics
                    .key_algorithms
                    .entry(facts.key_algorithm_name.clone())
                    .or_insert(0) += 1;
                *metrics
                    .signature_algorithms
                    .entry(facts.signature_algorithm_name.clone())
                    .or_insert(0) += 1;

                certificates.push(CertificateReport {
                    id,
                    label,
                    fingerprint_sha256: fingerprint,
                    spki_fingerprint_sha256: facts.spki_fingerprint_sha256,
                    subject: facts.subject,
                    issuer: facts.issuer,
                    not_before: facts.not_before,
                    not_after: facts.not_after,
                    is_ca: facts.is_ca,
                    self_issued: facts.self_issued,
                    chain_status,
                    issuer_fingerprint_sha256: issuer_fingerprint,
                    chain_depth: chain_depth.map(|d| d.max(0) as usize),
                    serial_number: facts.serial_number,
                    certificate_version: facts.certificate_version,
                    der_size_bytes: facts.der_size_bytes,
                    key_algorithm: facts.key_algorithm,
                    key_algorithm_name: facts.key_algorithm_name,
                    key_size_bits: facts.key_size_bits,
                    rsa_exponent: facts.rsa_exponent,
                    signature_algorithm: facts.signature_algorithm,
                    signature_algorithm_name: facts.signature_algorithm_name,
                    extension_oids: facts.extension_oids,
                    critical_extension_oids: facts.critical_extension_oids,
                    san_dns_names: facts.san_dns_names,
                    key_usage: facts.key_usage,
                    extended_key_usage_oids: facts.extended_key_usage_oids,
                    path_len_constraint: facts.path_len_constraint,
                    findings,
                });
            } else {
                metrics.certificates.unparseable_count += 1;
                certificates.push(CertificateReport {
                    id,
                    label,
                    fingerprint_sha256: fingerprint,
                    spki_fingerprint_sha256: String::new(),
                    subject: "unparseable".into(),
                    issuer: "unparseable".into(),
                    not_before: String::new(),
                    not_after: String::new(),
                    is_ca: false,
                    self_issued: false,
                    chain_status,
                    issuer_fingerprint_sha256: issuer_fingerprint,
                    chain_depth: chain_depth.map(|d| d.max(0) as usize),
                    serial_number: String::new(),
                    certificate_version: String::new(),
                    der_size_bytes: der.len(),
                    key_algorithm: String::new(),
                    key_algorithm_name: "unparseable".into(),
                    key_size_bits: 0,
                    rsa_exponent: None,
                    signature_algorithm: String::new(),
                    signature_algorithm_name: "unparseable".into(),
                    extension_oids: Vec::new(),
                    critical_extension_oids: Vec::new(),
                    san_dns_names: Vec::new(),
                    key_usage: Vec::new(),
                    extended_key_usage_oids: Vec::new(),
                    path_len_constraint: None,
                    findings,
                });
            }
        }

        let mut grouped: BTreeMap<String, (Finding, BTreeSet<i64>, usize)> = BTreeMap::new();
        for certificate in &certificates {
            for finding in &certificate.findings {
                let entry = grouped
                    .entry(finding.code.clone())
                    .or_insert_with(|| (finding.clone(), BTreeSet::new(), 0));
                if severity_order(&finding.severity) < severity_order(&entry.0.severity) {
                    entry.0.severity = finding.severity.clone();
                }
                entry.1.insert(certificate.id);
                entry.2 += 1;
            }
        }
        let finding_summary = grouped
            .into_values()
            .map(|(finding, cert_ids, occurrences)| FindingSummary {
                severity: finding.severity,
                code: finding.code,
                occurrence_count: occurrences,
                affected_certificate_count: cert_ids.len(),
                message: finding.message,
                remediation: finding.remediation,
                classification_basis: finding.classification_basis,
                evidence: finding.evidence,
            })
            .collect();

        let status = self.status()?;
        Ok(Report {
            generated_at: chrono::Utc::now().to_rfc3339(),
            is_partial: status.is_partial,
            completion_percent: status.completion_percent,
            source: primary_source,
            source_kind: primary_kind,
            source_captured_at: primary_captured,
            sources,
            status,
            metrics,
            finding_summary,
            certificates,
        })
    }
}

fn severity_order(sev: &str) -> u8 {
    match sev {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

fn increment_severity(counts: &mut SeverityCounts, sev: &str) {
    match sev {
        "critical" => counts.critical += 1,
        "high" => counts.high += 1,
        "medium" => counts.medium += 1,
        "low" => counts.low += 1,
        _ => {}
    }
}

fn increment_chain_metric(chain: &mut ChainMetrics, status: &str) {
    match status {
        "trusted_root" => chain.trusted_root += 1,
        "chained_to_trust_store" => chain.chained_to_trust_store += 1,
        "self_signed_unanchored" => chain.self_signed_unanchored += 1,
        "chained_unanchored" => chain.chained_unanchored += 1,
        "self_signed_untrusted" => chain.self_signed_untrusted += 1,
        "chained_untrusted_root" => chain.chained_untrusted_root += 1,
        "broken_chain" => chain.broken_chain += 1,
        _ => chain.pending_or_unparseable += 1,
    }
}
