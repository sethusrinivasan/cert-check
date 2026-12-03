//! Core serializable data structures shared across ingestion, scanning,
//! SQLite persistence, and JSON/HTML/metrics reporting.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Raw certificate input normalized to DER bytes with an origin label.
#[derive(Debug, Clone)]
pub struct CertificateInput {
    /// Human-readable origin label (file path, URL, stdin, or bundle entry).
    pub label: String,
    /// Raw DER-encoded X.509 certificate bytes.
    pub der: Vec<u8>,
}

/// Summary of the persisted SQLite inventory and latest scan run.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub imported: i64,
    pub scanned: i64,
    pub pending: i64,
    pub findings: i64,
    pub is_partial: bool,
    pub completion_percent: f64,
    pub total_runs: i64,
    pub last_run: Option<ScanRunMetrics>,
}

/// Telemetry for a single `scan` execution recorded in `scan_runs`.
#[derive(Debug, Clone, Serialize)]
pub struct ScanRunMetrics {
    pub id: i64,
    pub status: String,
    pub started_at: String,
    pub last_checkpoint_at: Option<String>,
    pub completed_at: Option<String>,
    pub duration_ms: i64,
    pub target_count: i64,
    pub scanned: i64,
    pub findings: i64,
    pub errors: i64,
    pub last_certificate_id: Option<i64>,
    pub certs_per_second: f64,
    pub policy_summary: String,
}

/// Top-level canonical JSON report emitted by `cert-check report`.
#[derive(Debug, Serialize)]
pub struct Report {
    pub generated_at: String,
    pub is_partial: bool,
    pub completion_percent: f64,
    pub source: String,
    pub source_kind: String,
    pub source_captured_at: String,
    pub sources: Vec<SourceProvenance>,
    pub status: Status,
    pub metrics: ReportMetrics,
    pub finding_summary: Vec<FindingSummary>,
    pub certificates: Vec<CertificateReport>,
}

/// Distinct ingestion source provenance tracked in SQLite.
#[derive(Debug, Clone, Serialize)]
pub struct SourceProvenance {
    pub source: String,
    pub source_kind: String,
    pub captured_at: String,
    pub certificate_count: i64,
}

/// Aggregated posture, algorithm, expiry, and chain metrics across the inventory.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ReportMetrics {
    pub severity_occurrences: SeverityCounts,
    pub affected_certificates_by_severity: SeverityCounts,
    pub certificates: CertificatePopulationMetrics,
    pub expiry: ExpiryMetrics,
    pub chain: ChainMetrics,
    pub key_algorithms: BTreeMap<String, usize>,
    pub signature_algorithms: BTreeMap<String, usize>,
}

/// Finding or certificate counts broken down by severity tier.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

/// High-level population breakdown of imported certificates.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CertificatePopulationMetrics {
    pub total: usize,
    pub ca_count: usize,
    pub leaf_count: usize,
    pub self_issued_count: usize,
    pub unparseable_count: usize,
    pub compliant_count: usize,
}

/// Validity-horizon distribution relative to the report generation timestamp.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ExpiryMetrics {
    pub expired: usize,
    pub not_yet_valid: usize,
    pub expires_within_30_days: usize,
    pub expires_within_90_days: usize,
    pub valid_beyond_90_days: usize,
}

/// Trust-chain validation state distribution.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ChainMetrics {
    pub trusted_root: usize,
    pub chained_to_trust_store: usize,
    pub self_signed_unanchored: usize,
    pub chained_unanchored: usize,
    pub self_signed_untrusted: usize,
    pub chained_untrusted_root: usize,
    pub broken_chain: usize,
    pub pending_or_unparseable: usize,
}

/// Unique-by-code summary entry for executive and machine triage.
#[derive(Debug, Serialize)]
pub struct FindingSummary {
    pub severity: String,
    pub code: String,
    pub occurrence_count: usize,
    pub affected_certificate_count: usize,
    pub message: String,
    pub remediation: String,
    pub classification_basis: String,
    pub evidence: Vec<String>,
}

/// Normalized facts, trust-chain classification, and findings for one certificate.
#[derive(Debug, Serialize)]
pub struct CertificateReport {
    pub id: i64,
    pub label: String,
    pub fingerprint_sha256: String,
    pub spki_fingerprint_sha256: String,
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub is_ca: bool,
    pub self_issued: bool,
    pub chain_status: String,
    pub issuer_fingerprint_sha256: Option<String>,
    pub chain_depth: Option<usize>,
    pub serial_number: String,
    pub certificate_version: String,
    pub der_size_bytes: usize,
    pub key_algorithm: String,
    pub key_algorithm_name: String,
    pub key_size_bits: usize,
    pub rsa_exponent: Option<u64>,
    pub signature_algorithm: String,
    pub signature_algorithm_name: String,
    pub extension_oids: Vec<String>,
    pub critical_extension_oids: Vec<String>,
    pub san_dns_names: Vec<String>,
    pub key_usage: Vec<String>,
    pub extended_key_usage_oids: Vec<String>,
    pub path_len_constraint: Option<u32>,
    pub findings: Vec<Finding>,
}

/// Individual security or policy finding bound to a scanned certificate.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Finding {
    pub severity: String,
    pub code: String,
    pub message: String,
    pub remediation: String,
    #[serde(default = "default_classification_basis")]
    pub classification_basis: String,
    #[serde(default)]
    pub evidence: Vec<String>,
}

fn default_classification_basis() -> String {
    "User-defined policy finding; review the custom check and its governing policy.".into()
}
