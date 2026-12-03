//! Certificate inspection engine, trust-chain orchestration, hardened Lua
//! policy sandbox, bounded external artifact fetcher, and report renderers.

use ::time::OffsetDateTime;
use anyhow::{Context, Result};
use der_parser::der::parse_der;
use mlua::{HookTriggers, Lua, LuaSerdeExt, SerializeOptions, StdLib};
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{IsTerminal, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex,
    },
    time::Instant,
};
use tracing::{info, warn};
use x509_parser::prelude::*;

use crate::{
    chain::{current_utc_timestamp, Blocklist, ChainValidator},
    crypto_audit::{
        audit_inventory_anomalies_with_progress, sweep_ec_small_scalars_range_with_progress,
    },
    db::{Database, RunProgress, ScanOutcome},
    engine::{builtin_finding, inspect_certificate_at},
    model::{Finding, Report},
    x509::{extract_certificate_facts, AccessDescriptionFact, ExtensionFact},
};

pub use crate::engine::{render_markdown, severity_rank};

/// Maximum size of a user-supplied Lua policy script (256 KiB).
const MAX_LUA_SOURCE_BYTES: usize = 256 * 1024;
/// Maximum Lua VM memory usage per certificate check (16 MiB).
const MAX_LUA_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum Lua VM instructions allowed per certificate check.
const MAX_LUA_INSTRUCTIONS: usize = 1_000_000;
/// Maximum serialized JSON payload returned by a Lua `check(cert)` call (64 KiB).
const MAX_LUA_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum number of findings returned by a Lua `check(cert)` call per certificate.
const MAX_LUA_FINDINGS: usize = 100;
/// Maximum external CRL/AIA artifact response body size (2 MiB).
const MAX_EXTERNAL_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;

/// Configuration for a `cert-check scan` execution.
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub trust_store: Option<String>,
    pub blocklist: Option<PathBuf>,
    pub allow_revocation_unknown: bool,
    pub fetch_external: bool,
    pub min_rsa_bits: u32,
    pub lua_check: Option<PathBuf>,
    pub rescan: bool,
    pub batch_size: usize,
    pub checkpoint_report: Option<PathBuf>,
    pub checkpoint_format: String,
    pub checkpoint_every: usize,
    pub quiet: bool,
    pub check_timeout_secs: u64,
    pub exhaustive_ec_sweep: bool,
    pub exhaustive_ec_max_scalar: u32,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            trust_store: None,
            blocklist: None,
            allow_revocation_unknown: false,
            fetch_external: false,
            min_rsa_bits: 2048,
            lua_check: None,
            rescan: false,
            batch_size: 64,
            checkpoint_report: None,
            checkpoint_format: "json".into(),
            checkpoint_every: 0,
            quiet: false,
            check_timeout_secs: 60,
            exhaustive_ec_sweep: false,
            exhaustive_ec_max_scalar: 65_535,
        }
    }
}

/// Summary returned by `scan_pending` to the CLI caller.
#[derive(Debug, Clone)]
pub struct ScanSummary {
    pub scanned: usize,
    pub total_target: usize,
    pub remaining: usize,
    pub findings: usize,
    pub errors: usize,
    pub duration_ms: u128,
    pub interrupted: bool,
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn handle_interrupt_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_interrupt_handler() {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    unsafe {
        // Set SA_RESTART=0 / simple handler via signal() so Ctrl-C/SIGTERM sets STOP_REQUESTED
        // cleanly without interrupting SQLite commits mid-batch.
        libc::signal(libc::SIGINT, handle_interrupt_signal as *const () as usize);
        libc::signal(libc::SIGTERM, handle_interrupt_signal as *const () as usize);
    }
}

struct CliProgress {
    enabled: bool,
    use_color: bool,
    is_tty: bool,
    last_bucket: Option<(String, usize)>,
    last_completed: Option<String>,
}

impl CliProgress {
    fn new(quiet: bool) -> Self {
        let is_tty = std::io::stderr().is_terminal();
        let use_color = std::env::var_os("NO_COLOR").is_none()
            && (is_tty || std::env::var("CLICOLOR_FORCE").as_deref() == Ok("1"));
        Self {
            enabled: !quiet,
            use_color,
            is_tty,
            last_bucket: None,
            last_completed: None,
        }
    }

    fn format_bar(done: usize, total: usize, width: usize) -> String {
        let total = total.max(1);
        let clamped = done.min(total);
        let filled = (clamped * width) / total;
        format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
    }

    fn finish_line(&mut self) {
        if self.enabled && self.is_tty && self.last_completed.is_none() {
            let mut err = std::io::stderr();
            let _ = writeln!(err);
            let _ = err.flush();
        }
    }

    fn write_line(&self, text: &str, final_step: bool) {
        if !self.enabled {
            return;
        }
        let mut err = std::io::stderr();
        if self.is_tty {
            if final_step {
                let _ = writeln!(err, "\r{text}\x1b[K");
            } else {
                let _ = write!(err, "\r{text}\x1b[K");
            }
            let _ = err.flush();
        } else {
            let _ = writeln!(err, "{text}");
        }
    }

    fn stage_info(&self, step: &str, message: &str) {
        if !self.enabled {
            return;
        }
        if self.use_color {
            self.write_line(&format!("\x1b[36;1m[{step}]\x1b[0m {message}"), !self.is_tty);
        } else {
            self.write_line(&format!("[{step}] {message}"), !self.is_tty);
        }
    }

    fn update_bar(
        &mut self,
        step: &str,
        label: &str,
        done: usize,
        total: usize,
        detail: &str,
        every_step_non_tty: bool,
    ) {
        if !self.enabled {
            return;
        }
        let safe_total = total.max(1);
        let clamped = done.min(safe_total);
        let pct = (clamped as f64 / safe_total as f64) * 100.0;
        let is_done = clamped >= safe_total;

        if is_done && self.last_completed.as_deref() == Some(label) {
            return;
        }
        if !self.is_tty && !every_step_non_tty && !is_done {
            let bucket = (pct as usize) / 25;
            if self
                .last_bucket
                .as_ref()
                .is_some_and(|(prev_step, prev_b)| prev_step == label && *prev_b == bucket)
            {
                return;
            }
            self.last_bucket = Some((label.to_string(), bucket));
        } else if is_done {
            self.last_bucket = Some((label.to_string(), 4));
            self.last_completed = Some(label.to_string());
        } else {
            self.last_completed = None;
        }

        let bar = Self::format_bar(clamped, safe_total, 20);
        let line = if self.use_color {
            let bar_color = if is_done { "\x1b[32m" } else { "\x1b[36m" };
            let detail_part = if detail.is_empty() {
                String::new()
            } else {
                format!(" | \x1b[2m{detail}\x1b[0m")
            };
            format!(
                "\x1b[36;1m[{step}]\x1b[0m {label:<15} {bar_color}[{bar}]\x1b[0m \x1b[1m{pct:5.1}%\x1b[0m ({clamped}/{safe_total}){detail_part}"
            )
        } else {
            let detail_part = if detail.is_empty() {
                String::new()
            } else {
                format!(" | {detail}")
            };
            format!("[{step}] {label:<15} [{bar}] {pct:5.1}% ({clamped}/{safe_total}){detail_part}")
        };
        self.write_line(&line, is_done);
    }
}

/// Write an atomic incremental checkpoint report (`<path>.tmp` -> `<path>`) so
/// downstream monitors never observe a half-written JSON/HTML file.
fn write_checkpoint_report(db: &Database, path: &Path, format: &str) -> Result<()> {
    let content = render_report(db, format)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("checkpoint.tmp");
    std::fs::write(&tmp, content)
        .with_context(|| format!("writing checkpoint report {}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .with_context(|| format!("renaming checkpoint report to {}", path.display()))?;
    Ok(())
}

/// Scan all `pending` certificates (or all certificates when `config.rescan` is true)
/// and persist findings, trust-chain outcomes, and progress checkpoints in atomic batches.
pub fn scan_pending(db: &Database, config: &ScanConfig) -> Result<ScanSummary> {
    if config.checkpoint_report.is_some()
        && !matches!(config.checkpoint_format.as_str(), "json" | "html" | "metrics")
    {
        anyhow::bail!(
            "unsupported checkpoint format '{}', use json, html, or metrics",
            config.checkpoint_format
        );
    }

    if config.rescan {
        let reset = db.reset_for_rescan()?;
        info!(certificates = reset, "reset existing certificates for rescan");
    }

    let pending = db.pending()?;
    let total_target = pending.len();
    let blocklist = Blocklist::load(config.blocklist.as_deref())?;
    let all_certs = db.all_certificates()?;
    let inventory_ders: Vec<Vec<u8>> = all_certs.iter().map(|(_, der)| der.clone()).collect();
    let total_stages = if config.exhaustive_ec_sweep { 4 } else { 3 };
    let mut progress = CliProgress::new(config.quiet);

    progress.stage_info(
        &format!("1/{total_stages}"),
        &format!("Building trust-chain graph ({} cert(s))...", all_certs.len()),
    );
    let chain_validator =
        ChainValidator::build(config.trust_store.as_deref(), &inventory_ders)?;
    progress.update_bar(
        &format!("1/{total_stages}"),
        "Trust chains",
        all_certs.len().max(1),
        all_certs.len().max(1),
        "ready",
        false,
    );

    progress.stage_info(
        &format!("2/{total_stages}"),
        "Running inventory crypto audits (Batch GCD / SPKI / ECDSA nonce)...",
    );
    let mut inventory_anomalies =
        audit_inventory_anomalies_with_progress(&all_certs, |_, done, total| {
            progress.update_bar(
                &format!("2/{total_stages}"),
                "Inventory audit",
                done,
                total,
                "Batch GCD",
                false,
            );
        });
    progress.update_bar(
        &format!("2/{total_stages}"),
        "Inventory audit",
        1,
        1,
        "complete",
        false,
    );

    if config.exhaustive_ec_sweep && !all_certs.is_empty() {
        let max_d = config.exhaustive_ec_max_scalar.max(513);
        let budget_ms = Some(config.check_timeout_secs.max(1).saturating_mul(1000));
        let sweep_total = (max_d - 512) as usize;
        let sweep = sweep_ec_small_scalars_range_with_progress(
            &all_certs,
            513,
            max_d,
            budget_ms,
            |curve, d, _| {
                let done = d.saturating_sub(512) as usize;
                progress.update_bar(
                    &format!("3/{total_stages}"),
                    &format!("{curve} sweep"),
                    done,
                    sweep_total,
                    &format!("d={d}/{max_d}"),
                    false,
                );
            },
        );
        progress.finish_line();
        for (id, hits) in sweep.matches {
            inventory_anomalies.entry(id).or_default().extend(hits);
        }
        if sweep.timed_out {
            if let Some((first_id, _)) = all_certs.first() {
                inventory_anomalies.entry(*first_id).or_default().push(builtin_finding(
                    "medium",
                    "check_timed_out",
                    format!(
                        "Exhaustive EC small-scalar sweep reached {}s timeout at d = {} and yielded cleanly.",
                        config.check_timeout_secs.max(1),
                        sweep.last_checked_d
                    ),
                    "Increase --check-timeout-secs to sweep deeper EC scalar ranges.",
                ));
            }
        }
    }
    let lua = config
        .lua_check
        .as_deref()
        .map(LuaChecker::load)
        .transpose()?;
    let external_fetcher = if config.fetch_external {
        Some(ExternalFetcher::new()?)
    } else {
        None
    };

    let policy_summary = format!(
        "min_rsa_bits={}, trust_store={}, blocklist={}, lua_check={}, allow_revocation_unknown={}, fetch_external={}",
        config.min_rsa_bits,
        config.trust_store.as_deref().unwrap_or("none"),
        config
            .blocklist
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".into()),
        config
            .lua_check
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".into()),
        config.allow_revocation_unknown,
        config.fetch_external,
    );

    let run_id = db.start_run(total_target, &policy_summary)?;
    let started = Instant::now();
    let now_ts = current_utc_timestamp();
    let batch_size = config.batch_size.max(1);
    install_interrupt_handler();

    info!(
        run_id,
        certificates = total_target,
        batch_size,
        "starting certificate scan"
    );

    let mut total_scanned = 0usize;
    let mut total_findings = 0usize;
    let mut total_errors = 0usize;
    let mut last_cert_id: Option<i64> = None;
    let mut since_last_checkpoint = 0usize;
    let mut interrupted = false;

    let pending_ids: std::collections::HashSet<i64> = pending.iter().map(|(id, _)| *id).collect();
    for (id, cross_findings) in &inventory_anomalies {
        if !pending_ids.contains(id) {
            for f in cross_findings {
                db.ensure_finding(*id, f)?;
            }
        }
    }

    if total_target == 0 {
        progress.stage_info(
            &format!("{total_stages}/{total_stages}"),
            "0 pending certificate(s) to scan (use --rescan to re-evaluate existing inventory)",
        );
    }

    for chunk in pending.chunks(batch_size) {
        if STOP_REQUESTED.load(Ordering::SeqCst) {
            interrupted = true;
            break;
        }

        let outcomes: Vec<ScanOutcome> = chunk
            .par_iter()
            .map(|(id, der)| {
                let mut findings = inspect(der, &blocklist, config);
                let chain_eval = chain_validator.evaluate(der, &blocklist, now_ts);
                findings.extend(chain_eval.findings);
                if let Some(cross) = inventory_anomalies.get(id) {
                    findings.extend(cross.clone());
                }

                let issuer_der = chain_eval
                    .issuer_fingerprint_sha256
                    .as_deref()
                    .and_then(|fp| chain_validator.cert_der(fp));
                if let Some(fetcher) = external_fetcher.as_ref() {
                    if let Ok((rem, parsed_cert)) = parse_x509_certificate(der) {
                        if rem.is_empty() {
                            let (online_findings, revocation_confirmed) =
                                evaluate_online_revocation(
                                    fetcher,
                                    &parsed_cert,
                                    issuer_der,
                                    now_ts,
                                );
                            if revocation_confirmed {
                                findings.retain(|f| f.code != "revocation_not_verified");
                            }
                            findings.extend(online_findings);
                        }
                    }
                }

                if let Some(checker) = &lua {
                    match checker.run(der, issuer_der, external_fetcher.as_ref(), now_ts) {
                        Ok(lua_findings) => findings.extend(lua_findings),
                        Err(error) => {
                            warn!(certificate_id = id, %error, "custom Lua check failed");
                            findings.push(builtin_finding(
                                "high",
                                "custom_check_error",
                                error.to_string(),
                                "Fix the custom check and rerun the scan; custom check errors are never treated as compliance.",
                            ));
                        }
                    }
                }

                ScanOutcome {
                    certificate_id: *id,
                    chain_status: chain_eval.chain_status,
                    issuer_fingerprint_sha256: chain_eval.issuer_fingerprint_sha256,
                    chain_depth: chain_eval.chain_depth,
                    findings,
                }
            })
            .collect();

        db.save_scan_batch(&outcomes)?;

        for outcome in &outcomes {
            total_scanned += 1;
            since_last_checkpoint += 1;
            last_cert_id = Some(outcome.certificate_id);
            total_findings += outcome.findings.len();
            total_errors += outcome
                .findings
                .iter()
                .filter(|f| {
                    matches!(
                        f.code.as_str(),
                        "parse_error" | "custom_check_error" | "external_artifact_unavailable"
                    )
                })
                .count();
        }

        let elapsed_ms = started.elapsed().as_millis();
        db.checkpoint_run(
            run_id,
            RunProgress {
                duration_ms: elapsed_ms,
                scanned: total_scanned,
                findings: total_findings,
                errors: total_errors,
                last_certificate_id: last_cert_id,
            },
        )?;

        if !config.quiet && total_target > 0 {
            let elapsed_secs = (elapsed_ms as f64 / 1000.0).max(0.001);
            let rate = total_scanned as f64 / elapsed_secs;
            let remaining = total_target.saturating_sub(total_scanned);
            let eta_secs = if rate > 0.0 {
                remaining as f64 / rate
            } else {
                0.0
            };
            let scan_step = format!("{total_stages}/{total_stages}");
            let detail = format!(
                "findings={total_findings} | err={total_errors} | {rate:.0}/s | eta={eta_secs:.1}s"
            );
            progress.update_bar(&scan_step, "Scanning certs", total_scanned, total_target, &detail, true);
        }

        if let Some(cp_path) = &config.checkpoint_report {
            let due = config.checkpoint_every == 0 || since_last_checkpoint >= config.checkpoint_every;
            if due {
                write_checkpoint_report(db, cp_path, &config.checkpoint_format)?;
                since_last_checkpoint = 0;
            }
        }

        if STOP_REQUESTED.load(Ordering::SeqCst) {
            interrupted = true;
            break;
        }
    }

    let duration_ms = started.elapsed().as_millis();
    let remaining = total_target.saturating_sub(total_scanned);
    let final_status = if interrupted { "interrupted" } else { "completed" };
    db.finish_run(
        run_id,
        final_status,
        RunProgress {
            duration_ms,
            scanned: total_scanned,
            findings: total_findings,
            errors: total_errors,
            last_certificate_id: last_cert_id,
        },
    )?;

    if interrupted {
        if let Some(cp_path) = &config.checkpoint_report {
            let _ = write_checkpoint_report(db, cp_path, &config.checkpoint_format);
        }
        warn!(
            run_id,
            scanned = total_scanned,
            remaining,
            "scan interrupted after checkpoint; rerun scan to resume remaining certificates"
        );
    } else {
        info!(
            run_id,
            scanned = total_scanned,
            findings = total_findings,
            errors = total_errors,
            duration_ms = duration_ms as u64,
            "certificate scan completed"
        );
    }

    Ok(ScanSummary {
        scanned: total_scanned,
        total_target,
        remaining,
        findings: total_findings,
        errors: total_errors,
        duration_ms,
        interrupted,
    })
}

/// Certificate fact table serialized into the Lua `check(cert)` sandbox.
#[derive(Debug, Serialize)]
struct LuaCertificate {
    der_hex: String,
    fingerprint_sha256: String,
    spki_fingerprint_sha256: String,
    subject: String,
    issuer: String,
    not_before: String,
    not_after: String,
    not_before_ts: i64,
    not_after_ts: i64,
    validity_days: f64,
    is_ca: bool,
    self_issued: bool,
    signature_algorithm: String,
    public_key_algorithm: String,
    serial_number: String,
    certificate_version: String,
    der_size_bytes: usize,
    key_size_bits: usize,
    rsa_exponent: Option<u64>,
    extension_oids: Vec<String>,
    critical_extension_oids: Vec<String>,
    san_dns_names: Vec<String>,
    san_ip_addresses: Vec<String>,
    san_uri_names: Vec<String>,
    san_rfc822_names: Vec<String>,
    key_usage: Vec<String>,
    extended_key_usage_oids: Vec<String>,
    path_len_constraint: Option<u32>,
    public_key_der_hex: String,
    public_key_bits_hex: String,
    signature_value_hex: String,
    signature_algorithm_parameters_hex: Option<String>,
    authority_info_access: Vec<AccessDescriptionFact>,
    crl_distribution_points: Vec<String>,
    subject_key_identifier_hex: Option<String>,
    authority_key_identifier_hex: Option<String>,
    certificate_policy_oids: Vec<String>,
    extensions: Vec<ExtensionFact>,
    private_key_available: bool,
    private_key_match: Option<bool>,
    private_key_material_exposed: bool,
    sct_timestamps: Vec<String>,
    external_artifacts: Vec<LuaExternalArtifact>,
}

/// Bounded HTTPS CRL/AIA retrieval outcome passed to Lua when `--fetch-external` is enabled.
#[derive(Debug, Clone, Serialize)]
struct LuaExternalArtifact {
    kind: String,
    url: String,
    status: String,
    http_status: Option<u16>,
    content_type: Option<String>,
    size_bytes: Option<usize>,
    sha256: Option<String>,
    error: Option<String>,
    crl_this_update: Option<String>,
    crl_next_update: Option<String>,
    crl_number: Option<String>,
    revoked_serial_count: Option<usize>,
    revoked_serial_matched: Option<bool>,
    ocsp_cert_status: Option<String>,
}

/// Shared, SSRF-hardened, per-run cached HTTPS artifact fetcher for CRL/AIA URLs.
struct ExternalFetcher {
    client: reqwest::blocking::Client,
    cache: Mutex<HashMap<String, LuaExternalArtifact>>,
    raw_crl_cache: Mutex<HashMap<String, Vec<u8>>>,
}

impl ExternalFetcher {
    fn new() -> Result<Self> {
        let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 3 {
                return attempt.error("too many redirects (limit 3)");
            }
            if let Err(reason) = validate_external_url(attempt.url()) {
                return attempt.error(reason);
            }
            attempt.follow()
        });

        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .redirect(redirect_policy)
            .build()
            .context("building external artifact HTTP client")?;

        Ok(Self {
            client,
            cache: Mutex::new(HashMap::new()),
            raw_crl_cache: Mutex::new(HashMap::new()),
        })
    }

    fn fetch_for_cert(
        &self,
        cert: &X509Certificate<'_>,
        issuer_der: Option<&[u8]>,
        now_ts: i64,
    ) -> Vec<LuaExternalArtifact> {
        let mut urls = Vec::new();
        for extension in cert.extensions() {
            match extension.parsed_extension() {
                ParsedExtension::CRLDistributionPoints(points) => {
                    for point in points.iter() {
                        if let Some(DistributionPointName::FullName(names)) =
                            point.distribution_point.as_ref()
                        {
                            for name in names {
                                if let GeneralName::URI(url) = name {
                                    urls.push(("crl".to_string(), (*url).to_string()));
                                }
                            }
                        }
                    }
                }
                ParsedExtension::AuthorityInfoAccess(aia) => {
                    for access in aia.iter() {
                        if let GeneralName::URI(url) = &access.access_location {
                            let kind = if access.access_method.to_id_string() == "1.3.6.1.5.5.7.48.1"
                            {
                                "ocsp"
                            } else {
                                "aia"
                            };
                            urls.push((kind.to_string(), (*url).to_string()));
                        }
                    }
                }
                _ => {}
            }
        }

        let issuer_cert = issuer_der
            .and_then(|d| parse_x509_certificate(d).ok())
            .filter(|(rem, _)| rem.is_empty())
            .map(|(_, c)| c);

        urls.into_iter()
            .map(|(kind, url)| {
                if kind == "ocsp" {
                    self.fetch_ocsp(&url, cert, issuer_cert.as_ref())
                } else {
                    self.fetch_cached_crl_or_aia(&kind, &url, cert, now_ts)
                }
            })
            .collect()
    }

    fn fetch_cached_crl_or_aia(
        &self,
        kind: &str,
        url: &str,
        cert: &X509Certificate<'_>,
        now_ts: i64,
    ) -> LuaExternalArtifact {
        let cache_key = format!("{kind}:{url}");
        if let Ok(guard) = self.cache.lock() {
            if let Some(cached) = guard.get(&cache_key) {
                return enrich_crl_match(cached.clone(), &self.raw_crl_cache, cert, now_ts);
            }
        }
        let (fetched, raw_crl) = fetch_one(&self.client, kind, url);
        if let Some(crl_bytes) = raw_crl {
            if let Ok(mut guard) = self.raw_crl_cache.lock() {
                guard.insert(url.to_string(), crl_bytes);
            }
        }
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(cache_key, fetched.clone());
        }
        enrich_crl_match(fetched, &self.raw_crl_cache, cert, now_ts)
    }

    fn fetch_ocsp(
        &self,
        url: &str,
        cert: &X509Certificate<'_>,
        issuer: Option<&X509Certificate<'_>>,
    ) -> LuaExternalArtifact {
        let cache_key = format!("ocsp:{url}:{}", cert.tbs_certificate.raw_serial_as_string());
        if let Ok(guard) = self.cache.lock() {
            if let Some(cached) = guard.get(&cache_key) {
                return cached.clone();
            }
        }
        let fetched = if let Some(issuer_cert) = issuer {
            fetch_ocsp_post(&self.client, url, cert, issuer_cert)
        } else {
            LuaExternalArtifact {
                kind: "ocsp".into(),
                url: url.to_string(),
                status: "endpoint_discovered".into(),
                http_status: None,
                content_type: None,
                size_bytes: None,
                sha256: None,
                error: Some("Issuer certificate unavailable in inventory/trust-store to construct OCSP CertID".into()),
                crl_this_update: None,
                crl_next_update: None,
                crl_number: None,
                revoked_serial_count: None,
                revoked_serial_matched: None,
                ocsp_cert_status: None,
            }
        };
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(cache_key, fetched.clone());
        }
        fetched
    }
}

/// Validate that an external URL embedded inside a certificate is HTTPS and does not
/// target loopback, private, link-local, or localhost destinations (SSRF mitigation).
pub fn validate_external_url(url: &reqwest::Url) -> std::result::Result<(), String> {
    if url.scheme() != "https" {
        return Err("only HTTPS external URLs are permitted".into());
    }
    let Some(host) = url.host_str() else {
        return Err("external URL is missing a host".into());
    };
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") {
        return Err("localhost external URLs are not permitted".into());
    }
    if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        if is_disallowed_ip(ip) {
            return Err(format!("non-public IP literal '{ip}' is not permitted"));
        }
    }
    Ok(())
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (seg0 & 0xfe00) == 0xfc00 // unique local fc00::/7
        }
    }
}

fn fetch_one(
    client: &reqwest::blocking::Client,
    kind: &str,
    url: &str,
) -> (LuaExternalArtifact, Option<Vec<u8>>) {
    let base = || LuaExternalArtifact {
        kind: kind.to_string(),
        url: url.to_string(),
        status: "error".into(),
        http_status: None,
        content_type: None,
        size_bytes: None,
        sha256: None,
        error: None,
        crl_this_update: None,
        crl_next_update: None,
        crl_number: None,
        revoked_serial_count: None,
        revoked_serial_matched: None,
        ocsp_cert_status: None,
    };

    let parsed = match reqwest::Url::parse(url) {
        Ok(value) => {
            if let Err(reason) = validate_external_url(&value) {
                let mut item = base();
                item.error = Some(reason);
                return (item, None);
            }
            value
        }
        Err(error) => {
            let mut item = base();
            item.error = Some(format!("invalid URL: {error}"));
            return (item, None);
        }
    };

    let response = match client
        .get(parsed)
        .send()
        .and_then(|response| response.error_for_status())
    {
        Ok(response) => response,
        Err(error) => {
            let mut item = base();
            item.error = Some(error.to_string());
            return (item, None);
        }
    };

    let mut item = base();
    item.status = "fetched".into();
    item.http_status = Some(response.status().as_u16());
    item.content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    if response.content_length().unwrap_or(0) > MAX_EXTERNAL_ARTIFACT_BYTES as u64 {
        item.status = "rejected".into();
        item.error = Some("response exceeds 2 MiB limit".into());
        return (item, None);
    }

    let bytes = match response.bytes() {
        Ok(bytes) if bytes.len() <= MAX_EXTERNAL_ARTIFACT_BYTES => bytes,
        Ok(_) => {
            item.status = "rejected".into();
            item.error = Some("response exceeds 2 MiB limit".into());
            return (item, None);
        }
        Err(error) => {
            item.status = "error".into();
            item.error = Some(error.to_string());
            return (item, None);
        }
    };

    item.size_bytes = Some(bytes.len());
    item.sha256 = Some(hex::encode(Sha256::digest(&bytes)));

    if kind == "crl" {
        if let Ok((rem, crl)) = parse_x509_crl(&bytes) {
            if rem.is_empty() {
                item.crl_this_update = Some(crl.last_update().to_string());
                item.crl_next_update = crl.next_update().map(|value| value.to_string());
                item.crl_number = crl.crl_number().map(|value| value.to_string());
                item.revoked_serial_count = Some(crl.iter_revoked_certificates().count());
                return (item, Some(bytes.to_vec()));
            }
            item.status = "fetched_unparsed".into();
            item.error = Some("fetched CRL has trailing unparsed bytes".into());
        } else {
            item.status = "fetched_unparsed".into();
            item.error = Some("fetched bytes are not a parseable X.509 CRL".into());
        }
    }

    (item, None)
}

fn enrich_crl_match(
    mut item: LuaExternalArtifact,
    raw_crl_cache: &Mutex<HashMap<String, Vec<u8>>>,
    cert: &X509Certificate<'_>,
    now_ts: i64,
) -> LuaExternalArtifact {
    if item.kind != "crl" || item.status != "fetched" {
        return item;
    }
    let crl_bytes = raw_crl_cache
        .lock()
        .ok()
        .and_then(|g| g.get(&item.url).cloned());
    if let Some(bytes) = crl_bytes {
        let (matched, is_stale) = check_crl_bytes_for_cert(&bytes, cert.tbs_certificate.raw_serial(), now_ts);
        item.revoked_serial_matched = Some(matched);
        if is_stale && item.error.is_none() {
            item.error = Some("fetched CRL nextUpdate timestamp is in the past".into());
        }
    }
    item
}

/// Evaluate downloaded CRL bytes for a certificate's raw serial number and freshness (`(revoked, stale)`).
pub fn check_crl_bytes_for_cert(crl_bytes: &[u8], serial_raw: &[u8], now_ts: i64) -> (bool, bool) {
    let Ok((rem, crl)) = parse_x509_crl(crl_bytes) else {
        return (false, false);
    };
    if !rem.is_empty() {
        return (false, false);
    }
    let target_serial = trim_leading_zeros_slice(serial_raw);
    let revoked = crl
        .iter_revoked_certificates()
        .any(|entry| trim_leading_zeros_slice(entry.raw_serial()) == target_serial);
    let stale = crl
        .next_update()
        .map(|ts| ts.timestamp() < now_ts)
        .unwrap_or(false);
    (revoked, stale)
}

fn trim_leading_zeros_slice(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|&b| b != 0) {
        Some(i) => &bytes[i..],
        None => &[],
    }
}

fn fetch_ocsp_post(
    client: &reqwest::blocking::Client,
    url: &str,
    cert: &X509Certificate<'_>,
    issuer: &X509Certificate<'_>,
) -> LuaExternalArtifact {
    let mut item = LuaExternalArtifact {
        kind: "ocsp".into(),
        url: url.to_string(),
        status: "error".into(),
        http_status: None,
        content_type: None,
        size_bytes: None,
        sha256: None,
        error: None,
        crl_this_update: None,
        crl_next_update: None,
        crl_number: None,
        revoked_serial_count: None,
        revoked_serial_matched: None,
        ocsp_cert_status: None,
    };

    let parsed = match reqwest::Url::parse(url) {
        Ok(value) => {
            if let Err(reason) = validate_external_url(&value) {
                item.error = Some(reason);
                return item;
            }
            value
        }
        Err(error) => {
            item.error = Some(format!("invalid URL: {error}"));
            return item;
        }
    };

    let req_der = build_ocsp_request_der(cert, issuer);
    let response = match client
        .post(parsed)
        .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
        .header(reqwest::header::ACCEPT, "application/ocsp-response")
        .body(req_der)
        .send()
        .and_then(|r| r.error_for_status())
    {
        Ok(r) => r,
        Err(error) => {
            item.error = Some(error.to_string());
            return item;
        }
    };

    item.http_status = Some(response.status().as_u16());
    item.content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if response.content_length().unwrap_or(0) > MAX_EXTERNAL_ARTIFACT_BYTES as u64 {
        item.status = "rejected".into();
        item.error = Some("OCSP response exceeds 2 MiB limit".into());
        return item;
    }
    let bytes = match response.bytes() {
        Ok(b) if b.len() <= MAX_EXTERNAL_ARTIFACT_BYTES => b,
        Ok(_) => {
            item.status = "rejected".into();
            item.error = Some("OCSP response exceeds 2 MiB limit".into());
            return item;
        }
        Err(error) => {
            item.error = Some(error.to_string());
            return item;
        }
    };
    item.size_bytes = Some(bytes.len());
    item.sha256 = Some(hex::encode(Sha256::digest(&bytes)));

    match parse_ocsp_response_status(&bytes) {
        Ok(status) => {
            item.status = "fetched".into();
            item.ocsp_cert_status = Some(status.clone());
            if status == "revoked" {
                item.revoked_serial_matched = Some(true);
            } else if status == "good" {
                item.revoked_serial_matched = Some(false);
            }
        }
        Err(err) => {
            item.status = "fetched_unparsed".into();
            item.error = Some(err);
        }
    }
    item
}

fn evaluate_online_revocation(
    fetcher: &ExternalFetcher,
    cert: &X509Certificate<'_>,
    issuer_der: Option<&[u8]>,
    now_ts: i64,
) -> (Vec<Finding>, bool) {
    let mut findings = Vec::new();
    let mut confirmed_clean = false;
    let artifacts = fetcher.fetch_for_cert(cert, issuer_der, now_ts);
    for art in artifacts {
        if art.revoked_serial_matched == Some(true) || art.ocsp_cert_status.as_deref() == Some("revoked") {
            findings.push(builtin_finding(
                "critical",
                "revoked_certificate",
                format!(
                    "Online revocation check ({}) confirmed certificate serial is REVOKED at {}.",
                    art.kind.to_ascii_uppercase(),
                    art.url
                ),
                "Immediately remove and replace this revoked certificate across all endpoints.",
            ));
            confirmed_clean = true;
            break;
        }
        if art.kind == "ocsp" && art.ocsp_cert_status.as_deref() == Some("good") {
            confirmed_clean = true;
        }
        if art.kind == "crl" && art.status == "fetched" && art.revoked_serial_matched == Some(false) {
            if art.error.as_deref().is_some_and(|e| e.contains("nextUpdate")) {
                findings.push(builtin_finding(
                    "medium",
                    "stale_revocation_data",
                    format!("Downloaded CRL from {} has a past nextUpdate timestamp.", art.url),
                    "Verify the CA CRL publication schedule or fail closed against stale CRL data.",
                ));
            } else {
                confirmed_clean = true;
            }
        }
    }
    (findings, confirmed_clean)
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Build an RFC 6960 DER `OCSPRequest` using SHA-1 `CertID` hashes over the issuer DN and SPKI bitstring.
pub fn build_ocsp_request_der(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) -> Vec<u8> {
    let issuer_name_hash = sha1_digest(issuer.tbs_certificate.subject.as_raw());
    let issuer_key_hash = sha1_digest(issuer.public_key().subject_public_key.data.as_ref());

    // SHA-1 OID 1.3.14.3.2.26 + NULL
    let mut sha1_alg_inner = vec![0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];
    let hash_alg = der_wrap(0x30, &sha1_alg_inner);
    sha1_alg_inner.clear();

    let mut serial_bytes = trim_leading_zeros_slice(cert.tbs_certificate.raw_serial()).to_vec();
    if serial_bytes.is_empty() {
        serial_bytes.push(0);
    } else if (serial_bytes[0] & 0x80) != 0 {
        serial_bytes.insert(0, 0);
    }

    let mut cert_id_inner = Vec::new();
    cert_id_inner.extend_from_slice(&hash_alg);
    cert_id_inner.extend_from_slice(&der_wrap(0x04, &issuer_name_hash));
    cert_id_inner.extend_from_slice(&der_wrap(0x04, &issuer_key_hash));
    cert_id_inner.extend_from_slice(&der_wrap(0x02, &serial_bytes));

    let cert_id = der_wrap(0x30, &cert_id_inner);
    let request = der_wrap(0x30, &cert_id);
    let request_list = der_wrap(0x30, &request);
    let tbs_request = der_wrap(0x30, &request_list);
    der_wrap(0x30, &tbs_request)
}

/// Parse an RFC 6960 DER `OCSPResponse` and return `"good"`, `"revoked"`, or `"unknown"`.
pub fn parse_ocsp_response_status(bytes: &[u8]) -> std::result::Result<String, String> {
    let (_, resp) = parse_der(bytes).map_err(|e| format!("invalid OCSPResponse DER: {e}"))?;
    let top = resp
        .as_sequence()
        .map_err(|_| "OCSPResponse is not a DER SEQUENCE".to_string())?;
    let resp_status = top
        .first()
        .and_then(|o| o.as_u32().ok())
        .ok_or_else(|| "missing OCSPResponse.responseStatus".to_string())?;
    if resp_status != 0 {
        return Err(format!("OCSP responder returned non-successful status={resp_status}"));
    }
    let resp_bytes_tagged = top
        .get(1)
        .ok_or_else(|| "missing OCSPResponse.responseBytes".to_string())?;
    let (_, inner_rb) = parse_der(
        resp_bytes_tagged
            .as_slice()
            .map_err(|_| "malformed OCSPResponse.responseBytes".to_string())?,
    )
    .map_err(|e| format!("malformed ResponseBytes SEQUENCE: {e}"))?;
    let rb_seq = inner_rb
        .as_sequence()
        .map_err(|_| "ResponseBytes is not a SEQUENCE".to_string())?;
    let basic_octets = rb_seq
        .get(1)
        .and_then(|o| o.as_slice().ok())
        .ok_or_else(|| "missing BasicOCSPResponse OCTET STRING".to_string())?;
    let (_, basic) =
        parse_der(basic_octets).map_err(|e| format!("invalid BasicOCSPResponse DER: {e}"))?;
    let basic_seq = basic
        .as_sequence()
        .map_err(|_| "BasicOCSPResponse is not a SEQUENCE".to_string())?;
    let tbs_seq = basic_seq
        .first()
        .and_then(|o| o.as_sequence().ok())
        .ok_or_else(|| "missing ResponseData SEQUENCE".to_string())?;

    // Optional [0] version shifts indices by 1 if present.
    let has_version = tbs_seq
        .first()
        .map(|o| o.header.raw_tag().is_some_and(|t| (t[0] & 0xdf) == 0x80))
        .unwrap_or(false);
    let responses_idx = if has_version { 3 } else { 2 };
    let responses_seq = tbs_seq
        .get(responses_idx)
        .and_then(|o| o.as_sequence().ok())
        .ok_or_else(|| "missing SingleResponse list in OCSP ResponseData".to_string())?;
    let single = responses_seq
        .first()
        .and_then(|o| o.as_sequence().ok())
        .ok_or_else(|| "OCSP ResponseData contains zero SingleResponse entries".to_string())?;
    let cert_status = single
        .get(1)
        .ok_or_else(|| "SingleResponse missing certStatus".to_string())?;
    let tag_num = cert_status.header.tag().0;
    match tag_num {
        0 => Ok("good".into()),
        1 => Ok("revoked".into()),
        2 => Ok("unknown".into()),
        other => Err(format!("unexpected OCSP certStatus context tag [{other}]")),
    }
}

/// FIPS 180-4 SHA-1 digest used exclusively for RFC 6960 OCSP `CertID` issuer hashes.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, h) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&h.to_be_bytes());
    }
    out
}

/// Restricted in-process Lua 5.4 policy runner.
struct LuaChecker {
    source: String,
}

impl LuaChecker {
    fn load(path: &std::path::Path) -> Result<Self> {
        let source = std::fs::read_to_string(path)
            .with_context(|| format!("reading Lua check {}", path.display()))?;
        if source.len() > MAX_LUA_SOURCE_BYTES {
            anyhow::bail!("Lua check is larger than 256 KiB");
        }
        if !source.contains("function check") && !source.contains("check = function") {
            anyhow::bail!("Lua check must define check(cert)");
        }
        Ok(Self { source })
    }

    fn run(
        &self,
        der: &[u8],
        issuer_der: Option<&[u8]>,
        external_fetcher: Option<&ExternalFetcher>,
        now_ts: i64,
    ) -> Result<Vec<Finding>> {
        let (rem, cert) =
            parse_x509_certificate(der).context("parsing certificate for Lua check")?;
        if !rem.is_empty() {
            anyhow::bail!("certificate has {} trailing bytes after DER structure", rem.len());
        }

        let facts = extract_certificate_facts(der, &cert);
        let external_artifacts = match external_fetcher {
            Some(fetcher) => fetcher.fetch_for_cert(&cert, issuer_der, now_ts),
            None => Vec::new(),
        };

        let validity_days = if facts.not_after_ts > facts.not_before_ts {
            (facts.not_after_ts - facts.not_before_ts) as f64 / 86_400.0
        } else {
            0.0
        };

        let input = LuaCertificate {
            der_hex: hex::encode(der),
            fingerprint_sha256: facts.fingerprint_sha256,
            spki_fingerprint_sha256: facts.spki_fingerprint_sha256,
            subject: facts.subject,
            issuer: facts.issuer,
            not_before: facts.not_before,
            not_after: facts.not_after,
            not_before_ts: facts.not_before_ts,
            not_after_ts: facts.not_after_ts,
            validity_days,
            is_ca: facts.is_ca,
            self_issued: facts.self_issued,
            signature_algorithm: facts.signature_algorithm,
            public_key_algorithm: facts.key_algorithm,
            serial_number: facts.serial_number,
            certificate_version: facts.certificate_version,
            der_size_bytes: facts.der_size_bytes,
            key_size_bits: facts.key_size_bits,
            rsa_exponent: facts.rsa_exponent,
            extension_oids: facts.extension_oids,
            critical_extension_oids: facts.critical_extension_oids,
            san_dns_names: facts.san_dns_names,
            san_ip_addresses: facts.san_ip_addresses,
            san_uri_names: facts.san_uri_names,
            san_rfc822_names: facts.san_rfc822_names,
            key_usage: facts.key_usage,
            extended_key_usage_oids: facts.extended_key_usage_oids,
            path_len_constraint: facts.path_len_constraint,
            public_key_der_hex: facts.public_key_der_hex,
            public_key_bits_hex: facts.public_key_bits_hex,
            signature_value_hex: facts.signature_value_hex,
            signature_algorithm_parameters_hex: facts.signature_algorithm_parameters_hex,
            authority_info_access: facts.authority_info_access,
            crl_distribution_points: facts.crl_distribution_points,
            subject_key_identifier_hex: facts.subject_key_identifier_hex,
            authority_key_identifier_hex: facts.authority_key_identifier_hex,
            certificate_policy_oids: facts.certificate_policy_oids,
            extensions: facts.extensions,
            // Private keys are never parsed, persisted, or exposed to Lua.
            private_key_available: false,
            private_key_match: None,
            private_key_material_exposed: false,
            sct_timestamps: facts.sct_timestamps,
            external_artifacts,
        };

        let lua = Lua::new_with(
            StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8,
            Default::default(),
        )
        .map_err(|error| anyhow::anyhow!("creating Lua runtime: {error}"))?;

        // Enforce a hard heap memory cap so scripts cannot trigger host OOM.
        let _ = lua.set_memory_limit(MAX_LUA_MEMORY_BYTES);

        // Strip dynamic code-loading / file-loading primitives from base globals.
        for name in ["dofile", "loadfile", "load", "loadstring"] {
            let _ = lua.globals().set(name, mlua::Value::Nil);
        }

        // Enforce a bounded VM instruction budget per certificate evaluation.
        let instructions = AtomicUsize::new(0);
        lua.set_hook(
            HookTriggers::new().every_nth_instruction(1000),
            move |_lua, _debug| {
                let total = instructions.fetch_add(1000, Ordering::Relaxed) + 1000;
                if total > MAX_LUA_INSTRUCTIONS {
                    Err(mlua::Error::RuntimeError(
                        "Lua instruction limit exceeded".into(),
                    ))
                } else {
                    Ok(mlua::VmState::Continue)
                }
            },
        );

        // Require text-only Lua chunks to block precompiled bytecode injection.
        lua.load(&self.source)
            .set_mode(mlua::ChunkMode::Text)
            .exec()
            .map_err(|error| anyhow::anyhow!("executing Lua check: {error}"))?;

        let check: mlua::Function = lua
            .globals()
            .get("check")
            .map_err(|error| anyhow::anyhow!("Lua check() is missing: {error}"))?;

        // Serialize Option::None as Lua `nil` rather than lightuserdata `null`,
        // so `cert.rsa_exponent ~= nil` works naturally in Lua scripts.
        let ser_opts = SerializeOptions::new().serialize_none_to_null(false);
        let input_value = lua
            .to_value_with(&input, ser_opts)
            .map_err(|error| anyhow::anyhow!("serializing Lua input: {error}"))?;

        let result: mlua::Value = check
            .call(input_value)
            .map_err(|error| anyhow::anyhow!("calling Lua check: {error}"))?;

        let json = lua
            .from_value::<serde_json::Value>(result)
            .map_err(|error| {
                anyhow::anyhow!("Lua check must return an array of findings: {error}")
            })?;
        let encoded = serde_json::to_vec(&json)?;
        if encoded.len() > MAX_LUA_OUTPUT_BYTES {
            anyhow::bail!("Lua check output is larger than 64 KiB");
        }

        let mut findings: Vec<Finding> = if json == serde_json::json!({}) {
            Vec::new()
        } else {
            serde_json::from_value(json.clone()).map_err(|error| {
                anyhow::anyhow!(
                    "Lua findings must contain severity, code, message, and remediation: {error}; output={json}"
                )
            })?
        };
        if findings.len() > MAX_LUA_FINDINGS {
            anyhow::bail!("Lua check returned more than 100 findings");
        }

        for finding in &mut findings {
            finding.severity = finding.severity.trim().to_ascii_lowercase();
            if !matches!(
                finding.severity.as_str(),
                "critical" | "high" | "medium" | "low"
            ) {
                anyhow::bail!(
                    "Lua finding '{}' has invalid severity '{}' (expected critical|high|medium|low)",
                    finding.code,
                    finding.severity
                );
            }
            if finding.code.trim().is_empty() {
                anyhow::bail!("Lua finding code must not be empty");
            }
        }

        Ok(findings)
    }
}

/// Evaluate built-in certificate posture rules on a single DER blob.
pub fn inspect(der: &[u8], blocklist: &Blocklist, config: &ScanConfig) -> Vec<Finding> {
    inspect_at(der, blocklist, config, OffsetDateTime::now_utc())
}

/// Deterministic timestamped variant of `inspect` (used by tests and `inspect`).
pub fn inspect_at(
    der: &[u8],
    blocklist: &Blocklist,
    config: &ScanConfig,
    now: OffsetDateTime,
) -> Vec<Finding> {
    inspect_certificate_at(
        der,
        blocklist,
        config.min_rsa_bits,
        config.allow_revocation_unknown,
        now,
    )
}

/// Return the highest severity rank across all persisted findings in the DB
/// (`0` = critical, `1` = high, `2` = medium, `3` = low), or `None` if no findings exist.
pub fn worst_finding_severity(report: &Report) -> Option<&'static str> {
    let mut best: Option<u8> = None;
    for item in &report.finding_summary {
        let rank = severity_rank(&item.severity);
        best = Some(best.map_or(rank, |prev| prev.min(rank)));
    }
    match best {
        Some(0) => Some("critical"),
        Some(1) => Some("high"),
        Some(2) => Some("medium"),
        Some(3) => Some("low"),
        _ => None,
    }
}

/// Render the persisted report in `json`, `html`, or `metrics` format.
pub fn render_report(db: &Database, format: &str) -> Result<String> {
    let report: Report = db.report()?;
    match format {
        "json" => Ok(serde_json::to_string_pretty(&report)?),
        "html" => Ok(render_html(&report)),
        "markdown" | "md" => Ok(render_markdown(&report)),
        "metrics" => {
            let payload = serde_json::json!({
                "generated_at": report.generated_at,
                "is_partial": report.is_partial,
                "completion_percent": report.completion_percent,
                "source": report.source,
                "source_kind": report.source_kind,
                "status": report.status,
                "metrics": report.metrics,
                "finding_summary": report.finding_summary,
            });
            Ok(serde_json::to_string_pretty(&payload)?)
        }
        other => anyhow::bail!(
            "unsupported report format '{other}', use json, html, markdown, or metrics"
        ),
    }
}

/// Render an interactive HTML report with embedded Markdown preview and copy/download controls.
pub fn render_html(report: &Report) -> String {
    let duration_str = report
        .status
        .last_run
        .as_ref()
        .map(|r| format!("{} ms", r.duration_ms))
        .unwrap_or_else(|| "n/a".into());

    let partial_banner = if report.is_partial {
        format!(
            r#"<div class="panel" style="border-left:4px solid var(--medium)"><strong>Incremental / Partial Report</strong>: {} of {} certificates scanned ({:.1}% complete, {} pending). Rerun <code>cert-check scan</code> to resume.</div>"#,
            report.status.scanned,
            report.status.imported,
            report.completion_percent,
            report.status.pending
        )
    } else {
        String::new()
    };

    let mut html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>cert-check security report</title>
<style>
:root{{--bg:#f6f8fa;--panel:#fff;--line:#d0d7de;--ink:#1f2328;--muted:#656d76;--critical:#cf222e;--high:#bc4c00;--medium:#9a6700;--low:#0969da;--ok:#1a7f37}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif}}main{{max-width:1500px;margin:auto;padding:24px}}
h1{{margin:0 0 4px;font-size:28px}}h2{{margin:0 0 14px;font-size:20px}}h3{{margin:0 0 8px;font-size:15px}}.muted{{color:var(--muted)}}.panel{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:18px;margin:18px 0;box-shadow:0 1px 2px #1f23280a}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:10px;margin:18px 0}}.card{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}}.card strong{{display:block;font-size:24px}}.card span{{color:var(--muted)}}
.critical{{color:var(--critical)}}.high{{color:var(--high)}}.medium{{color:var(--medium)}}.low{{color:var(--low)}}.ok{{color:var(--ok)}}
table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{border-bottom:1px solid var(--line);padding:9px 8px;text-align:left;vertical-align:top}}th{{background:#f6f8fa;position:sticky;top:0;cursor:pointer;white-space:nowrap}}tr:hover{{background:#f6f8fa}}
code,.mono{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}}code{{background:#eff1f3;padding:2px 4px;border-radius:4px}}.table-wrap{{overflow:auto;max-height:720px;border:1px solid var(--line);border-radius:6px}}
.finding{{border-left:4px solid var(--medium);padding:8px 12px;margin:8px 0;background:#f6f8fa}}.finding.high{{border-color:var(--high)}}.finding.critical{{border-color:var(--critical)}}.finding.low{{border-color:var(--low)}}details{{margin:8px 0}}summary{{cursor:pointer;font-weight:600;padding:5px 0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}}.kv{{margin:4px 0}}.kv b{{display:inline-block;min-width:145px}}.toolbar{{display:flex;flex-wrap:wrap;gap:8px;margin:10px 0}}.toolbar input,.toolbar select{{padding:7px;border:1px solid var(--line);border-radius:6px;background:white}}pre{{white-space:pre-wrap;background:#f6f8fa;padding:10px;overflow:auto}}
.header-bar{{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-start;gap:12px}}.btn-row{{display:flex;flex-wrap:wrap;gap:8px}}.btn{{background:#0969da;color:#fff;border:1px solid #0969da;border-radius:6px;padding:7px 12px;font-size:13px;cursor:pointer;font-weight:500}}.btn:hover{{opacity:.9}}.btn-secondary{{background:#fff;color:var(--ink);border-color:var(--line)}}
dialog{{border:1px solid var(--line);border-radius:8px;max-width:960px;width:92vw;padding:18px}}dialog::backdrop{{background:rgba(31,35,40,.45)}}.modal-head{{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap}}.md-box{{width:100%;height:62vh;font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;padding:10px;border:1px solid var(--line);border-radius:6px;background:#f6f8fa;color:var(--ink)}}.md-preview{{height:62vh;overflow:auto;padding:18px 22px;border:1px solid var(--line);border-radius:6px;background:#fff;color:var(--ink);line-height:1.55}}.md-preview h1{{font-size:21px;margin:0 0 12px;padding-bottom:8px;border-bottom:1px solid var(--line)}}.md-preview h2{{font-size:17px;margin:18px 0 8px;padding-bottom:4px;border-bottom:1px solid #eaeef2}}.md-preview h3{{font-size:14px;margin:14px 0 6px}}.md-preview p{{margin:6px 0}}.md-preview ul{{margin:6px 0 10px;padding-left:22px}}.md-preview li{{margin:4px 0}}.md-preview hr{{border:none;border-top:1px solid var(--line);margin:14px 0}}.md-preview code{{word-break:break-all}}.md-sev{{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-weight:700;letter-spacing:.02em}}.md-sev.critical{{background:#ffebe9;color:var(--critical)}}.md-sev.high{{background:#fff1e5;color:var(--high)}}.md-sev.medium{{background:#fff8c5;color:var(--medium)}}.md-sev.low{{background:#ddf4ff;color:var(--low)}}@media(max-width:700px){{main{{padding:12px}}.panel{{padding:12px}}}}
</style></head><body><main><header class="header-bar"><div><h1>Certificate security report</h1><div class="muted">Generated {}</div><div class="muted">Source: {} · kind: {} · captured: {}</div></div><div class="btn-row"><button type="button" class="btn" id="copy-md-btn" onclick="copyMarkdownReport(this)">Copy report as Markdown</button><button type="button" class="btn btn-secondary" onclick="previewMarkdownReport()">Preview Markdown</button><button type="button" class="btn btn-secondary" onclick="downloadMarkdownReport()">Download .md</button></div></header>{}
<section class="cards"><div class="card"><strong>{}</strong><span>Imported</span></div><div class="card"><strong>{}</strong><span>Scanned</span></div><div class="card"><strong>{}</strong><span>Compliant</span></div><div class="card"><strong>{}</strong><span>Findings</span></div><div class="card"><strong>{}</strong><span>Pending</span></div><div class="card"><strong>{}</strong><span>Unique rules</span></div><div class="card"><strong>{}</strong><span>Last scan</span></div></section>"#,
        escape_html(&report.generated_at),
        source_html(&report.source),
        escape_html(&report.source_kind),
        escape_html(&report.source_captured_at),
        partial_banner,
        report.status.imported,
        report.status.scanned,
        report.metrics.certificates.compliant_count,
        report.status.findings,
        report.status.pending,
        report.finding_summary.len(),
        escape_html(&duration_str),
    );

    // Posture metrics panel
    let m = &report.metrics;
    let alg_summary = m
        .key_algorithms
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ");
    let sig_summary = m
        .signature_algorithms
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join(", ");

    html.push_str(&format!(
        r#"<section class="panel"><h2>Posture metrics</h2><div class="grid">
<div><h3>Findings by severity</h3><div class="kv"><b>Critical</b><span class="critical">{} occurrences ({} certs)</span></div><div class="kv"><b>High</b><span class="high">{} occurrences ({} certs)</span></div><div class="kv"><b>Medium</b><span class="medium">{} occurrences ({} certs)</span></div><div class="kv"><b>Low</b><span class="low">{} occurrences ({} certs)</span></div></div>
<div><h3>Validity horizon</h3><div class="kv"><b>Expired</b>{}</div><div class="kv"><b>Not yet valid</b>{}</div><div class="kv"><b>&le; 30 days</b>{}</div><div class="kv"><b>31–90 days</b>{}</div><div class="kv"><b>&gt; 90 days</b>{}</div></div>
<div><h3>Trust-chain posture</h3><div class="kv"><b>Trusted root</b>{}</div><div class="kv"><b>Chained (store)</b>{}</div><div class="kv"><b>Self-signed (unanchored)</b>{}</div><div class="kv"><b>Chained (unanchored)</b>{}</div><div class="kv"><b>Untrusted</b>{}</div><div class="kv"><b>Broken chain</b>{}</div></div>
<div><h3>Algorithms</h3><div class="kv"><b>Keys</b>{}</div><div class="kv"><b>Signatures</b>{}</div></div>
</div></section>"#,
        m.severity_occurrences.critical,
        m.affected_certificates_by_severity.critical,
        m.severity_occurrences.high,
        m.affected_certificates_by_severity.high,
        m.severity_occurrences.medium,
        m.affected_certificates_by_severity.medium,
        m.severity_occurrences.low,
        m.affected_certificates_by_severity.low,
        m.expiry.expired,
        m.expiry.not_yet_valid,
        m.expiry.expires_within_30_days,
        m.expiry.expires_within_90_days,
        m.expiry.valid_beyond_90_days,
        m.chain.trusted_root,
        m.chain.chained_to_trust_store,
        m.chain.self_signed_unanchored,
        m.chain.chained_unanchored,
        m.chain.self_signed_untrusted + m.chain.chained_untrusted_root,
        m.chain.broken_chain,
        escape_html(&alg_summary),
        escape_html(&sig_summary),
    ));

    html.push_str(r#"<section class="panel"><h2>Executive summary</h2>"#);
    if report.finding_summary.is_empty() {
        html.push_str(r#"<p class="ok"><strong>No findings recorded.</strong></p>"#);
    } else {
        html.push_str(r#"<div class="table-wrap"><table id="summary"><thead><tr><th data-type="severity">Severity</th><th data-type="text">Code</th><th data-type="number">Occurrences</th><th data-type="number">Certificates</th><th data-type="text">Meaning</th><th data-type="text">Action and evidence</th></tr></thead><tbody>"#);
        let mut summaries: Vec<_> = report.finding_summary.iter().collect();
        summaries.sort_by_key(|item| severity_rank(&item.severity));
        for item in summaries {
            html.push_str(&format!(
                r#"<tr><td class="{}">{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}<details><summary>Classification basis and evidence</summary><p>{}</p><ul>{}</ul></details></td></tr>"#,
                escape_html(&item.severity), escape_html(&item.severity.to_uppercase()),
                escape_html(&item.code), item.occurrence_count, item.affected_certificate_count,
                escape_html(&item.message), escape_html(&item.remediation),
                escape_html(&item.classification_basis),
                item.evidence.iter().map(|e| format!("<li>{}</li>", escape_html(e))).collect::<String>()
            ));
        }
        html.push_str("</tbody></table></div>");
    }

    html.push_str(r#"</section><section class="panel"><h2>Certificate inventory</h2>
<div class="toolbar"><input id="cert-filter" placeholder="Filter subject, issuer, fingerprint..." oninput="filterCertificates()"><select id="severity-filter" onchange="filterCertificates()"><option value="">All severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option><option>none</option></select><select id="chain-filter" onchange="filterCertificates()"><option value="">All chain states</option><option>trusted_root</option><option>chained_to_trust_store</option><option>self_signed_unanchored</option><option>chained_unanchored</option><option>self_signed_untrusted</option><option>chained_untrusted_root</option><option>broken_chain</option></select></div>
<div class="table-wrap"><table id="certificates"><thead><tr><th data-type="number">ID</th><th data-type="text">Subject</th><th data-type="text">Issuer</th><th data-type="date">Validity</th><th data-type="text">Key</th><th data-type="text">Signature</th><th data-type="text">Chain</th><th data-type="text">CA</th><th data-type="number">Findings</th><th>Technical details</th></tr></thead><tbody>"#);

    for certificate in &report.certificates {
        let highest = certificate
            .findings
            .iter()
            .min_by_key(|f| severity_rank(&f.severity))
            .map(|f| f.severity.as_str())
            .unwrap_or("none");
        let badge_class = if highest == "none" { "ok" } else { highest };

        let finding_rows = certificate.findings.iter().map(|finding| format!(
            r#"<div class="finding {}"><strong>{}</strong> <code>{}</code><br>{}<br><span class="muted">Action: {}</span><details><summary>Basis and evidence</summary><p>{}</p><ul>{}</ul></details></div>"#,
            escape_html(&finding.severity), escape_html(&finding.severity.to_uppercase()),
            escape_html(&finding.code), escape_html(&finding.message), escape_html(&finding.remediation),
            escape_html(&finding.classification_basis),
            finding.evidence.iter().map(|e| format!("<li>{}</li>", escape_html(e))).collect::<String>()
        )).collect::<String>();

        html.push_str(&format!(
            r#"<tr data-severity="{}" data-chain="{}" data-search="{}"><td>{}</td><td>{}</td><td>{}</td><td data-sort="{}"><span>{}</span><br><span class="muted">to {}</span></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td class="{}">{}</td><td><details><summary>Inspect</summary><div class="grid"><div class="kv"><b>Fingerprint</b><span class="mono">{}</span></div><div class="kv"><b>SPKI SHA-256</b><span class="mono">{}</span></div><div class="kv"><b>Issuer FP</b><span class="mono">{}</span></div><div class="kv"><b>Serial</b><span class="mono">{}</span></div><div class="kv"><b>Validity</b>{} to {}</div><div class="kv"><b>DER size</b>{} bytes</div><div class="kv"><b>RSA exponent</b>{}</div><div class="kv"><b>Path length</b>{}</div><div class="kv"><b>Extensions</b>{}</div><div class="kv"><b>Critical extensions</b>{}</div><div class="kv"><b>DNS SANs</b>{}</div><div class="kv"><b>Key Usage</b>{}</div><div class="kv"><b>Extended Key Usage</b>{}</div></div>{}<details><summary>Raw certificate facts</summary><pre>{}</pre></details></details></td></tr>"#,
            escape_html(highest),
            escape_html(&certificate.chain_status),
            escape_html(&format!("{} {} {} {}", certificate.subject, certificate.issuer, certificate.fingerprint_sha256, certificate.spki_fingerprint_sha256)),
            certificate.id,
            escape_html(&certificate.subject),
            escape_html(&certificate.issuer),
            escape_html(&certificate.not_after),
            escape_html(&certificate.not_before),
            escape_html(&certificate.not_after),
            escape_html(&certificate.key_algorithm_name),
            escape_html(&certificate.signature_algorithm_name),
            escape_html(&certificate.chain_status),
            certificate.is_ca,
            escape_html(badge_class),
            certificate.findings.len(),
            escape_html(&certificate.fingerprint_sha256),
            escape_html(&certificate.spki_fingerprint_sha256),
            escape_html(certificate.issuer_fingerprint_sha256.as_deref().unwrap_or("n/a")),
            escape_html(&certificate.serial_number),
            escape_html(&certificate.not_before),
            escape_html(&certificate.not_after),
            certificate.der_size_bytes,
            certificate.rsa_exponent.map(|v| v.to_string()).unwrap_or_else(|| "n/a".into()),
            certificate.path_len_constraint.map(|v| v.to_string()).unwrap_or_else(|| "n/a".into()),
            escape_html(&certificate.extension_oids.join(", ")),
            escape_html(&certificate.critical_extension_oids.join(", ")),
            escape_html(&certificate.san_dns_names.join(", ")),
            escape_html(&certificate.key_usage.join(", ")),
            escape_html(&certificate.extended_key_usage_oids.join(", ")),
            finding_rows,
            escape_html(&serde_json::to_string_pretty(certificate).unwrap_or_default())
        ));
    }

    let markdown_json = serde_json::to_string(&render_markdown(report))
        .unwrap_or_else(|_| "\"\"".into())
        .replace('<', "\\u003c")
        .replace('>', "\\u003e");
    html.push_str(&format!(
        r#"</tbody></table></div></section><footer class="muted">Click table headers to sort. Use the filter, severity, and chain selectors, then expand technical details as needed.</footer>
<dialog id="md-dialog"><div class="modal-head"><strong>Markdown Report (Ready for AWS / Vendor Disclosure)</strong><div class="btn-row"><button type="button" class="btn btn-secondary" id="md-toggle-view" onclick="toggleMarkdownView()">View Raw Markdown</button><button type="button" class="btn" id="md-dialog-copy" onclick="copyMarkdownReport(this)">Copy to clipboard</button><button type="button" class="btn btn-secondary" onclick="downloadMarkdownReport()">Download .md</button><button type="button" class="btn btn-secondary" onclick="document.getElementById('md-dialog').close()">Close</button></div></div><div id="md-dialog-rendered" class="md-preview"></div><textarea id="md-dialog-text" class="md-box" readonly hidden></textarea></dialog>
<script id="report-markdown" type="application/json">{markdown_json}</script>
<script>
const REPORT_MARKDOWN = JSON.parse(document.getElementById('report-markdown').textContent);
function escapeHtmlStr(s){{return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}}
function formatMdInline(raw){{const tokens=[];const escaped=escapeHtmlStr(raw).replace(/`([^`]+)`/g,(_,c)=>{{const idx=tokens.length;tokens.push('<code>'+c+'</code>');return '\u0000CODE'+idx+'\u0000';}});let out=escaped.replace(/\*\*([^*]+)\*\*/g,'<strong>$1</strong>').replace(/\[(CRITICAL|HIGH|MEDIUM|LOW)\]/g,(_,s)=>'<span class="md-sev '+s.toLowerCase()+'">'+s+'</span>').replace(/(https?:\/\/[^\s<)]+)/g,'<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>');return out.replace(/\u0000CODE(\d+)\u0000/g,(_,i)=>tokens[Number(i)]);}}
function renderMarkdownHtml(md){{const lines=String(md).split(/\r?\n/);const out=[];const stack=[];function closeLists(targetIndent){{while(stack.length>0&&stack[stack.length-1]>=targetIndent){{out.push('</ul>');stack.pop();}}}}for(const line of lines){{if(!line.trim()){{closeLists(-1);continue;}}if(/^---+$/.test(line.trim())){{closeLists(-1);out.push('<hr>');continue;}}const hm=/^(#{{1,3}})\s+(.*)$/.exec(line);if(hm){{closeLists(-1);const lvl=hm[1].length;out.push('<h'+lvl+'>'+formatMdInline(hm[2])+'</h'+lvl+'>');continue;}}const lm=/^(\s*)[-*]\s+(.*)$/.exec(line);if(lm){{const indent=lm[1].length;if(stack.length===0||indent>stack[stack.length-1]){{out.push('<ul>');stack.push(indent);}}else if(indent<stack[stack.length-1]){{while(stack.length>0&&stack[stack.length-1]>indent){{out.push('</ul>');stack.pop();}}if(stack.length===0||stack[stack.length-1]<indent){{out.push('<ul>');stack.push(indent);}}}}out.push('<li>'+formatMdInline(lm[2])+'</li>');continue;}}closeLists(-1);out.push('<p>'+formatMdInline(line)+'</p>');}}closeLists(-1);return out.join('\n');}}
function setMarkdownPreviewMode(showRaw){{const rendered=document.getElementById('md-dialog-rendered');const ta=document.getElementById('md-dialog-text');const btn=document.getElementById('md-toggle-view');rendered.hidden=showRaw;ta.hidden=!showRaw;btn.textContent=showRaw?'View Rendered':'View Raw Markdown';if(showRaw){{ta.focus();ta.select();}}}}
function toggleMarkdownView(){{const ta=document.getElementById('md-dialog-text');setMarkdownPreviewMode(ta.hidden);}}
function fallbackCopy(text){{const ta=document.createElement('textarea');ta.value=text;ta.style.position='fixed';ta.style.left='-9999px';document.body.appendChild(ta);ta.select();let ok=false;try{{ok=document.execCommand('copy');}}catch(_){{ok=false;}}document.body.removeChild(ta);return ok;}}
async function copyMarkdownReport(btn){{let ok=false;if(navigator.clipboard&&window.isSecureContext){{try{{await navigator.clipboard.writeText(REPORT_MARKDOWN);ok=true;}}catch(_){{ok=false;}}}}if(!ok){{ok=fallbackCopy(REPORT_MARKDOWN);}}const orig=btn.textContent;btn.textContent=ok?'Copied Markdown!':'Open Preview to copy';if(!ok){{previewMarkdownReport();}}setTimeout(()=>{{btn.textContent=orig;}},2200);}}
function previewMarkdownReport(){{const dlg=document.getElementById('md-dialog');const ta=document.getElementById('md-dialog-text');const rendered=document.getElementById('md-dialog-rendered');ta.value=REPORT_MARKDOWN;rendered.innerHTML=renderMarkdownHtml(REPORT_MARKDOWN);setMarkdownPreviewMode(false);if(typeof dlg.showModal==='function'){{dlg.showModal();}}else{{dlg.setAttribute('open','open');}}}}
function downloadMarkdownReport(){{const blob=new Blob([REPORT_MARKDOWN+'\n'],{{type:'text/markdown;charset=utf-8'}});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='cert-check-report.md';document.body.appendChild(a);a.click();document.body.removeChild(a);URL.revokeObjectURL(url);}}
function severityRank(v){{return ({{critical:0,high:1,medium:2,low:3,none:4}})[v]??5}}
function filterCertificates(){{const q=document.getElementById('cert-filter').value.toLowerCase(),s=document.getElementById('severity-filter').value,c=document.getElementById('chain-filter').value;document.querySelectorAll('#certificates tbody tr').forEach(r=>{{r.hidden=(q&&!r.dataset.search.toLowerCase().includes(q))||(s&&r.dataset.severity!==s)||(c&&r.dataset.chain!==c)}})}}
document.querySelectorAll('table').forEach(table=>table.querySelectorAll('th[data-type]').forEach((th,i)=>th.addEventListener('click',()=>{{const body=table.tBodies[0],rows=[...body.rows],type=th.dataset.type,dir=th.dataset.dir==='asc'?'desc':'asc';th.dataset.dir=dir;rows.sort((a,b)=>{{let x=a.cells[i].dataset.sort||a.cells[i].innerText.trim(),y=b.cells[i].dataset.sort||b.cells[i].innerText.trim();if(type==='number'){{x=Number(x)||0;y=Number(y)||0}}else if(type==='severity'){{x=severityRank(x.toLowerCase());y=severityRank(y.toLowerCase())}}else{{x=x.toLowerCase();y=y.toLowerCase()}}return (x>y?1:x<y?-1:0)*(dir==='asc'?1:-1)}});rows.forEach(r=>body.appendChild(r))}})));
</script></main></body></html>"#
    ));
    html
}

fn source_html(source: &str) -> String {
    let escaped = escape_html(source);
    if source.starts_with("https://") || source.starts_with("http://") {
        format!(r#"<a href="{escaped}" target="_blank" rel="noopener noreferrer">{escaped}</a>"#)
    } else {
        escaped
    }
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
