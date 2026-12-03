//! Certificate scan orchestration, progress reporting, and checkpoint management.

use ::time::OffsetDateTime;
use anyhow::{Context, Result};
use rayon::prelude::*;
use std::{
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};
use tracing::{info, warn};
use x509_parser::prelude::parse_x509_certificate;

use crate::{
    chain::{current_utc_timestamp, Blocklist, ChainValidator},
    crypto_audit::{
        audit_inventory_anomalies_with_progress, sweep_ec_small_scalars_range_with_progress,
    },
    db::{Database, RunProgress, ScanOutcome},
    engine::{builtin_finding, inspect_certificate_at},
    lua::LuaChecker,
    model::{Finding, Report},
    revocation::{evaluate_online_revocation, ExternalArtifact, ExternalFetcher},
};

pub use crate::engine::severity_rank;
pub use crate::report::{render_html, render_markdown, render_report};
pub use crate::revocation::{
    build_ocsp_request_der, check_crl_bytes_for_cert, parse_ocsp_response_status, sha1_digest,
    validate_external_url,
};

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
                let mut external_artifacts: Vec<ExternalArtifact> = Vec::new();
                if let Some(fetcher) = external_fetcher.as_ref() {
                    if let Ok((rem, parsed_cert)) = parse_x509_certificate(der) {
                        if rem.is_empty() {
                            let (online_findings, revocation_confirmed, fetched_artifacts) =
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
                            external_artifacts = fetched_artifacts;
                        }
                    }
                }

                if let Some(checker) = &lua {
                    match checker.run(der, &external_artifacts) {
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

