//! CLI entrypoint for `cert-check`: ingest certificate material, execute
//! resumable posture and trust-chain scans, inspect status, and render reports.

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::{io::IsTerminal, path::PathBuf};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

use cert_check::aws::{
    collect_aws_certificates, format_permission_gaps, setup_guide_text, AwsScanOptions, AwsService,
};
use cert_check::bundle::{load_source_with_cache, DownloadCacheConfig};
use cert_check::db::Database;
use cert_check::mcp::run_stdio_mcp_server;
use cert_check::scanner::{self, render_report, severity_rank, worst_finding_severity, ScanConfig};
use cert_check::web::serve;

/// Minimum severity level that causes `scan` or `report` to exit non-zero.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum FailOnSeverity {
    Critical,
    High,
    Medium,
    Low,
}

impl FailOnSeverity {
    fn rank(self) -> u8 {
        match self {
            FailOnSeverity::Critical => 0,
            FailOnSeverity::High => 1,
            FailOnSeverity::Medium => 2,
            FailOnSeverity::Low => 3,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "cert-check",
    version,
    about = "Resumable certificate and trust-chain security posture scanner",
    after_help = "Examples:\n  cert-check ingest samples/rds-global-bundle.pem --source-kind aws-rds\n  cert-check scan --allow-revocation-unknown --blocklist policies/distrusted-cas.txt --lua-check checks/deep-posture.lua\n  cert-check scan --rescan --exhaustive-ec-sweep --check-timeout-secs 60\n  cert-check report --format html --output report.html\n  cert-check serve --port 8080\n  cert-check mcp"
)]
struct Cli {
    /// Path to the SQLite inventory and findings database.
    #[arg(long, default_value = "cert-check.sqlite", global = true)]
    db: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Import certificates from a file, directory, URL, stdin, or JSON bundle.
    Ingest {
        /// File path, directory, HTTP(S) URL, or `-` for stdin.
        source: String,
        /// Source classification recorded in report provenance (e.g., aws-rds, mozilla, manual).
        #[arg(long, default_value = "manual")]
        source_kind: String,
        /// Canonical source URL or provenance reference for reports.
        #[arg(long)]
        source_reference: Option<String>,
        /// Override directory used to cache downloaded HTTP(S) certificate bundles.
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Maximum age in hours before cached downloaded bundles are re-downloaded (default: 24).
        #[arg(long, default_value_t = 24)]
        cache_ttl_hours: u64,
        /// Force re-download of HTTP(S) bundles even if a cached copy is younger than TTL.
        #[arg(long)]
        refresh: bool,
        /// Disable local caching for HTTP(S) bundle downloads.
        #[arg(long)]
        no_cache: bool,
    },
    /// Scan pending certificates (or all certificates with --rescan) and persist findings.
    Scan {
        /// Trusted root CA bundle (file, directory, URL, or JSON) for chain validation.
        #[arg(long)]
        trust_store: Option<String>,
        /// File containing distrusted certificate or `spki:<sha256>` digests (one per line).
        #[arg(long)]
        blocklist: Option<PathBuf>,
        /// Restricted Lua script containing check(cert) -> findings.
        #[arg(long)]
        lua_check: Option<PathBuf>,
        /// Suppress the `revocation_not_verified` finding during offline scans.
        #[arg(long)]
        allow_revocation_unknown: bool,
        /// Fetch bounded HTTPS CRL/AIA artifacts referenced by certificates for Lua checks.
        #[arg(long)]
        fetch_external: bool,
        /// Minimum acceptable RSA public key modulus size in bits.
        #[arg(long, default_value_t = 2048)]
        min_rsa_bits: u32,
        /// Reset previously scanned certificates and re-evaluate the full inventory.
        #[arg(long)]
        rescan: bool,
        /// Number of certificates persisted per SQLite transaction batch.
        #[arg(long, default_value_t = 64)]
        batch_size: usize,
        /// Periodically write an atomic incremental report snapshot during long scans.
        #[arg(long)]
        checkpoint_report: Option<PathBuf>,
        /// Format for --checkpoint-report: json, html, or metrics.
        #[arg(long, default_value = "json")]
        checkpoint_format: String,
        /// Write a checkpoint snapshot after at least this many certificates (0 = every batch).
        #[arg(long, default_value_t = 0)]
        checkpoint_every: usize,
        /// Suppress per-batch progress lines on stderr.
        #[arg(long)]
        quiet: bool,
        /// Per-check wall-clock timeout budget in seconds (default 60).
        #[arg(long, default_value_t = 60)]
        check_timeout_secs: u64,
        /// Exhaustively sweep NIST P-256 and P-384 keys for small scalars d > 512 (CVE-2026-111943 class).
        #[arg(long)]
        exhaustive_ec_sweep: bool,
        /// Upper scalar bound when --exhaustive-ec-sweep is enabled.
        #[arg(long, default_value_t = 65_535)]
        exhaustive_ec_max_scalar: u32,
        /// Exit non-zero if any persisted finding meets or exceeds this severity.
        #[arg(long, value_enum)]
        fail_on: Option<FailOnSeverity>,
    },
    /// Generate a report from the persisted scan (json, html, markdown, or metrics).
    Report {
        /// Output format: json, html, markdown, or metrics.
        #[arg(long, default_value = "json")]
        format: String,
        /// Destination file path (prints to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Suppress status messages on stderr when writing --output.
        #[arg(long)]
        quiet: bool,
        /// Exit non-zero if any persisted finding meets or exceeds this severity.
        #[arg(long, value_enum)]
        fail_on: Option<FailOnSeverity>,
    },
    /// Show resumable scan status and latest scan-run metrics.
    Status,
    /// Optional passwordless scan of AWS account Trust Stores and certificates only (OIDC/IAM; no access keys).
    AwsScan(Box<AwsScanArgs>),
    /// Run a local MCP (Model Context Protocol) JSON-RPC 2.0 server over stdio for AI agents.
    Mcp,
    /// Run a local Web UI, JSON API, and Streamable HTTP MCP server (`POST /mcp`).
    Serve {
        /// Bind address for the HTTP server.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Port for the HTTP server.
        #[arg(long, default_value_t = 8080)]
        port: u16,
    },
}

#[derive(Args)]
struct AwsScanArgs {
    /// Print step-by-step OIDC and least-privilege IAM setup instructions and exit.
    #[arg(long)]
    setup_guide: bool,
    /// AWS CLI profile configured with `aws login`, `aws sso login`, or `role_arn`+`web_identity_token_file`.
    #[arg(long)]
    profile: Option<String>,
    /// AWS region to scan (for regional ELBv2, Roles Anywhere, ACM, and ACM-PCA endpoints).
    #[arg(long)]
    region: Option<String>,
    /// IAM Role ARN to assume via OIDC web identity federation (requires --web-identity-token-file).
    #[arg(long)]
    role_arn: Option<String>,
    /// Path to signed OIDC JWT token file for `AssumeRoleWithWebIdentity`.
    #[arg(long)]
    web_identity_token_file: Option<PathBuf>,
    /// Target a local AWS Emulator endpoint (https://127.0.0.1:9297 by default).
    #[arg(long)]
    emulator: bool,
    /// Custom AWS endpoint URL (e.g. https://127.0.0.1:9297 for aws/aws-emulator).
    #[arg(long)]
    endpoint_url: Option<String>,
    /// Custom CA bundle PEM file for verifying AWS or emulator HTTPS endpoints.
    #[arg(long)]
    ca_bundle: Option<PathBuf>,
    /// Comma-separated AWS services to inspect (default: elbv2,rolesanywhere,acm,acm-pca,iam).
    #[arg(long, value_delimiter = ',')]
    services: Vec<AwsService>,
    /// Fail if any requested AWS service is blocked by IAM permissions.
    #[arg(long)]
    strict_permissions: bool,
    /// Optional external trusted root CA bundle (file, directory, URL, or JSON) for chain validation.
    #[arg(long)]
    trust_store: Option<String>,
    /// File containing distrusted certificate or `spki:<sha256>` digests (one per line).
    #[arg(long)]
    blocklist: Option<PathBuf>,
    /// Restricted Lua script containing check(cert) -> findings.
    #[arg(long)]
    lua_check: Option<PathBuf>,
    /// Suppress the `revocation_not_verified` finding during offline scans.
    #[arg(long)]
    allow_revocation_unknown: bool,
    /// Fetch bounded HTTPS CRL/AIA artifacts referenced by certificates for Lua checks.
    #[arg(long)]
    fetch_external: bool,
    /// Minimum acceptable RSA public key modulus size in bits.
    #[arg(long, default_value_t = 2048)]
    min_rsa_bits: u32,
    /// Number of certificates persisted per SQLite transaction batch.
    #[arg(long, default_value_t = 64)]
    batch_size: usize,
    /// Periodically write an atomic incremental report snapshot during long scans.
    #[arg(long)]
    checkpoint_report: Option<PathBuf>,
    /// Format for --checkpoint-report: json, html, or metrics.
    #[arg(long, default_value = "json")]
    checkpoint_format: String,
    /// Write a checkpoint snapshot after at least this many certificates (0 = every batch).
    #[arg(long, default_value_t = 0)]
    checkpoint_every: usize,
    /// Suppress per-batch progress lines on stderr.
    #[arg(long)]
    quiet: bool,
    /// Output report format: json, html, or metrics.
    #[arg(long, default_value = "json")]
    format: String,
    /// Destination report file path (prints summary + report to stdout when omitted).
    #[arg(long)]
    output: Option<PathBuf>,
    /// Exit non-zero if any persisted finding meets or exceeds this severity.
    #[arg(long, value_enum)]
    fail_on: Option<FailOnSeverity>,
}

fn main() -> Result<()> {
    let stderr_color = color_enabled(std::io::stderr().is_terminal());
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(stderr_color)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("cert_check=info")),
        )
        .with_target(false)
        .compact()
        .init();
    let cli = Cli::parse();
    let stdout_color = color_enabled(std::io::stdout().is_terminal());

    match cli.command {
        Command::Ingest {
            source,
            source_kind,
            source_reference,
            cache_dir,
            cache_ttl_hours,
            refresh,
            no_cache,
        } => {
            let db = Database::open(&cli.db)?;
            let mut cache = DownloadCacheConfig {
                ttl: Duration::from_secs(cache_ttl_hours.saturating_mul(3600)),
                force_refresh: refresh,
                ..Default::default()
            };
            if no_cache {
                cache.cache_dir = None;
            } else if let Some(dir) = cache_dir {
                cache.cache_dir = Some(dir);
            }
            let certs = load_source_with_cache(&source, &cache)
                .with_context(|| format!("loading source {source}"))?;
            let provenance = source_reference.as_deref().unwrap_or(&source);
            let imported = db.import_certificates(provenance, &source_kind, &certs)?;
            if stdout_color {
                println!("\x1b[32;1mimported {imported} certificate(s)\x1b[0m");
            } else {
                println!("imported {imported} certificate(s)");
            }
        }
        Command::Scan {
            trust_store,
            blocklist,
            allow_revocation_unknown,
            fetch_external,
            min_rsa_bits,
            lua_check,
            rescan,
            batch_size,
            checkpoint_report,
            checkpoint_format,
            checkpoint_every,
            quiet,
            check_timeout_secs,
            exhaustive_ec_sweep,
            exhaustive_ec_max_scalar,
            fail_on,
        } => {
            let db = Database::open(&cli.db)?;
            let config = ScanConfig {
                trust_store,
                blocklist,
                allow_revocation_unknown,
                fetch_external,
                min_rsa_bits,
                lua_check,
                rescan,
                batch_size,
                checkpoint_report,
                checkpoint_format,
                checkpoint_every,
                quiet,
                check_timeout_secs: check_timeout_secs.clamp(1, 3600),
                exhaustive_ec_sweep,
                exhaustive_ec_max_scalar,
            };
            let summary = scanner::scan_pending(&db, &config)?;
            if summary.interrupted {
                println!(
                    "scan interrupted after {}/{} certificate(s) in {} ms ({} finding(s), {} error(s)); {} remaining — rerun 'cert-check scan' to resume",
                    summary.scanned,
                    summary.total_target,
                    summary.duration_ms,
                    summary.findings,
                    summary.errors,
                    summary.remaining
                );
                std::process::exit(130);
            }
            if stdout_color {
                let status_clr = if summary.findings > 0 || summary.errors > 0 {
                    "\x1b[33;1m"
                } else {
                    "\x1b[32;1m"
                };
                println!(
                    "{status_clr}scanned {} certificate(s) in {} ms ({} finding(s), {} error(s))\x1b[0m",
                    summary.scanned, summary.duration_ms, summary.findings, summary.errors
                );
            } else {
                println!(
                    "scanned {} certificate(s) in {} ms ({} finding(s), {} error(s))",
                    summary.scanned, summary.duration_ms, summary.findings, summary.errors
                );
            }
            if !config.quiet && summary.findings > 0 {
                if let Ok(report) = db.report() {
                    print_cli_finding_summary(&report.finding_summary, stdout_color);
                }
                if std::io::stderr().is_terminal() {
                    eprintln!(
                        "Next: cert-check --db {} report --format html --output report.html",
                        cli.db.display()
                    );
                }
            }
            if let Some(threshold) = fail_on {
                enforce_fail_on(&db, threshold)?;
            }
        }
        Command::Report {
            format,
            output,
            quiet,
            fail_on,
        } => {
            let db = Database::open(&cli.db)?;
            let report = render_report(&db, &format)?;
            if let Some(path) = output {
                std::fs::write(&path, report)
                    .with_context(|| format!("writing {}", path.display()))?;
                if !quiet {
                    if stderr_color {
                        eprintln!("\x1b[32mwrote {format} report to {}\x1b[0m", path.display());
                    } else {
                        eprintln!("wrote {format} report to {}", path.display());
                    }
                }
            } else {
                println!("{report}");
            }
            if let Some(threshold) = fail_on {
                enforce_fail_on(&db, threshold)?;
            }
        }
        Command::Status => {
            let db = Database::open(&cli.db)?;
            let status = db.status()?;
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::AwsScan(args) => {
            let AwsScanArgs {
                setup_guide,
                profile,
                region,
                role_arn,
                web_identity_token_file,
                emulator,
                endpoint_url,
                ca_bundle,
                services,
                strict_permissions,
                trust_store,
                blocklist,
                lua_check,
                allow_revocation_unknown,
                fetch_external,
                min_rsa_bits,
                batch_size,
                checkpoint_report,
                checkpoint_format,
                checkpoint_every,
                quiet,
                format,
                output,
                fail_on,
            } = *args;
            if setup_guide {
                print!("{}", setup_guide_text());
                return Ok(());
            }

            let aws_db_path = if cli.db.as_path() == std::path::Path::new("cert-check.sqlite") {
                PathBuf::from("aws-cert-check.sqlite")
            } else {
                cli.db
            };
            let db = Database::open(&aws_db_path)?;
            if db.has_non_aws_certificates()? {
                bail!(
                    "refusing to mix AWS account scan with existing non-AWS certificates in {}; specify a dedicated --db path or omit --db to use aws-cert-check.sqlite",
                    aws_db_path.display()
                );
            }

            let aws_opts = AwsScanOptions {
                profile,
                region,
                role_arn,
                web_identity_token_file,
                services,
                endpoint_url,
                ca_bundle,
                emulator,
            };
            let collected = collect_aws_certificates(&aws_opts)?;

            db.clear_inventory()?;
            let mut total_imported = 0usize;
            for batch in &collected.batches {
                total_imported += db.import_certificates(
                    &batch.source,
                    &batch.source_kind,
                    &batch.certificates,
                )?;
            }

            let config = ScanConfig {
                trust_store,
                blocklist,
                allow_revocation_unknown,
                fetch_external,
                min_rsa_bits,
                lua_check,
                rescan: false,
                batch_size,
                checkpoint_report,
                checkpoint_format,
                checkpoint_every,
                quiet,
                ..Default::default()
            };
            let summary = scanner::scan_pending(&db, &config)?;
            if !quiet {
                if stderr_color {
                    eprintln!(
                        "\x1b[36;1maws-scan\x1b[0m account={} caller={} imported={} scanned={} findings={} db={}",
                        collected.identity.account,
                        collected.identity.arn,
                        total_imported,
                        summary.scanned,
                        summary.findings,
                        aws_db_path.display()
                    );
                    for note in &collected.service_notes {
                        eprintln!("  \x1b[36m[aws]\x1b[0m {note}");
                    }
                } else {
                    eprintln!(
                        "aws-scan account={} caller={} imported={} scanned={} findings={} db={}",
                        collected.identity.account,
                        collected.identity.arn,
                        total_imported,
                        summary.scanned,
                        summary.findings,
                        aws_db_path.display()
                    );
                    for note in &collected.service_notes {
                        eprintln!("  [aws] {note}");
                    }
                }
            }
            if !collected.permission_gaps.is_empty() {
                eprintln!("\n{}", format_permission_gaps(&collected.permission_gaps));
                if strict_permissions {
                    bail!(
                        "{} AWS service(s) failed due to missing read-only IAM permissions",
                        collected.permission_gaps.len()
                    );
                }
            }

            let report = render_report(&db, &format)?;
            if let Some(path) = output {
                std::fs::write(&path, report)
                    .with_context(|| format!("writing {}", path.display()))?;
                if stderr_color {
                    eprintln!("\x1b[32mwrote {format} report to {}\x1b[0m", path.display());
                } else {
                    eprintln!("wrote {format} report to {}", path.display());
                }
            } else {
                println!("{report}");
            }
            if let Some(threshold) = fail_on {
                enforce_fail_on(&db, threshold)?;
            }
        }
        Command::Mcp => {
            run_stdio_mcp_server()?;
        }
        Command::Serve { host, port } => {
            serve(&host, port)?;
        }
    }
    Ok(())
}

fn color_enabled(is_tty: bool) -> bool {
    std::env::var_os("NO_COLOR").is_none()
        && (is_tty || std::env::var("CLICOLOR_FORCE").as_deref() == Ok("1"))
}

fn print_cli_finding_summary(summary: &[cert_check::model::FindingSummary], use_color: bool) {
    for item in summary.iter().take(12) {
        let sev_upper = item.severity.to_ascii_uppercase();
        if use_color {
            let clr = match item.severity.as_str() {
                "critical" => "\x1b[31;1m",
                "high" => "\x1b[33;1m",
                "medium" => "\x1b[93m",
                _ => "\x1b[36m",
            };
            println!(
                "  {clr}[{sev_upper:<8}]\x1b[0m \x1b[1m{:<32}\x1b[0m {} cert(s) — {}",
                item.code, item.affected_certificate_count, item.message
            );
        } else {
            println!(
                "  [{sev_upper:<8}] {:<32} {} cert(s) — {}",
                item.code, item.affected_certificate_count, item.message
            );
        }
    }
    if summary.len() > 12 {
        println!("  ... and {} additional finding code(s)", summary.len() - 12);
    }
}

fn enforce_fail_on(db: &Database, threshold: FailOnSeverity) -> Result<()> {
    let report = db.report()?;
    if let Some(worst) = worst_finding_severity(&report) {
        if severity_rank(worst) <= threshold.rank() {
            bail!(
                "policy threshold exceeded: found severity '{worst}' (fail-on={:?})",
                threshold
            );
        }
    }
    Ok(())
}
