//! Optional AWS account trust-store and certificate collector (`aws-scan`).
//!
//! Invoked ONLY when the `aws-scan` subcommand is explicitly chosen.
//! Focuses exclusively on a single authenticated AWS account, performs strictly
//! read-only API calls (creating zero AWS resources), and never prompts for or
//! accepts static AWS access keys or secret tokens. Authentication relies on
//! passwordless OIDC web identity federation, `aws login` / `aws sso login`
//! profiles, or native compute IAM roles.

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use reqwest::blocking::Client;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::bundle::parse_bytes;
use crate::model::CertificateInput;

/// Maximum bytes read when downloading an ELBv2 Trust Store bundle over its
/// short-lived S3 presigned URL (32 MiB).
const MAX_TRUST_BUNDLE_BYTES: usize = 32 * 1024 * 1024;
const HTTP_TIMEOUT_SECS: u64 = 15;

/// AWS services queried by `cert-check aws-scan` (read-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum AwsService {
    /// ELBv2 / Application Load Balancer Trust Stores (`describe-trust-stores`).
    Elbv2,
    /// IAM Roles Anywhere Trust Anchors (`list-trust-anchors`).
    Rolesanywhere,
    /// AWS Certificate Manager (`list-certificates` / `get-certificate`).
    Acm,
    /// AWS Private Certificate Authority (`list-certificate-authorities`).
    #[value(name = "acm-pca")]
    AcmPca,
    /// IAM Server Certificates (`list-server-certificates`).
    Iam,
}

impl AwsService {
    /// Returns the default set of AWS trust-store and certificate services.
    pub fn defaults() -> Vec<Self> {
        vec![
            Self::Elbv2,
            Self::Rolesanywhere,
            Self::Acm,
            Self::AcmPca,
            Self::Iam,
        ]
    }

    /// Short service identifier matching CLI values.
    pub fn label(self) -> &'static str {
        match self {
            Self::Elbv2 => "elbv2",
            Self::Rolesanywhere => "rolesanywhere",
            Self::Acm => "acm",
            Self::AcmPca => "acm-pca",
            Self::Iam => "iam",
        }
    }

    /// Read-only IAM actions required to scan this service without creating resources.
    pub fn required_iam_actions(self) -> &'static [&'static str] {
        match self {
            Self::Elbv2 => &[
                "elasticloadbalancing:DescribeTrustStores",
                "elasticloadbalancing:GetTrustStoreCaCertificatesBundle",
                "elasticloadbalancing:DescribeTrustStoreRevocations",
            ],
            Self::Rolesanywhere => &[
                "rolesanywhere:ListTrustAnchors",
                "rolesanywhere:GetTrustAnchor",
            ],
            Self::Acm => &["acm:ListCertificates", "acm:GetCertificate"],
            Self::AcmPca => &[
                "acm-pca:ListCertificateAuthorities",
                "acm-pca:GetCertificateAuthorityCertificate",
            ],
            Self::Iam => &["iam:ListServerCertificates", "iam:GetServerCertificate"],
        }
    }
}

/// Configuration for an AWS account trust-store and certificate collection run.
#[derive(Debug, Clone, Default)]
pub struct AwsScanOptions {
    pub profile: Option<String>,
    pub region: Option<String>,
    pub role_arn: Option<String>,
    pub web_identity_token_file: Option<PathBuf>,
    pub services: Vec<AwsService>,
    pub endpoint_url: Option<String>,
    pub ca_bundle: Option<PathBuf>,
    pub emulator: bool,
}

#[derive(Debug, Clone, Default)]
struct ResolvedEndpointConfig {
    endpoint_url: Option<String>,
    ca_bundle: Option<PathBuf>,
    shared_credentials_file: Option<PathBuf>,
    config_file: Option<PathBuf>,
    is_local_emulator: bool,
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
}

fn parse_endpoint_host_and_port(url: &str) -> Option<(String, Option<u16>)> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?.split('?').next()?.trim();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let close_idx = after_open.find(']')?;
        let host = &after_open[..close_idx];
        let tail = &after_open[close_idx + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok()
        } else if tail.is_empty() {
            None
        } else {
            return None;
        };
        return Some((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            let port = port_str.parse::<u16>().ok()?;
            Some((host.to_string(), Some(port)))
        }
        _ => Some((authority.to_string(), None)),
    }
}

/// Returns true when `url` is an HTTP(S) URL whose authority resolves strictly
/// to a loopback host (`127.0.0.1`, `localhost`, or `[::1]`).
pub fn is_loopback_endpoint(url: &str) -> bool {
    parse_endpoint_host_and_port(url)
        .map(|(host, _)| is_loopback_host(&host))
        .unwrap_or(false)
}

fn emulator_base_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("AWS_EMULATOR_DIR") {
        let trimmed = dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".aws").join("emulator"))
}

fn resolve_endpoint_config(opts: &AwsScanOptions) -> Result<ResolvedEndpointConfig> {
    let env_endpoint = std::env::var("AWS_ENDPOINT_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let default_port = std::env::var("EMULATOR_PORT")
        .ok()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .unwrap_or(9297);

    let endpoint_url = opts
        .endpoint_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(env_endpoint)
        .or_else(|| {
            if opts.emulator {
                Some(format!("https://127.0.0.1:{default_port}"))
            } else {
                None
            }
        });

    let is_loopback = endpoint_url
        .as_deref()
        .map(is_loopback_endpoint)
        .unwrap_or(false);

    if opts.emulator && !is_loopback {
        bail!(
            "--emulator requires a loopback endpoint URL (127.0.0.1, localhost, or [::1]), got '{}'",
            endpoint_url.as_deref().unwrap_or("<none>")
        );
    }

    let is_local_emulator = opts.emulator || is_loopback;

    let env_ca = std::env::var("AWS_CA_BUNDLE")
        .ok()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty());

    let mut ca_bundle = opts.ca_bundle.clone().or(env_ca);
    let mut shared_credentials_file = None;
    let mut config_file = None;

    if is_local_emulator {
        let port = endpoint_url
            .as_deref()
            .and_then(parse_endpoint_host_and_port)
            .and_then(|(_, p)| p)
            .unwrap_or(default_port);
        if let Some(base) = emulator_base_dir() {
            let port_dir = base.join(port.to_string());
            if ca_bundle.is_none() {
                let candidate = port_dir.join("ca.pem");
                if candidate.is_file() {
                    ca_bundle = Some(candidate);
                }
            }
            if std::env::var_os("AWS_SHARED_CREDENTIALS_FILE").is_none()
                && opts.profile.is_none()
                && opts.role_arn.is_none()
            {
                let creds = port_dir.join("emulator_credentials");
                if creds.is_file() {
                    shared_credentials_file = Some(creds);
                }
            }
            if std::env::var_os("AWS_CONFIG_FILE").is_none()
                && opts.profile.is_none()
                && opts.role_arn.is_none()
            {
                for name in ["config", "emulator_config"] {
                    let cfg = port_dir.join(name);
                    if cfg.is_file() {
                        config_file = Some(cfg);
                        break;
                    }
                }
            }
        }
    }

    Ok(ResolvedEndpointConfig {
        endpoint_url,
        ca_bundle,
        shared_credentials_file,
        config_file,
        is_local_emulator,
    })
}

/// Verified AWS STS caller identity returned by `aws sts get-caller-identity`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct CallerIdentity {
    #[serde(rename = "Account")]
    pub account: String,
    #[serde(rename = "Arn")]
    pub arn: String,
    #[serde(rename = "UserId")]
    pub user_id: String,
}

/// Group of certificates discovered from one AWS account source, preserving provenance.
#[derive(Debug, Clone)]
pub struct AwsCollectedBatch {
    pub source: String,
    pub source_kind: String,
    pub certificates: Vec<CertificateInput>,
}

/// Actionable record emitted when an AWS read-only API call lacks IAM permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionGap {
    pub service: AwsService,
    pub required_actions: Vec<String>,
    pub error: String,
}

/// Collection output containing normalized certificate batches, service summaries,
/// and any missing-permission diagnostics.
#[derive(Debug, Clone)]
pub struct AwsCollectionResult {
    pub identity: CallerIdentity,
    pub batches: Vec<AwsCollectedBatch>,
    pub succeeded_services: usize,
    pub permission_gaps: Vec<PermissionGap>,
    pub service_notes: Vec<String>,
}

impl AwsCollectionResult {
    /// Total number of individual certificate artifacts gathered across all batches.
    pub fn total_certificates(&self) -> usize {
        self.batches.iter().map(|b| b.certificates.len()).sum()
    }
}

/// Returns human-readable instructions for configuring passwordless OIDC and
/// least-privilege read-only IAM permissions without static access keys or tokens.
pub fn setup_guide_text() -> String {
    r#"AWS Trust Store Scan Setup Guide (Passwordless OIDC & Read-Only IAM)
=====================================================================

`cert-check aws-scan` is strictly read-only (it creates zero AWS resources),
focuses ONLY on your AWS account (ELBv2 Trust Stores, IAM Roles Anywhere Trust
Anchors, ACM, ACM Private CA, and IAM Server Certificates), and never asks for
or accepts static AWS access keys or secret tokens.

1. Create a Read-Only IAM Policy & Role (No Static Keys Required)
-----------------------------------------------------------------
Create an IAM Role (e.g. `CertCheckTrustAuditRole`) and attach the least-privilege
read-only policy in `policies/aws-trust-scan-iam-policy.json`:

  aws iam create-policy \
    --policy-name CertCheckTrustScanReadOnly \
    --policy-document file://policies/aws-trust-scan-iam-policy.json

Read-only actions included:
  - sts:GetCallerIdentity
  - elasticloadbalancing:DescribeTrustStores, GetTrustStoreCaCertificatesBundle, DescribeTrustStoreRevocations
  - rolesanywhere:ListTrustAnchors, rolesanywhere:GetTrustAnchor
  - acm:ListCertificates, acm:GetCertificate
  - acm-pca:ListCertificateAuthorities, acm-pca:GetCertificateAuthorityCertificate
  - iam:ListServerCertificates, iam:GetServerCertificate

2. Authenticate Without Static Access Keys or Tokens (Choose One)
-----------------------------------------------------------------
Option A — OIDC Web Identity Federation (GitHub Actions, GitLab CI, EKS IRSA):
  1) In IAM -> Identity providers, register your OIDC issuer URL and lock the
     role trust policy (`policies/aws-oidc-trust-policy.example.json`) to
     `aud = sts.amazonaws.com` plus your repository/subject claim (`sub`).
  2) Run `cert-check aws-scan` with your Role ARN and OIDC token file:

     cert-check aws-scan \
       --role-arn arn:aws:iam::<ACCOUNT_ID>:role/CertCheckTrustAuditRole \
       --web-identity-token-file "$AWS_WEB_IDENTITY_TOKEN_FILE" \
       --region us-east-1 \
       --blocklist policies/distrusted-cas.txt \
       --lua-check checks/deep-posture.lua

Option B — Local Developer Browser Session (`aws login` or `aws sso login`):
  AWS CLI v2 (>= 2.32.0) issues short-lived rotating STS credentials:

     aws login --profile cert-audit            # or: aws sso login --profile cert-audit
     cert-check aws-scan --profile cert-audit --region us-east-1

Option C — Attached Compute IAM Role (EC2 IMDSv2 / ECS Task Role / EKS Pod Identity):
  Attach `CertCheckTrustScanReadOnly` directly to your instance/task/pod Role:

     cert-check aws-scan --region us-east-1

Option D — Local AWS Emulator (`https://github.com/aws/aws-emulator`):
  Test locally without an AWS account (auto-discovers `~/.aws/emulator/<port>/`):

     cert-check aws-scan --emulator --region us-east-1
     # or with explicit endpoint/CA flags:
     cert-check aws-scan --endpoint-url https://127.0.0.1:9297 --ca-bundle ~/.aws/emulator/9297/ca.pem

See `docs/AWS-OIDC-SETUP.md` for full trust-policy examples and troubleshooting.
"#
    .to_string()
}

/// Validates passwordless auth inputs from environment and CLI options.
/// Fails closed if static long-lived IAM user keys (`AKIA...`) or mismatched
/// OIDC role/token flags are detected.
pub fn validate_passwordless_auth(opts: &AwsScanOptions) -> Result<()> {
    let resolved = resolve_endpoint_config(opts)?;
    validate_passwordless_auth_with_endpoint(opts, &resolved)
}

fn validate_passwordless_auth_with_endpoint(
    opts: &AwsScanOptions,
    resolved: &ResolvedEndpointConfig,
) -> Result<()> {
    let using_explicit_oidc = opts.role_arn.is_some() || opts.web_identity_token_file.is_some();

    if using_explicit_oidc {
        let Some(role_arn) = opts.role_arn.as_deref() else {
            bail!(
                "--web-identity-token-file requires --role-arn (OIDC IAM Role ARN).\n\n{}",
                setup_guide_text()
            );
        };
        let Some(token_file) = opts.web_identity_token_file.as_ref() else {
            bail!(
                "--role-arn requires --web-identity-token-file pointing to the signed OIDC JWT.\n\n{}",
                setup_guide_text()
            );
        };
        if !role_arn.starts_with("arn:aws") || !role_arn.contains(":role/") {
            bail!(
                "invalid --role-arn '{role_arn}': expected an IAM Role ARN such as arn:aws:iam::<ACCOUNT_ID>:role/<ROLE_NAME>"
            );
        }
        if !token_file.is_file() {
            bail!(
                "OIDC web identity token file does not exist or is not a regular file: {}",
                token_file.display()
            );
        }
        return Ok(());
    }

    // Local loopback AWS Emulator instances issue ephemeral test credentials
    // (`emulator_credentials`) or run with `--auth off`; never relax static key
    // checks for live or non-loopback AWS endpoints.
    if resolved.is_local_emulator {
        return Ok(());
    }

    // Refuse static long-lived IAM user access keys in environment variables.
    if let Ok(key_id) = std::env::var("AWS_ACCESS_KEY_ID") {
        let trimmed = key_id.trim();
        if trimmed.starts_with("AKIA") {
            bail!(
                "static IAM user access key (AWS_ACCESS_KEY_ID=AKIA...) detected; `cert-check aws-scan` refuses static access keys. Unset AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY and use OIDC web identity (--role-arn + --web-identity-token-file), `aws login`, `aws sso login`, or an attached IAM Role.\n\n{}",
                setup_guide_text()
            );
        }
    }

    // Also reject raw secret key without a short-lived STS session token.
    if std::env::var("AWS_SECRET_ACCESS_KEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
        && std::env::var("AWS_SESSION_TOKEN")
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
    {
        bail!(
            "static AWS_SECRET_ACCESS_KEY without temporary STS session context detected; use OIDC federation, `aws login`, `aws sso login`, or an attached IAM Role instead of static IAM user keys.\n\n{}",
            setup_guide_text()
        );
    }

    Ok(())
}

/// Formats actionable read-only IAM permission remediation text for detected gaps.
pub fn format_permission_gaps(gaps: &[PermissionGap]) -> String {
    if gaps.is_empty() {
        return String::new();
    }
    let mut actions: Vec<&str> = Vec::new();
    let mut lines = vec![
        "MISSING AWS PERMISSIONS DETECTED (cert-check operates strictly read-only):"
            .to_string(),
    ];
    for gap in gaps {
        lines.push(format!(
            "  - Service `{}` blocked: {}",
            gap.service.label(),
            gap.error
        ));
        lines.push(format!(
            "    Required read-only IAM actions: {}",
            gap.required_actions.join(", ")
        ));
        for act in gap.service.required_iam_actions() {
            actions.push(act);
        }
    }
    lines.push(format!(
        "\nHow to grant these permissions cleanly without creating scan infrastructure:\n  1) Ask an IAM administrator to attach `policies/aws-trust-scan-iam-policy.json` (or only the {} action(s) above) to your OIDC/SSO/Instance IAM Role.\n  2) Or re-run scoped to services you already have access to via `--services`.\n  3) Run `cert-check aws-scan --setup-guide` for complete OIDC & IAM Role setup commands.",
        actions.len()
    ));
    lines.join("\n")
}

/// Discovers AWS Trust Stores and certificate inventories from the single
/// authenticated AWS account using read-only AWS CLI v2 calls.
pub fn collect_aws_certificates(opts: &AwsScanOptions) -> Result<AwsCollectionResult> {
    let resolved = resolve_endpoint_config(opts)?;
    validate_passwordless_auth_with_endpoint(opts, &resolved)?;

    let identity = verify_caller_identity(opts, &resolved)?;
    let services: BTreeSet<AwsService> = if opts.services.is_empty() {
        AwsService::defaults().into_iter().collect()
    } else {
        opts.services.iter().copied().collect()
    };

    let http = build_aws_http_client(resolved.ca_bundle.as_deref())?;

    let mut batches = Vec::new();
    let mut permission_gaps = Vec::new();
    let mut service_notes = Vec::new();
    let mut succeeded_services = 0usize;
    let region_label = opts.region.as_deref().unwrap_or("default-region");

    for service in &services {
        match service {
            AwsService::Elbv2 => {
                collect_elbv2_trust_stores(
                    opts,
                    &resolved,
                    &http,
                    &identity.account,
                    region_label,
                    &mut batches,
                    &mut permission_gaps,
                    &mut service_notes,
                    &mut succeeded_services,
                );
            }
            AwsService::Rolesanywhere => {
                collect_rolesanywhere_anchors(
                    opts,
                    &resolved,
                    &identity.account,
                    region_label,
                    &mut batches,
                    &mut permission_gaps,
                    &mut service_notes,
                    &mut succeeded_services,
                );
            }
            AwsService::Acm => {
                collect_acm_certificates(
                    opts,
                    &resolved,
                    &identity.account,
                    region_label,
                    &mut batches,
                    &mut permission_gaps,
                    &mut service_notes,
                    &mut succeeded_services,
                );
            }
            AwsService::AcmPca => {
                collect_acmpca_certificates(
                    opts,
                    &resolved,
                    &identity.account,
                    region_label,
                    &mut batches,
                    &mut permission_gaps,
                    &mut service_notes,
                    &mut succeeded_services,
                );
            }
            AwsService::Iam => {
                collect_iam_server_certificates(
                    opts,
                    &resolved,
                    &identity.account,
                    &mut batches,
                    &mut permission_gaps,
                    &mut service_notes,
                    &mut succeeded_services,
                );
            }
        }
    }

    if succeeded_services == 0 && !permission_gaps.is_empty() {
        bail!("{}", format_permission_gaps(&permission_gaps));
    }

    Ok(AwsCollectionResult {
        identity,
        batches,
        succeeded_services,
        permission_gaps,
        service_notes,
    })
}

fn build_aws_http_client(ca_bundle: Option<&Path>) -> Result<Client> {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(ca_path) = ca_bundle {
        let pem = std::fs::read(ca_path)
            .with_context(|| format!("reading AWS CA bundle {}", ca_path.display()))?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem)
            .with_context(|| format!("parsing PEM certificates from {}", ca_path.display()))?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .context("initializing HTTPS client for AWS trust-store bundle downloads")
}

fn verify_caller_identity(
    opts: &AwsScanOptions,
    resolved: &ResolvedEndpointConfig,
) -> Result<CallerIdentity> {
    let stdout = run_aws_cli(opts, resolved, &["sts", "get-caller-identity"])
        .with_context(|| format!("unable to authenticate to AWS via OIDC/IAM.\n\n{}", setup_guide_text()))?;
    let identity: CallerIdentity =
        serde_json::from_str(&stdout).context("parsing `aws sts get-caller-identity` JSON")?;

    if identity.arn.contains(":user/") && !resolved.is_local_emulator {
        tracing::warn!(
            arn = %identity.arn,
            "caller identity resolved to an IAM user ARN; prefer an OIDC assumed role (`--role-arn` + `--web-identity-token-file`), IAM Identity Center SSO, or `aws login`"
        );
    }
    Ok(identity)
}

fn is_permission_error(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("accessdenied")
        || lower.contains("access denied")
        || lower.contains("not authorized")
        || lower.contains("unauthorized")
        || lower.contains("explicit deny")
}

fn record_service_error(
    service: AwsService,
    err_msg: String,
    permission_gaps: &mut Vec<PermissionGap>,
    notes: &mut Vec<String>,
) {
    if is_permission_error(&err_msg) {
        permission_gaps.push(PermissionGap {
            service,
            required_actions: service
                .required_iam_actions()
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            error: err_msg.clone(),
        });
    }
    notes.push(format!("{}: {err_msg}", service.label()));
}

fn run_aws_cli(
    opts: &AwsScanOptions,
    resolved: &ResolvedEndpointConfig,
    args: &[&str],
) -> Result<String> {
    let mut cmd = Command::new("aws");
    cmd.stdin(Stdio::null());
    cmd.args(args);
    cmd.args(["--output", "json", "--no-cli-pager"]);

    if let Some(profile) = opts.profile.as_deref() {
        cmd.args(["--profile", profile]);
    }
    if let Some(region) = opts.region.as_deref() {
        cmd.args(["--region", region]);
    }
    if let Some(endpoint_url) = resolved.endpoint_url.as_deref() {
        cmd.args(["--endpoint-url", endpoint_url]);
    }
    if let Some(ca_bundle) = resolved.ca_bundle.as_ref() {
        cmd.args(["--ca-bundle", &ca_bundle.to_string_lossy()]);
    }
    if let Some(creds) = resolved.shared_credentials_file.as_ref() {
        cmd.env("AWS_SHARED_CREDENTIALS_FILE", creds);
    }
    if let Some(cfg) = resolved.config_file.as_ref() {
        cmd.env("AWS_CONFIG_FILE", cfg);
    }
    if let (Some(role_arn), Some(token_file)) = (
        opts.role_arn.as_deref(),
        opts.web_identity_token_file.as_ref(),
    ) {
        // Isolate child process strictly to OIDC web-identity federation.
        cmd.env_remove("AWS_ACCESS_KEY_ID");
        cmd.env_remove("AWS_SECRET_ACCESS_KEY");
        cmd.env_remove("AWS_SESSION_TOKEN");
        cmd.env("AWS_ROLE_ARN", role_arn);
        cmd.env("AWS_WEB_IDENTITY_TOKEN_FILE", token_file);
    }

    let output = cmd.output().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!(
                "`aws` CLI v2 was not found in PATH. Install AWS CLI v2 (>= 2.32.0) and configure OIDC or `aws login`.\n\n{}",
                setup_guide_text()
            )
        } else {
            anyhow::anyhow!("failed executing `aws {}`: {err}", args.join(" "))
        }
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!(
            "`aws {}` failed (exit {}): {}",
            args.join(" "),
            output
                .status
                .code()
                .map_or_else(|| "signal".to_string(), |c| c.to_string()),
            stderr
        );
    }

    String::from_utf8(output.stdout)
        .with_context(|| format!("non-UTF8 output from `aws {}`", args.join(" ")))
}

#[allow(clippy::too_many_arguments)]
fn collect_elbv2_trust_stores(
    opts: &AwsScanOptions,
    resolved: &ResolvedEndpointConfig,
    http: &Client,
    account: &str,
    region: &str,
    batches: &mut Vec<AwsCollectedBatch>,
    permission_gaps: &mut Vec<PermissionGap>,
    notes: &mut Vec<String>,
    succeeded_services: &mut usize,
) {
    let json = match run_aws_cli(opts, resolved, &["elbv2", "describe-trust-stores"]) {
        Ok(s) => s,
        Err(err) => {
            record_service_error(AwsService::Elbv2, err.to_string(), permission_gaps, notes);
            return;
        }
    };
    let stores = match parse_elbv2_trust_stores(&json) {
        Ok(s) => s,
        Err(err) => {
            notes.push(format!("elbv2 parse error: {err}"));
            return;
        }
    };

    *succeeded_services += 1;
    notes.push(format!("elbv2: {} trust store(s) discovered", stores.len()));
    for store in stores {
        match run_aws_cli(
            opts,
            resolved,
            &[
                "elbv2",
                "get-trust-store-ca-certificates-bundle",
                "--trust-store-arn",
                &store.trust_store_arn,
            ],
        ) {
            Ok(bundle_resp) => match parse_elbv2_bundle_location(&bundle_resp) {
                Ok(location) => {
                    match fetch_presigned_https_bundle(
                        http,
                        &location,
                        &store.trust_store_arn,
                        resolved.is_local_emulator,
                    ) {
                        Ok(certs) => {
                            let source =
                                format!("aws://{account}/{region}/elbv2/trust-store/{}", store.name);
                            notes.push(format!(
                                "elbv2 '{}': {} CA cert(s) loaded",
                                store.name,
                                certs.len()
                            ));
                            batches.push(AwsCollectedBatch {
                                source: source.clone(),
                                source_kind: "aws-elbv2-trust-store".to_string(),
                                certificates: with_aws_provenance(
                                    certs,
                                    &source,
                                    "aws-elbv2-trust-store",
                                ),
                            });
                        }
                        Err(err) => notes.push(format!(
                            "elbv2 '{}' bundle download error: {err}",
                            store.trust_store_arn
                        )),
                    }
                }
                Err(err) => notes.push(format!(
                    "elbv2 '{}' missing bundle location: {err}",
                    store.trust_store_arn
                )),
            },
            Err(err) => record_service_error(
                AwsService::Elbv2,
                format!("get-trust-store-ca-certificates-bundle ({}): {err}", store.trust_store_arn),
                permission_gaps,
                notes,
            ),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_rolesanywhere_anchors(
    opts: &AwsScanOptions,
    resolved: &ResolvedEndpointConfig,
    account: &str,
    region: &str,
    batches: &mut Vec<AwsCollectedBatch>,
    permission_gaps: &mut Vec<PermissionGap>,
    notes: &mut Vec<String>,
    succeeded_services: &mut usize,
) {
    let json = match run_aws_cli(opts, resolved, &["rolesanywhere", "list-trust-anchors"]) {
        Ok(s) => s,
        Err(err) => {
            record_service_error(
                AwsService::Rolesanywhere,
                err.to_string(),
                permission_gaps,
                notes,
            );
            return;
        }
    };
    match parse_rolesanywhere_anchors(&json, account, region) {
        Ok((anchors_found, certs)) => {
            *succeeded_services += 1;
            notes.push(format!(
                "rolesanywhere: {anchors_found} trust anchor(s), {} cert(s) extracted",
                certs.len()
            ));
            if !certs.is_empty() {
                batches.push(AwsCollectedBatch {
                    source: format!("aws://{account}/{region}/rolesanywhere/trust-anchors"),
                    source_kind: "aws-rolesanywhere".to_string(),
                    certificates: certs,
                });
            }
        }
        Err(err) => notes.push(format!("rolesanywhere parse error: {err}")),
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_acm_certificates(
    opts: &AwsScanOptions,
    resolved: &ResolvedEndpointConfig,
    account: &str,
    region: &str,
    batches: &mut Vec<AwsCollectedBatch>,
    permission_gaps: &mut Vec<PermissionGap>,
    notes: &mut Vec<String>,
    succeeded_services: &mut usize,
) {
    let json = match run_aws_cli(opts, resolved, &["acm", "list-certificates"]) {
        Ok(s) => s,
        Err(err) => {
            record_service_error(AwsService::Acm, err.to_string(), permission_gaps, notes);
            return;
        }
    };
    let arns = match parse_acm_certificate_arns(&json) {
        Ok(a) => a,
        Err(err) => {
            notes.push(format!("acm parse error: {err}"));
            return;
        }
    };
    *succeeded_services += 1;
    let mut loaded = 0usize;
    let mut all_certs = Vec::new();
    for arn in &arns {
        match run_aws_cli(opts, resolved, &["acm", "get-certificate", "--certificate-arn", arn]) {
            Ok(cert_json) => match parse_acm_certificate_payload(&cert_json, arn, account, region) {
                Ok(certs) => {
                    loaded += certs.len();
                    all_certs.extend(certs);
                }
                Err(err) => notes.push(format!("acm '{arn}' parse error: {err}")),
            },
            Err(err) => record_service_error(
                AwsService::Acm,
                format!("get-certificate ({arn}): {err}"),
                permission_gaps,
                notes,
            ),
        }
    }
    if !all_certs.is_empty() {
        batches.push(AwsCollectedBatch {
            source: format!("aws://{account}/{region}/acm/certificates"),
            source_kind: "aws-acm".to_string(),
            certificates: all_certs,
        });
    }
    notes.push(format!(
        "acm: {} certificate ARN(s), {} cert(s)/chain cert(s) loaded",
        arns.len(),
        loaded
    ));
}

#[allow(clippy::too_many_arguments)]
fn collect_acmpca_certificates(
    opts: &AwsScanOptions,
    resolved: &ResolvedEndpointConfig,
    account: &str,
    region: &str,
    batches: &mut Vec<AwsCollectedBatch>,
    permission_gaps: &mut Vec<PermissionGap>,
    notes: &mut Vec<String>,
    succeeded_services: &mut usize,
) {
    let json = match run_aws_cli(opts, resolved, &["acm-pca", "list-certificate-authorities"]) {
        Ok(s) => s,
        Err(err) => {
            record_service_error(AwsService::AcmPca, err.to_string(), permission_gaps, notes);
            return;
        }
    };
    let arns = match parse_acmpca_arns(&json) {
        Ok(a) => a,
        Err(err) => {
            notes.push(format!("acm-pca parse error: {err}"));
            return;
        }
    };
    *succeeded_services += 1;
    let mut loaded = 0usize;
    let mut all_certs = Vec::new();
    for arn in &arns {
        match run_aws_cli(
            opts,
            resolved,
            &[
                "acm-pca",
                "get-certificate-authority-certificate",
                "--certificate-authority-arn",
                arn,
            ],
        ) {
            Ok(cert_json) => {
                match parse_acmpca_certificate_payload(&cert_json, arn, account, region) {
                    Ok(certs) => {
                        loaded += certs.len();
                        all_certs.extend(certs);
                    }
                    Err(err) => notes.push(format!("acm-pca '{arn}' parse error: {err}")),
                }
            }
            Err(err) => record_service_error(
                AwsService::AcmPca,
                format!("get-certificate-authority-certificate ({arn}): {err}"),
                permission_gaps,
                notes,
            ),
        }
    }
    if !all_certs.is_empty() {
        batches.push(AwsCollectedBatch {
            source: format!("aws://{account}/{region}/acm-pca/authorities"),
            source_kind: "aws-acm-pca".to_string(),
            certificates: all_certs,
        });
    }
    notes.push(format!(
        "acm-pca: {} CA(s), {} cert(s) loaded",
        arns.len(),
        loaded
    ));
}

fn collect_iam_server_certificates(
    opts: &AwsScanOptions,
    resolved: &ResolvedEndpointConfig,
    account: &str,
    batches: &mut Vec<AwsCollectedBatch>,
    permission_gaps: &mut Vec<PermissionGap>,
    notes: &mut Vec<String>,
    succeeded_services: &mut usize,
) {
    let json = match run_aws_cli(opts, resolved, &["iam", "list-server-certificates"]) {
        Ok(s) => s,
        Err(err) => {
            record_service_error(AwsService::Iam, err.to_string(), permission_gaps, notes);
            return;
        }
    };
    let names = match parse_iam_server_certificate_names(&json) {
        Ok(n) => n,
        Err(err) => {
            notes.push(format!("iam parse error: {err}"));
            return;
        }
    };
    *succeeded_services += 1;
    let mut loaded = 0usize;
    let mut all_certs = Vec::new();
    for name in &names {
        match run_aws_cli(
            opts,
            resolved,
            &[
                "iam",
                "get-server-certificate",
                "--server-certificate-name",
                name,
            ],
        ) {
            Ok(cert_json) => match parse_iam_server_certificate_payload(&cert_json, name, account)
            {
                Ok(certs) => {
                    loaded += certs.len();
                    all_certs.extend(certs);
                }
                Err(err) => notes.push(format!("iam '{name}' parse error: {err}")),
            },
            Err(err) => record_service_error(
                AwsService::Iam,
                format!("get-server-certificate ({name}): {err}"),
                permission_gaps,
                notes,
            ),
        }
    }
    if !all_certs.is_empty() {
        batches.push(AwsCollectedBatch {
            source: format!("aws://{account}/global/iam/server-certificates"),
            source_kind: "aws-iam-server-cert".to_string(),
            certificates: all_certs,
        });
    }
    notes.push(format!(
        "iam: {} server cert(s), {} cert(s) loaded",
        names.len(),
        loaded
    ));
}

fn fetch_presigned_https_bundle(
    client: &Client,
    url: &str,
    label: &str,
    allow_loopback_http: bool,
) -> Result<Vec<CertificateInput>> {
    let valid_scheme = url.starts_with("https://")
        || (allow_loopback_http && url.starts_with("http://") && is_loopback_endpoint(url));
    if !valid_scheme {
        bail!("refusing non-HTTPS ELBv2 trust-store bundle URI");
    }
    let resp = client
        .get(url)
        .send()
        .with_context(|| format!("GET presigned trust-store bundle for {label}"))?;
    if !resp.status().is_success() {
        bail!("HTTP {} fetching trust-store bundle for {label}", resp.status());
    }
    let mut bytes = Vec::new();
    let mut limited = resp.take((MAX_TRUST_BUNDLE_BYTES + 1) as u64);
    limited.read_to_end(&mut bytes)?;
    if bytes.len() > MAX_TRUST_BUNDLE_BYTES {
        bail!(
            "trust-store bundle for {label} exceeded {} byte cap",
            MAX_TRUST_BUNDLE_BYTES
        );
    }
    parse_bytes(label, &bytes)
}

fn with_aws_provenance(
    mut certs: Vec<CertificateInput>,
    source_prefix: &str,
    source_kind: &str,
) -> Vec<CertificateInput> {
    for (idx, cert) in certs.iter_mut().enumerate() {
        cert.label = format!("{source_kind}:{source_prefix}#{}", idx + 1);
    }
    certs
}

#[derive(Debug, Deserialize)]
struct Elbv2DescribeTrustStoresResp {
    #[serde(rename = "TrustStores", default)]
    trust_stores: Vec<Elbv2TrustStoreSummary>,
}

#[derive(Debug, Deserialize)]
pub struct Elbv2TrustStoreSummary {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "TrustStoreArn")]
    pub trust_store_arn: String,
}

#[derive(Debug, Deserialize)]
struct Elbv2BundleResp {
    #[serde(rename = "Location")]
    location: String,
}

/// Parses `aws elbv2 describe-trust-stores` JSON output.
pub fn parse_elbv2_trust_stores(json_str: &str) -> Result<Vec<Elbv2TrustStoreSummary>> {
    let parsed: Elbv2DescribeTrustStoresResp = serde_json::from_str(json_str)?;
    Ok(parsed.trust_stores)
}

/// Parses `aws elbv2 get-trust-store-ca-certificates-bundle` JSON output.
pub fn parse_elbv2_bundle_location(json_str: &str) -> Result<String> {
    let parsed: Elbv2BundleResp = serde_json::from_str(json_str)?;
    Ok(parsed.location)
}

#[derive(Debug, Deserialize)]
struct RolesAnywhereListResp {
    #[serde(rename = "trustAnchors", default)]
    trust_anchors: Vec<RolesAnywhereAnchor>,
}

#[derive(Debug, Deserialize)]
struct RolesAnywhereAnchor {
    #[serde(rename = "trustAnchorArn", default)]
    trust_anchor_arn: String,
    #[serde(default)]
    name: String,
    source: Option<RolesAnywhereSource>,
}

#[derive(Debug, Deserialize)]
struct RolesAnywhereSource {
    #[serde(rename = "sourceType", default)]
    source_type: String,
    #[serde(rename = "sourceData")]
    source_data: Option<RolesAnywhereSourceData>,
}

#[derive(Debug, Deserialize)]
struct RolesAnywhereSourceData {
    #[serde(rename = "x509CertificateData")]
    x509_certificate_data: Option<String>,
}

/// Parses `aws rolesanywhere list-trust-anchors` JSON output into certificates
/// for `CERTIFICATE_BUNDLE` anchors.
pub fn parse_rolesanywhere_anchors(
    json_str: &str,
    account: &str,
    region: &str,
) -> Result<(usize, Vec<CertificateInput>)> {
    let parsed: RolesAnywhereListResp = serde_json::from_str(json_str)?;
    let anchor_count = parsed.trust_anchors.len();
    let mut certs = Vec::new();
    for anchor in parsed.trust_anchors {
        if let Some(src) = anchor.source {
            if src.source_type == "CERTIFICATE_BUNDLE" {
                if let Some(pem) = src.source_data.and_then(|d| d.x509_certificate_data) {
                    let label = format!(
                        "aws-rolesanywhere://{account}/{region}/{}:{}",
                        anchor.name, anchor.trust_anchor_arn
                    );
                    certs.extend(parse_bytes(&label, pem.as_bytes())?);
                }
            }
        }
    }
    Ok((anchor_count, certs))
}

#[derive(Debug, Deserialize)]
struct AcmListResp {
    #[serde(rename = "CertificateSummaryList", default)]
    certificate_summary_list: Vec<AcmSummary>,
}

#[derive(Debug, Deserialize)]
struct AcmSummary {
    #[serde(rename = "CertificateArn")]
    certificate_arn: String,
}

#[derive(Debug, Deserialize)]
struct AcmGetCertificateResp {
    #[serde(rename = "Certificate")]
    certificate: Option<String>,
    #[serde(rename = "CertificateChain")]
    certificate_chain: Option<String>,
}

/// Parses `aws acm list-certificates` JSON output into ARNs.
pub fn parse_acm_certificate_arns(json_str: &str) -> Result<Vec<String>> {
    let parsed: AcmListResp = serde_json::from_str(json_str)?;
    Ok(parsed
        .certificate_summary_list
        .into_iter()
        .map(|s| s.certificate_arn)
        .collect())
}

/// Parses `aws acm get-certificate` JSON output into normalized certificates.
pub fn parse_acm_certificate_payload(
    json_str: &str,
    arn: &str,
    account: &str,
    region: &str,
) -> Result<Vec<CertificateInput>> {
    let parsed: AcmGetCertificateResp = serde_json::from_str(json_str)?;
    let mut combined_pem = String::new();
    if let Some(cert) = parsed.certificate {
        combined_pem.push_str(&cert);
        combined_pem.push('\n');
    }
    if let Some(chain) = parsed.certificate_chain {
        combined_pem.push_str(&chain);
        combined_pem.push('\n');
    }
    if combined_pem.trim().is_empty() {
        return Ok(Vec::new());
    }
    let label = format!("aws-acm://{account}/{region}/{arn}");
    parse_bytes(&label, combined_pem.as_bytes())
}

#[derive(Debug, Deserialize)]
struct AcmPcaListResp {
    #[serde(rename = "CertificateAuthorities", default)]
    certificate_authorities: Vec<AcmPcaSummary>,
}

#[derive(Debug, Deserialize)]
struct AcmPcaSummary {
    #[serde(rename = "Arn")]
    arn: String,
}

#[derive(Debug, Deserialize)]
struct AcmPcaGetCertResp {
    #[serde(rename = "Certificate")]
    certificate: Option<String>,
    #[serde(rename = "CertificateChain")]
    certificate_chain: Option<String>,
}

/// Parses `aws acm-pca list-certificate-authorities` JSON output into ARNs.
pub fn parse_acmpca_arns(json_str: &str) -> Result<Vec<String>> {
    let parsed: AcmPcaListResp = serde_json::from_str(json_str)?;
    Ok(parsed
        .certificate_authorities
        .into_iter()
        .map(|ca| ca.arn)
        .collect())
}

/// Parses `aws acm-pca get-certificate-authority-certificate` JSON output.
pub fn parse_acmpca_certificate_payload(
    json_str: &str,
    arn: &str,
    account: &str,
    region: &str,
) -> Result<Vec<CertificateInput>> {
    let parsed: AcmPcaGetCertResp = serde_json::from_str(json_str)?;
    let mut combined_pem = String::new();
    if let Some(cert) = parsed.certificate {
        combined_pem.push_str(&cert);
        combined_pem.push('\n');
    }
    if let Some(chain) = parsed.certificate_chain {
        combined_pem.push_str(&chain);
        combined_pem.push('\n');
    }
    if combined_pem.trim().is_empty() {
        return Ok(Vec::new());
    }
    let label = format!("aws-acm-pca://{account}/{region}/{arn}");
    parse_bytes(&label, combined_pem.as_bytes())
}

#[derive(Debug, Deserialize)]
struct IamListServerCertsResp {
    #[serde(rename = "ServerCertificateMetadataList", default)]
    metadata_list: Vec<IamServerCertMeta>,
}

#[derive(Debug, Deserialize)]
struct IamServerCertMeta {
    #[serde(rename = "ServerCertificateName")]
    name: String,
}

#[derive(Debug, Deserialize)]
struct IamGetServerCertResp {
    #[serde(rename = "ServerCertificate")]
    server_certificate: Option<IamServerCertBody>,
}

#[derive(Debug, Deserialize)]
struct IamServerCertBody {
    #[serde(rename = "CertificateBody")]
    certificate_body: Option<String>,
    #[serde(rename = "CertificateChain")]
    certificate_chain: Option<String>,
}

/// Parses `aws iam list-server-certificates` JSON output into names.
pub fn parse_iam_server_certificate_names(json_str: &str) -> Result<Vec<String>> {
    let parsed: IamListServerCertsResp = serde_json::from_str(json_str)?;
    Ok(parsed.metadata_list.into_iter().map(|m| m.name).collect())
}

/// Parses `aws iam get-server-certificate` JSON output into certificates.
pub fn parse_iam_server_certificate_payload(
    json_str: &str,
    name: &str,
    account: &str,
) -> Result<Vec<CertificateInput>> {
    let parsed: IamGetServerCertResp = serde_json::from_str(json_str)?;
    let mut combined_pem = String::new();
    if let Some(body) = parsed.server_certificate {
        if let Some(cert) = body.certificate_body {
            combined_pem.push_str(&cert);
            combined_pem.push('\n');
        }
        if let Some(chain) = body.certificate_chain {
            combined_pem.push_str(&chain);
            combined_pem.push('\n');
        }
    }
    if combined_pem.trim().is_empty() {
        return Ok(Vec::new());
    }
    let label = format!("aws-iam://{account}/global/{name}");
    parse_bytes(&label, combined_pem.as_bytes())
}
