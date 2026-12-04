//! Passwordless AWS authentication, OIDC/SSO validation, and loopback emulator discovery.

use anyhow::{bail, Result};
use std::path::PathBuf;

/// Configuration for an AWS account trust-store and certificate collection run.
#[derive(Debug, Clone, Default)]
pub struct AwsScanOptions {
    pub profile: Option<String>,
    pub region: Option<String>,
    pub role_arn: Option<String>,
    pub web_identity_token_file: Option<PathBuf>,
    pub services: Vec<super::AwsService>,
    pub endpoint_url: Option<String>,
    pub ca_bundle: Option<PathBuf>,
    pub emulator: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) struct ResolvedEndpointConfig {
    pub(super) endpoint_url: Option<String>,
    pub(super) ca_bundle: Option<PathBuf>,
    pub(super) shared_credentials_file: Option<PathBuf>,
    pub(super) config_file: Option<PathBuf>,
    pub(super) is_local_emulator: bool,
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim().trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
}

pub(super) fn parse_endpoint_host_and_port(url: &str) -> Option<(String, Option<u16>)> {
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

pub(super) fn resolve_endpoint_config(opts: &AwsScanOptions) -> Result<ResolvedEndpointConfig> {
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

pub(super) fn validate_passwordless_auth_with_endpoint(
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
