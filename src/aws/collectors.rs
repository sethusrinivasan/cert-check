//! Read-only AWS CLI v2 collectors and presigned trust-bundle HTTP downloaders.

use anyhow::{bail, Context, Result};
use reqwest::blocking::Client;
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use super::{
    auth::{
        is_loopback_endpoint, resolve_endpoint_config, setup_guide_text,
        validate_passwordless_auth_with_endpoint, AwsScanOptions, ResolvedEndpointConfig,
    },
    format_permission_gaps,
    parsers::{
        parse_acm_certificate_arns, parse_acm_certificate_payload, parse_acmpca_arns,
        parse_acmpca_certificate_payload, parse_elbv2_bundle_location, parse_elbv2_trust_stores,
        parse_iam_server_certificate_names, parse_iam_server_certificate_payload,
        parse_rolesanywhere_anchors,
    },
    AwsCollectedBatch, AwsCollectionResult, AwsService, CallerIdentity, PermissionGap,
};
use crate::{bundle::parse_bytes, model::CertificateInput};

/// Maximum bytes read when downloading an ELBv2 Trust Store bundle over its
/// short-lived S3 presigned URL (32 MiB).
const MAX_TRUST_BUNDLE_BYTES: usize = 32 * 1024 * 1024;
const HTTP_TIMEOUT_SECS: u64 = 15;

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
            AwsService::Elbv2 => collect_elbv2_trust_stores(
                opts,
                &resolved,
                &http,
                &identity.account,
                region_label,
                &mut batches,
                &mut permission_gaps,
                &mut service_notes,
                &mut succeeded_services,
            ),
            AwsService::Rolesanywhere => collect_rolesanywhere_anchors(
                opts,
                &resolved,
                &identity.account,
                region_label,
                &mut batches,
                &mut permission_gaps,
                &mut service_notes,
                &mut succeeded_services,
            ),
            AwsService::Acm => collect_acm_certificates(
                opts,
                &resolved,
                &identity.account,
                region_label,
                &mut batches,
                &mut permission_gaps,
                &mut service_notes,
                &mut succeeded_services,
            ),
            AwsService::AcmPca => collect_acmpca_certificates(
                opts,
                &resolved,
                &identity.account,
                region_label,
                &mut batches,
                &mut permission_gaps,
                &mut service_notes,
                &mut succeeded_services,
            ),
            AwsService::Iam => collect_iam_server_certificates(
                opts,
                &resolved,
                &identity.account,
                &mut batches,
                &mut permission_gaps,
                &mut service_notes,
                &mut succeeded_services,
            ),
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
                Ok(location) => match fetch_presigned_https_bundle(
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
                },
                Err(err) => notes.push(format!(
                    "elbv2 '{}' missing bundle location: {err}",
                    store.trust_store_arn
                )),
            },
            Err(err) => record_service_error(
                AwsService::Elbv2,
                format!(
                    "get-trust-store-ca-certificates-bundle ({}): {err}",
                    store.trust_store_arn
                ),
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
