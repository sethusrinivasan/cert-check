//! Optional AWS account trust-store and certificate collector (`aws-scan`).
//!
//! Invoked ONLY when the `aws-scan` subcommand is explicitly chosen.
//! Focuses exclusively on a single authenticated AWS account, performs strictly
//! read-only API calls (creating zero AWS resources), and never prompts for or
//! accepts static AWS access keys or secret tokens.
//!
//! Organized by concern:
//! - [`auth`]: Passwordless OIDC/SSO validation and loopback emulator discovery
//! - [`collectors`]: Read-only AWS CLI v2 invocations and presigned bundle fetching
//! - [`parsers`]: Pure JSON payload parsers for ELBv2, Roles Anywhere, ACM, ACM-PCA, and IAM

mod auth;
mod collectors;
mod parsers;

use clap::ValueEnum;
use serde::Deserialize;

use crate::model::CertificateInput;

pub use auth::{
    is_loopback_endpoint, setup_guide_text, validate_passwordless_auth, AwsScanOptions,
};
pub use collectors::collect_aws_certificates;
pub use parsers::{
    parse_acm_certificate_arns, parse_acm_certificate_payload, parse_acmpca_arns,
    parse_acmpca_certificate_payload, parse_elbv2_bundle_location, parse_elbv2_trust_stores,
    parse_iam_server_certificate_names, parse_iam_server_certificate_payload,
    parse_rolesanywhere_anchors, Elbv2TrustStoreSummary,
};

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

/// Formats actionable read-only IAM permission remediation text for detected gaps.
pub fn format_permission_gaps(gaps: &[PermissionGap]) -> String {
    if gaps.is_empty() {
        return String::new();
    }
    let mut actions: Vec<&str> = Vec::new();
    let mut lines = vec![
        "MISSING AWS PERMISSIONS DETECTED (cert-check operates strictly read-only):".to_string(),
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
