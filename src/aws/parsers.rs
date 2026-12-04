//! Pure JSON parsers converting AWS CLI v2 service responses into normalized [`CertificateInput`] batches.

use anyhow::Result;
use serde::Deserialize;

use crate::{bundle::parse_bytes, model::CertificateInput};

#[derive(Debug, Deserialize)]
struct Elbv2DescribeTrustStoresResp {
    #[serde(rename = "TrustStores", default)]
    trust_stores: Vec<Elbv2TrustStoreSummary>,
}

/// Summary metadata for a single ELBv2 trust store.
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
struct CertAndChainResp {
    #[serde(rename = "Certificate")]
    certificate: Option<String>,
    #[serde(rename = "CertificateChain")]
    certificate_chain: Option<String>,
}

fn parse_pem_cert_and_chain(
    label: &str,
    cert: Option<String>,
    chain: Option<String>,
) -> Result<Vec<CertificateInput>> {
    let mut combined_pem = String::new();
    if let Some(c) = cert {
        combined_pem.push_str(&c);
        combined_pem.push('\n');
    }
    if let Some(ch) = chain {
        combined_pem.push_str(&ch);
        combined_pem.push('\n');
    }
    if combined_pem.trim().is_empty() {
        return Ok(Vec::new());
    }
    parse_bytes(label, combined_pem.as_bytes())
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
    let parsed: CertAndChainResp = serde_json::from_str(json_str)?;
    let label = format!("aws-acm://{account}/{region}/{arn}");
    parse_pem_cert_and_chain(&label, parsed.certificate, parsed.certificate_chain)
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
    let parsed: CertAndChainResp = serde_json::from_str(json_str)?;
    let label = format!("aws-acm-pca://{account}/{region}/{arn}");
    parse_pem_cert_and_chain(&label, parsed.certificate, parsed.certificate_chain)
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
    let (cert, chain) = match parsed.server_certificate {
        Some(body) => (body.certificate_body, body.certificate_chain),
        None => (None, None),
    };
    let label = format!("aws-iam://{account}/global/{name}");
    parse_pem_cert_and_chain(&label, cert, chain)
}
