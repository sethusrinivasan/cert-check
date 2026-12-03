//! SSRF-hardened online revocation and external artifact fetcher (OCSP POST and CRL).
//!
//! Used both by built-in online revocation checks in [`crate::scanner`] and to supply
//! bounded `external_artifacts` metadata to [`crate::lua::LuaChecker`] when
//! `--fetch-external` is enabled.

use anyhow::{Context, Result};
use der_parser::der::parse_der;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
};
use x509_parser::prelude::*;

use crate::{engine::builtin_finding, model::Finding};

/// Maximum external CRL/AIA/OCSP HTTP response body size (2 MiB) to bound memory use.
const MAX_EXTERNAL_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;

/// Bounded HTTPS CRL/AIA/OCSP retrieval outcome recorded per certificate endpoint.
#[derive(Debug, Clone, Serialize)]
pub struct ExternalArtifact {
    pub kind: String,
    pub url: String,
    pub status: String,
    pub http_status: Option<u16>,
    pub content_type: Option<String>,
    pub size_bytes: Option<usize>,
    pub sha256: Option<String>,
    pub error: Option<String>,
    pub crl_this_update: Option<String>,
    pub crl_next_update: Option<String>,
    pub crl_number: Option<String>,
    pub revoked_serial_count: Option<usize>,
    pub revoked_serial_matched: Option<bool>,
    pub ocsp_cert_status: Option<String>,
}

impl ExternalArtifact {
    fn base(kind: &str, url: &str, status: &str) -> Self {
        Self {
            kind: kind.to_string(),
            url: url.to_string(),
            status: status.to_string(),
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
        }
    }
}

/// Shared, SSRF-hardened, per-run cached HTTPS artifact fetcher for CRL/AIA/OCSP URLs.
pub struct ExternalFetcher {
    client: reqwest::blocking::Client,
    cache: Mutex<HashMap<String, ExternalArtifact>>,
    raw_crl_cache: Mutex<HashMap<String, Vec<u8>>>,
}

impl ExternalFetcher {
    /// Build a blocking HTTPS client that enforces redirect caps and SSRF URL validation.
    pub fn new() -> Result<Self> {
        // Re-validate every redirect hop so an external server cannot bounce into internal IPs.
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

    /// Fetch and evaluate all CRL Distribution Point and AIA/OCSP URIs referenced by `cert`.
    pub fn fetch_for_cert(
        &self,
        cert: &X509Certificate<'_>,
        issuer_der: Option<&[u8]>,
        now_ts: i64,
    ) -> Vec<ExternalArtifact> {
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
    ) -> ExternalArtifact {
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
    ) -> ExternalArtifact {
        let cache_key = format!("ocsp:{url}:{}", cert.tbs_certificate.raw_serial_as_string());
        if let Ok(guard) = self.cache.lock() {
            if let Some(cached) = guard.get(&cache_key) {
                return cached.clone();
            }
        }
        let fetched = if let Some(issuer_cert) = issuer {
            fetch_ocsp_post(&self.client, url, cert, issuer_cert)
        } else {
            let mut item = ExternalArtifact::base("ocsp", url, "endpoint_discovered");
            item.error = Some(
                "Issuer certificate unavailable in inventory/trust-store to construct OCSP CertID"
                    .into(),
            );
            item
        };
        if let Ok(mut guard) = self.cache.lock() {
            guard.insert(cache_key, fetched.clone());
        }
        fetched
    }
}

/// Evaluate live OCSP/CRL revocation status for `cert` and return `(findings, revocation_confirmed, artifacts)`.
///
/// Returning the fetched `ExternalArtifact` list allows callers (such as the Lua sandbox)
/// to inspect the same responses without repeating network round-trips.
pub fn evaluate_online_revocation(
    fetcher: &ExternalFetcher,
    cert: &X509Certificate<'_>,
    issuer_der: Option<&[u8]>,
    now_ts: i64,
) -> (Vec<Finding>, bool, Vec<ExternalArtifact>) {
    let mut findings = Vec::new();
    let mut confirmed = false;
    let artifacts = fetcher.fetch_for_cert(cert, issuer_der, now_ts);

    for art in &artifacts {
        if art.revoked_serial_matched == Some(true)
            || art.ocsp_cert_status.as_deref() == Some("revoked")
        {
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
            confirmed = true;
            break;
        }
        if art.kind == "ocsp" && art.ocsp_cert_status.as_deref() == Some("good") {
            confirmed = true;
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
                confirmed = true;
            }
        }
    }

    (findings, confirmed, artifacts)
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

fn read_bounded_response(
    response: reqwest::blocking::Response,
    item: &mut ExternalArtifact,
    limit_label: &str,
) -> Option<Vec<u8>> {
    item.http_status = Some(response.status().as_u16());
    item.content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    if response.content_length().unwrap_or(0) > MAX_EXTERNAL_ARTIFACT_BYTES as u64 {
        item.status = "rejected".into();
        item.error = Some(format!("{limit_label} exceeds 2 MiB limit"));
        return None;
    }

    match response.bytes() {
        Ok(bytes) if bytes.len() <= MAX_EXTERNAL_ARTIFACT_BYTES => {
            item.size_bytes = Some(bytes.len());
            item.sha256 = Some(hex::encode(Sha256::digest(&bytes)));
            Some(bytes.to_vec())
        }
        Ok(_) => {
            item.status = "rejected".into();
            item.error = Some(format!("{limit_label} exceeds 2 MiB limit"));
            None
        }
        Err(error) => {
            item.status = "error".into();
            item.error = Some(error.to_string());
            None
        }
    }
}

fn fetch_one(
    client: &reqwest::blocking::Client,
    kind: &str,
    url: &str,
) -> (ExternalArtifact, Option<Vec<u8>>) {
    let mut item = ExternalArtifact::base(kind, url, "error");

    let parsed = match reqwest::Url::parse(url) {
        Ok(value) => {
            if let Err(reason) = validate_external_url(&value) {
                item.error = Some(reason);
                return (item, None);
            }
            value
        }
        Err(error) => {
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
            item.error = Some(error.to_string());
            return (item, None);
        }
    };

    item.status = "fetched".into();
    let Some(bytes) = read_bounded_response(response, &mut item, "response") else {
        return (item, None);
    };

    if kind == "crl" {
        if let Ok((rem, crl)) = parse_x509_crl(&bytes) {
            if rem.is_empty() {
                item.crl_this_update = Some(crl.last_update().to_string());
                item.crl_next_update = crl.next_update().map(|value| value.to_string());
                item.crl_number = crl.crl_number().map(|value| value.to_string());
                item.revoked_serial_count = Some(crl.iter_revoked_certificates().count());
                return (item, Some(bytes));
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
    mut item: ExternalArtifact,
    raw_crl_cache: &Mutex<HashMap<String, Vec<u8>>>,
    cert: &X509Certificate<'_>,
    now_ts: i64,
) -> ExternalArtifact {
    if item.kind != "crl" || item.status != "fetched" {
        return item;
    }
    let crl_bytes = raw_crl_cache
        .lock()
        .ok()
        .and_then(|g| g.get(&item.url).cloned());
    if let Some(bytes) = crl_bytes {
        let (matched, is_stale) =
            check_crl_bytes_for_cert(&bytes, cert.tbs_certificate.raw_serial(), now_ts);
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
) -> ExternalArtifact {
    let mut item = ExternalArtifact::base("ocsp", url, "error");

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

    let Some(bytes) = read_bounded_response(response, &mut item, "OCSP response") else {
        return item;
    };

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

    // SHA-1 OID 1.3.14.3.2.26 + NULL (standard RFC 6960 CertID hashAlgorithm for broad responder compatibility).
    let sha1_alg_inner = [0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00];
    let hash_alg = der_wrap(0x30, &sha1_alg_inner);

    let mut serial_bytes = trim_leading_zeros_slice(cert.tbs_certificate.raw_serial()).to_vec();
    if serial_bytes.is_empty() {
        serial_bytes.push(0);
    } else if (serial_bytes[0] & 0x80) != 0 {
        // Prepend 0x00 so ASN.1 DER INTEGER stays positive.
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
        return Err(format!(
            "OCSP responder returned non-successful status={resp_status}"
        ));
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

    // Optional [0] version shifts subsequent ResponseData field indices by 1.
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
    match cert_status.header.tag().0 {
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
