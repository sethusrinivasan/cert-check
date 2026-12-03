//! Certificate bundle loading, 24-hour local URL download caching, and
//! normalization across files, directories, HTTP(S) endpoints, stdin, and JSON.

use anyhow::{bail, Context, Result};
use base64::Engine;
#[cfg(feature = "cli")]
use sha2::{Digest, Sha256};
#[cfg(feature = "cli")]
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
#[cfg(feature = "cli")]
use tracing::{info, warn};

use crate::model::CertificateInput;

/// Maximum response size accepted when ingesting an explicit HTTP(S) source (32 MiB).
#[cfg(feature = "cli")]
const MAX_HTTP_INGEST_BYTES: usize = 32 * 1024 * 1024;
/// Maximum file size accepted when reading a single local file (64 MiB).
#[cfg(feature = "cli")]
const MAX_LOCAL_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Default age threshold (1 day = 86,400 seconds) after which cached URL bundles are re-downloaded.
#[cfg(feature = "cli")]
pub const DEFAULT_CACHE_TTL_SECS: u64 = 24 * 60 * 60;

/// Controls local caching for downloaded HTTP(S) certificate bundles.
#[cfg(feature = "cli")]
#[derive(Debug, Clone)]
pub struct DownloadCacheConfig {
    /// Directory storing cached bundle downloads (`None` disables caching).
    pub cache_dir: Option<PathBuf>,
    /// Maximum age before a cached download is treated as stale and re-downloaded.
    pub ttl: Duration,
    /// When true, bypass any fresh cache entry and re-download immediately.
    pub force_refresh: bool,
}

#[cfg(feature = "cli")]
impl Default for DownloadCacheConfig {
    fn default() -> Self {
        Self {
            cache_dir: Some(default_cache_dir()),
            ttl: Duration::from_secs(DEFAULT_CACHE_TTL_SECS),
            force_refresh: false,
        }
    }
}

/// Resolve the default per-user cache directory for downloaded bundles.
#[cfg(feature = "cli")]
pub fn default_cache_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("cert-check").join("bundles");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".cache")
                .join("cert-check")
                .join("bundles");
        }
    }
    std::env::temp_dir().join("cert-check-cache").join("bundles")
}

/// Load and normalize certificates using the default 24-hour URL download cache.
#[cfg(feature = "cli")]
pub fn load_source(source: &str) -> Result<Vec<CertificateInput>> {
    load_source_with_cache(source, &DownloadCacheConfig::default())
}

/// Load and normalize certificates from a file path, directory, HTTP(S) URL, or `-` (stdin).
///
/// For HTTP(S) URLs, cached copies younger than `cache.ttl` (default 1 day) are reused;
/// cached copies aged `>= cache.ttl` are automatically re-downloaded.
#[cfg(feature = "cli")]
pub fn load_source_with_cache(
    source: &str,
    cache: &DownloadCacheConfig,
) -> Result<Vec<CertificateInput>> {
    if source == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .take(MAX_HTTP_INGEST_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .context("reading stdin")?;
        if buf.len() > MAX_HTTP_INGEST_BYTES {
            bail!(
                "stdin input exceeds {} MiB limit",
                MAX_HTTP_INGEST_BYTES / (1024 * 1024)
            );
        }
        return parse_bytes("stdin", &buf);
    }

    if source.starts_with("http://") || source.starts_with("https://") {
        let body = fetch_url_cached(source, cache)?;
        return parse_bytes(source, &body);
    }

    let path = Path::new(source);
    if path.is_dir() {
        return load_directory(path);
    }

    let meta = fs::metadata(path).with_context(|| format!("stat {source}"))?;
    if meta.len() > MAX_LOCAL_FILE_BYTES {
        bail!(
            "file {source} exceeds {} MiB limit",
            MAX_LOCAL_FILE_BYTES / (1024 * 1024)
        );
    }
    let bytes = fs::read(path).with_context(|| format!("reading {source}"))?;
    parse_bytes(source, &bytes)
}

#[cfg(feature = "cli")]
fn fetch_url_cached(url: &str, cache: &DownloadCacheConfig) -> Result<Vec<u8>> {
    let cache_path = cache.cache_dir.as_ref().map(|dir| {
        let key = hex::encode(Sha256::digest(url.as_bytes()));
        dir.join(format!("{key}.bundle"))
    });

    if !cache.force_refresh {
        if let Some(path) = &cache_path {
            if let Ok(meta) = fs::metadata(path) {
                if let Ok(modified) = meta.modified() {
                    if let Ok(age) = SystemTime::now().duration_since(modified) {
                        if age < cache.ttl {
                            if let Ok(bytes) = fs::read(path) {
                                info!(
                                    url,
                                    age_secs = age.as_secs(),
                                    ttl_secs = cache.ttl.as_secs(),
                                    "reusing cached certificate bundle"
                                );
                                return Ok(bytes);
                            }
                        } else {
                            info!(
                                url,
                                age_secs = age.as_secs(),
                                ttl_secs = cache.ttl.as_secs(),
                                "cached certificate bundle is stale (>= TTL); re-downloading"
                            );
                        }
                    }
                }
            }
        }
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .context("building HTTP ingest client")?;
    let response = client
        .get(url)
        .send()
        .with_context(|| format!("fetching {url}"))?
        .error_for_status()
        .with_context(|| format!("HTTP error from {url}"))?;
    if response.content_length().unwrap_or(0) > MAX_HTTP_INGEST_BYTES as u64 {
        bail!(
            "HTTP response from {url} exceeds {} MiB limit",
            MAX_HTTP_INGEST_BYTES / (1024 * 1024)
        );
    }
    let body = response.bytes().context("reading response")?.to_vec();
    if body.len() > MAX_HTTP_INGEST_BYTES {
        bail!(
            "HTTP response from {url} exceeds {} MiB limit",
            MAX_HTTP_INGEST_BYTES / (1024 * 1024)
        );
    }

    if let Some(path) = &cache_path {
        if let Some(parent) = path.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                warn!(path = %parent.display(), %err, "failed to create download cache directory");
            }
        }
        let tmp = path.with_extension("bundle.tmp");
        if fs::write(&tmp, &body).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }

    Ok(body)
}

/// Recursively load certificates from a directory in deterministic path order.
/// Non-certificate auxiliary files (manifests, reports, READMEs) are skipped with a warning,
/// while an empty directory or one with zero parseable certificates fails closed.
#[cfg(feature = "cli")]
fn load_directory(dir: &Path) -> Result<Vec<CertificateInput>> {
    let mut paths = Vec::new();
    collect_files_sorted(dir, &mut paths)?;

    let mut result = Vec::new();
    for path in paths {
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(err) => {
                warn!(path = %path.display(), %err, "skipping unreadable file in directory");
                continue;
            }
        };
        if meta.len() > MAX_LOCAL_FILE_BYTES {
            warn!(path = %path.display(), "skipping oversized file in directory");
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(err) => {
                warn!(path = %path.display(), %err, "skipping unreadable file in directory");
                continue;
            }
        };
        match parse_bytes(&path.display().to_string(), &bytes) {
            Ok(certs) => result.extend(certs),
            Err(err) => {
                warn!(path = %path.display(), %err, "skipping non-certificate file in directory");
            }
        }
    }

    if result.is_empty() {
        bail!("directory '{}' contained no certificates", dir.display());
    }
    Ok(result)
}

#[cfg(feature = "cli")]
fn collect_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .with_context(|| format!("reading directory {}", dir.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let p = entry.path();
        if p.is_dir() {
            collect_files_sorted(&p, out)?;
        } else if p.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

/// Parse raw certificate bundle bytes into normalized `CertificateInput` entries.
pub fn parse_bytes(label: &str, bytes: &[u8]) -> Result<Vec<CertificateInput>> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            return parse_json(label, trimmed);
        }
        let mut result = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
            let after = &rest[start..];
            let end = after
                .find("-----END CERTIFICATE-----")
                .context("unterminated PEM certificate")?
                + "-----END CERTIFICATE-----".len();
            let pem = &after[..end];
            let der = pem_to_der(pem)?;
            result.push(CertificateInput {
                label: label.to_string(),
                der,
            });
            rest = &after[end..];
        }
        if !result.is_empty() {
            return Ok(result);
        }
    }
    if bytes.first() == Some(&0x30) {
        return Ok(vec![CertificateInput {
            label: label.to_string(),
            der: bytes.to_vec(),
        }]);
    }
    bail!("source is not PEM, DER, or supported JSON certificate bundle")
}

fn parse_json(label: &str, text: &str) -> Result<Vec<CertificateInput>> {
    let value: serde_json::Value = serde_json::from_str(text).context("parsing JSON bundle")?;
    let values = value.as_array().cloned().unwrap_or_else(|| {
        value
            .get("certificates")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default()
    });
    if values.is_empty() {
        bail!("JSON bundle contains no certificates")
    }
    values
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let encoded = item
                .as_str()
                .or_else(|| item.get("certificate").and_then(|v| v.as_str()))
                .or_else(|| item.get("certificate_der_base64").and_then(|v| v.as_str()))
                .context(
                    "JSON certificate must be a string or contain certificate/certificate_der_base64",
                )?;
            let der = if encoded.contains("BEGIN CERTIFICATE") {
                pem_to_der(encoded)?
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(encoded.trim())
                    .context("decoding base64 certificate")?
            };
            Ok(CertificateInput {
                label: format!("{label}#{index}"),
                der,
            })
        })
        .collect()
}

/// Decode a single PEM certificate block into DER bytes.
pub fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let body = pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect::<String>();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .context("decoding PEM certificate")
}
