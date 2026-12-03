//! Lightweight local HTTP server providing the Web UI, JSON API, and
//! Streamable HTTP MCP endpoint (`POST /mcp`) backed by the native Rust engine.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};
use tracing::{info, warn};

use crate::mcp::{
    handle_jsonrpc_message, tool_check_blocklist, tool_inspect_certificate, tool_list_policies,
    tool_scalar_sweep, tool_scan_certificates,
};

const WEB_UI_HTML: &str = include_str!("web_ui.html");
const MAX_HTTP_BODY_BYTES: usize = 1_048_576; // 1 MiB strict upload/payload ceiling
const HTML_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

/// Start the blocking HTTP Web UI + API + MCP server on `host:port`.
pub fn serve(host: &str, port: u16) -> Result<()> {
    let addr = format!("{host}:{port}");
    let listener = TcpListener::bind(&addr).with_context(|| format!("binding HTTP server to {addr}"))?;
    let local_addr = listener.local_addr().map(|a| a.to_string()).unwrap_or(addr);
    info!(address = %local_addr, "cert-check Web UI and MCP HTTP server listening");
    println!("cert-check Web UI:  http://{local_addr}/");
    println!("cert-check MCP URL: http://{local_addr}/mcp");
    serve_listener(listener)
}

/// Serve incoming connections on a pre-bound [`TcpListener`].
pub fn serve_listener(listener: TcpListener) -> Result<()> {
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                std::thread::spawn(move || {
                    if let Err(err) = handle_connection(stream) {
                        warn!(%err, "HTTP connection error");
                    }
                });
            }
            Err(err) => warn!(%err, "TCP accept error"),
        }
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream) -> Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_json(&mut stream, 400, &json!({"error":"bad request line"}));
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or("/");

    let mut content_length = 0usize;
    let mut header_count = 0usize;
    loop {
        let mut header_line = String::new();
        if reader.read_line(&mut header_line)? == 0 {
            break;
        }
        let trimmed = header_line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        header_count += 1;
        if header_count > 64 {
            return write_json(&mut stream, 400, &json!({"error":"too many request headers"}));
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let name = k.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") {
                return write_json(&mut stream, 400, &json!({"error":"Transfer-Encoding is not supported"}));
            }
            if name.eq_ignore_ascii_case("content-length") {
                content_length = match v.trim().parse::<usize>() {
                    Ok(n) => n,
                    Err(_) => return write_json(&mut stream, 400, &json!({"error":"invalid Content-Length header"})),
                };
            }
        }
    }

    if content_length > MAX_HTTP_BODY_BYTES {
        let res = write_json(
            &mut stream,
            413,
            &json!({"error":"request body exceeds 1 MB (1048576 byte) limit"}),
        );
        // Half-close write side and briefly drain bounded unread body so HTTP clients
        // receive the 413 response cleanly instead of encountering TCP RST on body write.
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
        let _ = std::io::copy(&mut reader.take((MAX_HTTP_BODY_BYTES * 2) as u64), &mut std::io::sink());
        return res;
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    match (method, path) {
        ("OPTIONS", _) => write_response(&mut stream, 204, "text/plain", b""),
        ("GET", "/") | ("GET", "/index.html") => {
            write_response(&mut stream, 200, "text/html; charset=utf-8", WEB_UI_HTML.as_bytes())
        }
        ("GET", "/api/health") => write_json(
            &mut stream,
            200,
            &json!({
                "status": "ok",
                "mode": "native",
                "version": env!("CARGO_PKG_VERSION"),
                "mcp_endpoint": "/mcp"
            }),
        ),
        ("GET", "/api/policies") => write_json(&mut stream, 200, &tool_list_policies()),
        ("GET", "/bundles/index.json") => match list_sample_bundles() {
            Ok(catalog) => write_json(&mut stream, 200, &catalog),
            Err(err) => write_json(&mut stream, 500, &json!({"error": err.to_string()})),
        },
        ("GET", p) if p.starts_with("/bundles/") && p.ends_with(".pem") => {
            let bundle_id = &p["/bundles/".len()..p.len() - ".pem".len()];
            match read_sample_bundle_pem(bundle_id) {
                Ok(Some(bytes)) => write_response(&mut stream, 200, "application/x-pem-file; charset=utf-8", &bytes),
                Ok(None) => write_json(&mut stream, 404, &json!({"error": format!("unknown bundle '{bundle_id}'")})),
                Err(err) => write_json(&mut stream, 500, &json!({"error": err.to_string()})),
            }
        }
        ("POST", "/api/inspect") => {
            let payload: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => return write_json(&mut stream, 400, &json!({"error": err.to_string()})),
            };
            match tool_inspect_certificate(&payload) {
                Ok(res) => write_json(&mut stream, 200, &res),
                Err(err) => write_json(&mut stream, 400, &json!({"error": err.to_string()})),
            }
        }
        ("POST", "/api/scan") => {
            let payload: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => return write_json(&mut stream, 400, &json!({"error": err.to_string()})),
            };
            match tool_scan_certificates(&payload) {
                Ok(res) => write_json(&mut stream, 200, &res),
                Err(err) => write_json(&mut stream, 400, &json!({"error": err.to_string()})),
            }
        }
        ("POST", "/api/blocklist") => {
            let payload: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => return write_json(&mut stream, 400, &json!({"error": err.to_string()})),
            };
            match tool_check_blocklist(&payload) {
                Ok(res) => write_json(&mut stream, 200, &res),
                Err(err) => write_json(&mut stream, 400, &json!({"error": err.to_string()})),
            }
        }
        ("POST", "/api/scalar-sweep") => {
            let payload: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => return write_json(&mut stream, 400, &json!({"error": err.to_string()})),
            };
            match tool_scalar_sweep(&payload) {
                Ok(res) => write_json(&mut stream, 200, &res),
                Err(err) => write_json(&mut stream, 400, &json!({"error": err.to_string()})),
            }
        }
        ("GET", "/mcp") => write_json(
            &mut stream,
            200,
            &json!({
                "name": "cert-check",
                "transport": "streamable-http",
                "protocol": "mcp-jsonrpc-2.0",
                "post_endpoint": "/mcp"
            }),
        ),
        ("POST", "/mcp") => {
            let msg: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(err) => {
                    return write_json(
                        &mut stream,
                        400,
                        &json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":err.to_string()}}),
                    )
                }
            };
            // Remote HTTP mode keeps `allow_local_fs = false` so HTTP clients cannot read arbitrary host files.
            match handle_jsonrpc_message(&msg, false) {
                Some(resp) => write_json(&mut stream, 200, &resp),
                None => write_response(&mut stream, 202, "application/json", b""),
            }
        }
        _ => write_json(&mut stream, 404, &json!({"error":"not found"})),
    }
}

fn write_json(stream: &mut TcpStream, status: u16, value: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    write_response(stream, status, "application/json; charset=utf-8", &bytes)
}

fn write_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) -> Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => bail!("unsupported HTTP status {status}"),
    };
    let extra_security = if content_type.starts_with("text/html") {
        format!("Content-Security-Policy: {HTML_CSP}\r\n")
    } else if content_type.starts_with("application/json") {
        "Cache-Control: no-store\r\n".to_string()
    } else {
        String::new()
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n{extra_security}Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, Mcp-Session-Id\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

fn resolve_samples_dir() -> Option<PathBuf> {
    let cwd_samples = Path::new("samples");
    if cwd_samples.is_dir() {
        return Some(cwd_samples.to_path_buf());
    }
    let manifest_samples = Path::new(env!("CARGO_MANIFEST_DIR")).join("samples");
    if manifest_samples.is_dir() {
        return Some(manifest_samples);
    }
    None
}

fn is_safe_bundle_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn sample_manifest_and_pem(samples_dir: &Path) -> Vec<(PathBuf, PathBuf)> {
    let mut out = Vec::new();
    let rds_manifest = samples_dir.join("rds-global-manifest.json");
    let rds_pem = samples_dir.join("rds-global-bundle.pem");
    if rds_manifest.is_file() && rds_pem.is_file() {
        out.push((rds_manifest, rds_pem));
    }
    if let Ok(entries) = fs::read_dir(samples_dir) {
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for dir in dirs {
            let manifest = dir.join("manifest.json");
            let pem = dir.join("normalized.pem");
            if manifest.is_file() && pem.is_file() {
                out.push((manifest, pem));
            }
        }
    }
    out
}

fn list_sample_bundles() -> Result<Value> {
    let Some(samples_dir) = resolve_samples_dir() else {
        return Ok(json!({ "bundles": [] }));
    };
    let mut bundles = Vec::new();
    for (manifest_path, _) in sample_manifest_and_pem(&samples_dir) {
        let raw = fs::read_to_string(&manifest_path)
            .with_context(|| format!("reading {}", manifest_path.display()))?;
        let meta: Value = serde_json::from_str(&raw)
            .with_context(|| format!("parsing {}", manifest_path.display()))?;
        let fallback_name = manifest_path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("bundle");
        let id = meta
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(fallback_name);
        if !is_safe_bundle_id(id) {
            continue;
        }
        bundles.push(json!({
            "id": id,
            "certificate_count": meta.get("certificate_count").and_then(Value::as_u64).unwrap_or(0),
            "source_url": meta.get("source_url").and_then(Value::as_str).unwrap_or(""),
            "sha256": meta.get("sha256").and_then(Value::as_str).unwrap_or(""),
            "generated_at_utc": meta.get("generated_at_utc").and_then(Value::as_str).unwrap_or(""),
            "normalization": meta.get("normalization").and_then(Value::as_str).unwrap_or(""),
            "pem_path": format!("/bundles/{id}.pem"),
        }));
    }
    Ok(json!({ "bundles": bundles }))
}

fn read_sample_bundle_pem(bundle_id: &str) -> Result<Option<Vec<u8>>> {
    if !is_safe_bundle_id(bundle_id) {
        return Ok(None);
    }
    let Some(samples_dir) = resolve_samples_dir() else {
        return Ok(None);
    };
    let pem_path = if bundle_id == "rds-global" {
        samples_dir.join("rds-global-bundle.pem")
    } else {
        let manifest_path = samples_dir.join(bundle_id).join("manifest.json");
        if !manifest_path.is_file() {
            return Ok(None);
        }
        samples_dir.join(bundle_id).join("normalized.pem")
    };
    if !pem_path.is_file() {
        return Ok(None);
    }
    let bytes = fs::read(&pem_path).with_context(|| format!("reading {}", pem_path.display()))?;
    Ok(Some(bytes))
}
