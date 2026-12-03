//! Model Context Protocol (MCP) server exposing `cert-check` certificate
//! inspection, scanning, blocklist checks, and rule metadata over stdio
//! (JSON-RPC 2.0) and HTTP (`POST /mcp`).

use anyhow::{bail, Context, Result};
use base64::Engine;
use serde_json::{json, Value};
#[cfg(feature = "cli")]
use std::io::{self, BufRead, Write};
use x509_parser::prelude::*;

use crate::{
    bundle::parse_bytes,
    chain::Blocklist,
    crypto_audit::CompactEcTarget,
    engine::{
        available_policy_presets, evaluate_in_memory_bundle, extract_compact_ec_targets,
        render_markdown, sweep_ec_scalar_targets, InMemoryScanOptions,
    },
    x509::{extract_certificate_facts, rule_metadata},
};

/// Built-in curated distrust blocklist embedded for zero-config Web, MCP, and edge scans.
pub const DEFAULT_BLOCKLIST_TEXT: &str = include_str!("../policies/distrusted-cas.txt");

/// Supported MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Run the blocking stdio MCP server (reads line-delimited JSON-RPC 2.0 on stdin).
#[cfg(feature = "cli")]
pub fn run_stdio_mcp_server() -> Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = line.context("reading JSON-RPC line from stdin")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(Value::Null, -32700, format!("parse error: {err}"));
                writeln!(out, "{resp}")?;
                out.flush()?;
                continue;
            }
        };
        if let Some(resp) = handle_jsonrpc_message(&msg, true) {
            writeln!(out, "{resp}")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// Handle a single JSON-RPC 2.0 message or batch for MCP (`POST /mcp` or stdio).
/// Returns `None` for JSON-RPC notifications (no `id`).
pub fn handle_jsonrpc_message(msg: &Value, allow_local_fs: bool) -> Option<Value> {
    handle_jsonrpc_message_at(msg, allow_local_fs, None)
}

/// Timestamp-aware variant of `handle_jsonrpc_message` (used by WASM/edge runtimes
/// where `std::time::SystemTime` is unavailable).
pub fn handle_jsonrpc_message_at(
    msg: &Value,
    allow_local_fs: bool,
    now_unix: Option<i64>,
) -> Option<Value> {
    if let Some(arr) = msg.as_array() {
        let mut responses = Vec::new();
        for item in arr {
            if let Some(resp) = handle_single_request(item, allow_local_fs, now_unix) {
                responses.push(resp);
            }
        }
        return if responses.is_empty() {
            None
        } else {
            Some(Value::Array(responses))
        };
    }
    handle_single_request(msg, allow_local_fs, now_unix)
}

fn handle_single_request(
    req: &Value,
    allow_local_fs: bool,
    now_unix: Option<i64>,
) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications carry no `id` and must not emit a response.
    if id.is_none() || method.starts_with("notifications/") {
        return None;
    }
    let id = id.unwrap_or(Value::Null);

    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {
                "tools": { "listChanged": false }
            },
            "serverInfo": {
                "name": "cert-check",
                "version": env!("CARGO_PKG_VERSION")
            },
            "instructions": "X.509 certificate inventory, trust-chain validation, cryptographic entropy audit (including CVE-2026-111943 small-scalar EC checks), distrust blocklist, and CNSA 2.0 / TLS Baseline policy scanner."
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": mcp_tool_definitions(allow_local_fs)
        })),
        "tools/call" => handle_tool_call(&params, allow_local_fs, now_unix),
        other => Err((
            -32601,
            format!("method not found: '{other}'"),
        )),
    };

    match result {
        Ok(res) => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": res
        })),
        Err((code, message)) => Some(jsonrpc_error(id, code, message)),
    }
}

fn jsonrpc_error(id: Value, code: i64, message: String) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

/// JSON Schema tool definitions returned by `tools/list`.
pub fn mcp_tool_definitions(allow_local_fs: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "inspect_certificate",
            "description": "Parse an X.509 certificate (PEM or base64 DER) and extract normalized facts: Subject/Issuer DNs, serial, validity timestamps, key algorithm and exact bit size, signature algorithm, SHA-256 and SPKI SHA-256 digests, SANs, Key Usage, EKU, and extensions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "certificate": {
                        "type": "string",
                        "description": "PEM certificate block or base64-encoded DER bytes."
                    }
                },
                "required": ["certificate"]
            }
        }),
        json!({
            "name": "scan_certificates",
            "description": "Scan one or more PEM/DER/JSON certificates for expiration, weak/ROCA/close-prime RSA, small-scalar/off-curve ECDSA (CVE-2026-111943), broken/untrusted/NameConstraint-violating chains, blocklist hits, and policy presets (deep-posture, tls-baseline-2026, ca-hygiene, pqc-nsa-advisory, firmware-workload, ca-owner).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bundle": {
                        "type": "string",
                        "description": "PEM certificate(s), base64 DER, or JSON bundle string."
                    },
                    "trust_store": {
                        "type": "string",
                        "description": "Optional PEM/JSON trust-store root certificates to validate chains against."
                    },
                    "blocklist": {
                        "type": "string",
                        "description": "Optional extra SHA-256 or spki:<sha256> distrust digests (one per line)."
                    },
                    "use_default_blocklist": {
                        "type": "boolean",
                        "description": "Include built-in distrusted-cas.txt blocklist (eMudhra/emSign, Entrust, Camerfirma). Default true."
                    },
                    "min_rsa_bits": {
                        "type": "integer",
                        "description": "Minimum acceptable RSA key size in bits (default 2048)."
                    },
                    "allow_revocation_unknown": {
                        "type": "boolean",
                        "description": "Suppress offline revocation_not_verified findings (default true)."
                    },
                    "policies": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional policy preset IDs: deep-posture, tls-baseline-2026, ca-hygiene, pqc-nsa-advisory, firmware-workload, ca-owner."
                    },
                    "check_timeout_secs": {
                        "type": "integer",
                        "description": "Per-check wall-clock timeout budget in seconds (1..300, default 60)."
                    },
                    "exhaustive_ec_sweep": {
                        "type": "boolean",
                        "description": "Run exhaustive EC small-scalar sweep beyond d <= 512 for P-256/P-384 keys (default false)."
                    },
                    "exhaustive_ec_max_scalar": {
                        "type": "integer",
                        "description": "Upper scalar bound for exhaustive_ec_sweep (default 65535 native, 1024 WASM)."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["json", "markdown"],
                        "description": "Primary text rendering format (default json)."
                    }
                },
                "required": ["bundle"]
            }
        }),
        json!({
            "name": "check_blocklist",
            "description": "Check certificate PEMs or SHA-256 / spki:<sha256> digests against the curated distrust blocklist (CVE-2026-111943 eMudhra/emSign, Entrust, Camerfirma) and optional custom blocklist entries.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bundle": { "type": "string", "description": "Optional PEM/JSON certificate bundle to hash and check." },
                    "sha256": { "type": "string", "description": "Optional 64-char hex certificate SHA-256 digest." },
                    "spki_sha256": { "type": "string", "description": "Optional 64-char hex SPKI SHA-256 digest." },
                    "blocklist": { "type": "string", "description": "Optional extra blocklist lines." }
                }
            }
        }),
        json!({
            "name": "list_policies",
            "description": "List available built-in posture policy presets and curated distrust blocklist metadata.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        }),
        json!({
            "name": "get_rule_metadata",
            "description": "Look up classification basis and RFC/NIST/CVE citations for any cert-check finding rule code.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": { "type": "string", "description": "Rule code such as low_entropy_ec_key, blocked_certificate, expired, weak_rsa_key." }
                },
                "required": ["code"]
            }
        }),
        json!({
            "name": "scalar_sweep",
            "description": "Run a bounded exhaustive NIST P-256 / P-384 small-scalar sweep slice (start_d..start_d+count-1) to detect CVE-2026-111943 class low-entropy EC keys.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "bundle": { "type": "string", "description": "PEM/JSON certificate bundle string." },
                    "start_d": { "type": "integer", "description": "Starting scalar d >= 513 (default 513)." },
                    "count": { "type": "integer", "description": "Number of scalars to check in this slice (default 512)." },
                    "check_timeout_secs": { "type": "integer", "description": "Per-check timeout budget in seconds (1..300, default 60)." }
                },
                "required": ["bundle"]
            }
        }),
    ];

    if allow_local_fs {
        tools.push(json!({
            "name": "scan_local_source",
            "description": "Load a local PEM/DER/JSON file or directory path on this host and run a full native certificate and chain scan (including ring signature verification).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": { "type": "string", "description": "Local file or directory path." },
                    "trust_store": { "type": "string", "description": "Optional local trust-store file or directory path." },
                    "min_rsa_bits": { "type": "integer", "description": "Minimum RSA modulus bit size (default 2048)." },
                    "allow_revocation_unknown": { "type": "boolean", "description": "Suppress offline revocation_not_verified (default true)." },
                    "policies": { "type": "array", "items": { "type": "string" } }
                },
                "required": ["source"]
            }
        }));
    }

    tools
}

fn handle_tool_call(
    params: &Value,
    allow_local_fs: bool,
    now_unix: Option<i64>,
) -> std::result::Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((-32602, "missing tool 'name'".to_string()))?;
    let mut args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if let Some(ts) = now_unix {
        if let Some(obj) = args.as_object_mut() {
            obj.entry("now_unix").or_insert_with(|| json!(ts));
        }
    }
    let _ = allow_local_fs;

    let outcome: Result<Value> = match name {
        "inspect_certificate" => tool_inspect_certificate(&args),
        "scan_certificates" => tool_scan_certificates(&args),
        "check_blocklist" => tool_check_blocklist(&args),
        "list_policies" => Ok(tool_list_policies()),
        "get_rule_metadata" => tool_get_rule_metadata(&args),
        "scalar_sweep" => tool_scalar_sweep(&args),
        #[cfg(feature = "cli")]
        "scan_local_source" if allow_local_fs => tool_scan_local_source(&args),
        "scan_local_source" => Err(anyhow::anyhow!(
            "scan_local_source is disabled in remote HTTP/WASM mode"
        )),
        other => Err(anyhow::anyhow!("unknown tool '{other}'")),
    };

    match outcome {
        Ok(payload) => {
            let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
            Ok(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": payload,
                "isError": false
            }))
        }
        Err(err) => Ok(json!({
            "content": [{ "type": "text", "text": format!("error: {err}") }],
            "isError": true
        })),
    }
}

/// Inspect one certificate (PEM or base64 DER) and return JSON facts.
pub fn tool_inspect_certificate(args: &Value) -> Result<Value> {
    let raw = args
        .get("certificate")
        .and_then(|v| v.as_str())
        .context("missing 'certificate' string")?;
    let der = decode_single_cert_input(raw)?;
    let (rem, cert) = parse_x509_certificate(&der)
        .map_err(|e| anyhow::anyhow!("X.509 parse error: {e}"))?;
    if !rem.is_empty() {
        bail!("certificate DER contains {} trailing byte(s)", rem.len());
    }
    let facts = extract_certificate_facts(&der, &cert);
    Ok(serde_json::to_value(facts)?)
}

/// Scan an in-memory bundle string and return a full report + Markdown rendering.
pub fn tool_scan_certificates(args: &Value) -> Result<Value> {
    let bundle_text = args
        .get("bundle")
        .and_then(|v| v.as_str())
        .context("missing 'bundle' string")?;
    let bundle_bytes = decode_bundle_input(bundle_text)?;

    let trust_store_bytes = match args.get("trust_store").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => Some(decode_bundle_input(s)?),
        _ => None,
    };
    let chain_context_bytes = match args.get("chain_context").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => Some(decode_bundle_input(s)?),
        _ => None,
    };

    let blocklist = build_combined_blocklist(
        args.get("use_default_blocklist")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        args.get("blocklist").and_then(|v| v.as_str()),
    )?;

    let policies = args
        .get("policies")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let now_unix = args
        .get("now_unix")
        .and_then(|v| v.as_i64())
        .unwrap_or_else(crate::chain::current_utc_timestamp);

    let opts = InMemoryScanOptions {
        source_label: args
            .get("source_label")
            .and_then(|v| v.as_str())
            .unwrap_or("web-or-mcp-upload")
            .to_string(),
        source_kind: args
            .get("source_kind")
            .and_then(|v| v.as_str())
            .unwrap_or("mcp")
            .to_string(),
        now_unix,
        min_rsa_bits: args
            .get("min_rsa_bits")
            .and_then(|v| v.as_u64())
            .unwrap_or(2048) as u32,
        allow_revocation_unknown: args
            .get("allow_revocation_unknown")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        policy_presets: policies,
        check_timeout_secs: args
            .get("check_timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(60)
            .clamp(1, 300),
        exhaustive_ec_sweep: args
            .get("exhaustive_ec_sweep")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        exhaustive_ec_max_scalar: args
            .get("exhaustive_ec_max_scalar")
            .and_then(|v| v.as_u64())
            .map(|v| {
                let raw = v.min(1_048_576) as u32;
                if cfg!(target_arch = "wasm32") {
                    raw.min(1024)
                } else {
                    raw
                }
            })
            .unwrap_or(if cfg!(target_arch = "wasm32") { 1024 } else { 65_535 }),
        chain_context_bytes,
    };

    let report = evaluate_in_memory_bundle(
        &bundle_bytes,
        trust_store_bytes.as_deref(),
        &blocklist,
        &opts,
    )?;
    let markdown = render_markdown(&report);
    let mut val = serde_json::to_value(&report)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("markdown".into(), Value::String(markdown));
    }
    Ok(val)
}

/// Run a single bounded chunk of the exhaustive EC small-scalar sweep (`start_d..start_d+count-1`).
pub fn tool_scalar_sweep(args: &Value) -> Result<Value> {
    let start_d = args.get("start_d").and_then(|v| v.as_u64()).unwrap_or(513) as u32;
    let count = args.get("count").and_then(|v| v.as_u64()).unwrap_or(512) as u32;
    let timeout_secs = args
        .get("check_timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(60)
        .clamp(1, 300);

    if let Some(raw_targets) = args.get("targets") {
        let targets: Vec<CompactEcTarget> = serde_json::from_value(raw_targets.clone())
            .context("invalid 'targets' array for scalar_sweep")?;
        return Ok(sweep_ec_scalar_targets(
            &targets,
            start_d,
            count,
            timeout_secs,
            false,
        ));
    }

    let bundle_text = args
        .get("bundle")
        .and_then(|v| v.as_str())
        .context("missing 'bundle' string or 'targets' array")?;
    let bundle_bytes = decode_bundle_input(bundle_text)?;
    let targets = extract_compact_ec_targets(&bundle_bytes)?;
    if args.get("extract_only").and_then(|v| v.as_bool()).unwrap_or(false) {
        let p256_targets = targets.iter().filter(|t| t.curve == "P-256").count();
        let p384_targets = targets.iter().filter(|t| t.curve == "P-384").count();
        return Ok(json!({
            "p256_targets": p256_targets,
            "p384_targets": p384_targets,
            "targets": targets,
            "matches": [],
            "timed_out": false
        }));
    }
    let include_targets = args
        .get("include_targets")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Ok(sweep_ec_scalar_targets(
        &targets,
        start_d,
        count,
        timeout_secs,
        include_targets,
    ))
}

/// Check certificate bundle or SHA-256/SPKI digests against the blocklist.
pub fn tool_check_blocklist(args: &Value) -> Result<Value> {
    let blocklist = build_combined_blocklist(true, args.get("blocklist").and_then(|v| v.as_str()))?;
    let mut matches = Vec::new();

    if let Some(fp) = args.get("sha256").and_then(|v| v.as_str()) {
        let norm = fp.trim().to_ascii_lowercase();
        matches.push(json!({
            "input": norm,
            "matched": blocklist.cert_sha256.contains(&norm),
            "kind": "cert_sha256"
        }));
    }
    if let Some(spki) = args.get("spki_sha256").and_then(|v| v.as_str()) {
        let norm = spki.trim().strip_prefix("spki:").unwrap_or(spki.trim()).to_ascii_lowercase();
        matches.push(json!({
            "input": norm,
            "matched": blocklist.spki_sha256.contains(&norm),
            "kind": "spki_sha256"
        }));
    }
    if let Some(bundle_text) = args.get("bundle").and_then(|v| v.as_str()) {
        let bytes = decode_bundle_input(bundle_text)?;
        let certs = parse_bytes("blocklist-check", &bytes)?;
        for c in certs {
            if let Ok((rem, parsed)) = parse_x509_certificate(&c.der) {
                if rem.is_empty() {
                    let facts = extract_certificate_facts(&c.der, &parsed);
                    let matched =
                        blocklist.matches(&facts.fingerprint_sha256, &facts.spki_fingerprint_sha256);
                    matches.push(json!({
                        "subject": facts.subject,
                        "fingerprint_sha256": facts.fingerprint_sha256,
                        "spki_fingerprint_sha256": facts.spki_fingerprint_sha256,
                        "matched": matched,
                    }));
                }
            }
        }
    }

    Ok(json!({
        "blocklist_cert_count": blocklist.cert_sha256.len(),
        "blocklist_spki_count": blocklist.spki_sha256.len(),
        "results": matches
    }))
}

/// Return available policy presets and curated blocklist stats.
pub fn tool_list_policies() -> Value {
    let default_bl = Blocklist::parse_str(DEFAULT_BLOCKLIST_TEXT, "default").unwrap_or_default();
    json!({
        "presets": available_policy_presets(),
        "default_blocklist": {
            "file": "policies/distrusted-cas.txt",
            "cert_sha256_count": default_bl.cert_sha256.len(),
            "spki_sha256_count": default_bl.spki_sha256.len(),
            "coverage": [
                "eMudhra / emSign CVE-2026-111943 (AWS-2026-150 / RHSB-2026-012)",
                "Entrust TLS Distrust",
                "AC Camerfirma Distrust"
            ]
        }
    })
}

fn tool_get_rule_metadata(args: &Value) -> Result<Value> {
    let code = args
        .get("code")
        .and_then(|v| v.as_str())
        .context("missing 'code' string")?;
    let (basis, evidence) = rule_metadata(code);
    Ok(json!({
        "code": code,
        "classification_basis": basis,
        "evidence": evidence
    }))
}

#[cfg(feature = "cli")]
fn tool_scan_local_source(args: &Value) -> Result<Value> {
    let source = args
        .get("source")
        .and_then(|v| v.as_str())
        .context("missing 'source' path")?;
    if source.starts_with("http://") || source.starts_with("https://") {
        bail!("scan_local_source only accepts local filesystem paths");
    }
    let path = std::path::Path::new(source);
    let raw_bytes = std::fs::read(path)
        .with_context(|| format!("reading local certificate file {}", path.display()))?;
    let trust_store_bytes = match args.get("trust_store").and_then(|v| v.as_str()) {
        Some(ts) if !ts.trim().is_empty() => Some(
            std::fs::read(ts).with_context(|| format!("reading local trust store {ts}"))?,
        ),
        _ => None,
    };
    let blocklist = build_combined_blocklist(true, None)?;
    let policies = args
        .get("policies")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let opts = InMemoryScanOptions {
        source_label: source.to_string(),
        source_kind: "local-file".into(),
        now_unix: crate::chain::current_utc_timestamp(),
        min_rsa_bits: args
            .get("min_rsa_bits")
            .and_then(|v| v.as_u64())
            .unwrap_or(2048) as u32,
        allow_revocation_unknown: args
            .get("allow_revocation_unknown")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        policy_presets: policies,
        check_timeout_secs: args
            .get("check_timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(60)
            .clamp(1, 300),
        exhaustive_ec_sweep: args
            .get("exhaustive_ec_sweep")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        exhaustive_ec_max_scalar: args
            .get("exhaustive_ec_max_scalar")
            .and_then(|v| v.as_u64())
            .map(|v| {
                let raw = v.min(1_048_576) as u32;
                if cfg!(target_arch = "wasm32") {
                    raw.min(1024)
                } else {
                    raw
                }
            })
            .unwrap_or(if cfg!(target_arch = "wasm32") { 1024 } else { 65_535 }),
        chain_context_bytes: None,
    };

    let report = evaluate_in_memory_bundle(
        &raw_bytes,
        trust_store_bytes.as_deref(),
        &blocklist,
        &opts,
    )?;
    let markdown = render_markdown(&report);
    let mut val = serde_json::to_value(&report)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("markdown".into(), Value::String(markdown));
    }
    Ok(val)
}

fn build_combined_blocklist(use_default: bool, extra_text: Option<&str>) -> Result<Blocklist> {
    let mut bl = if use_default {
        Blocklist::parse_str(DEFAULT_BLOCKLIST_TEXT, "policies/distrusted-cas.txt")?
    } else {
        Blocklist::default()
    };
    if let Some(text) = extra_text {
        if !text.trim().is_empty() {
            let extra = Blocklist::parse_str(text, "custom-blocklist")?;
            bl.cert_sha256.extend(extra.cert_sha256);
            bl.spki_sha256.extend(extra.spki_sha256);
        }
    }
    Ok(bl)
}

fn decode_single_cert_input(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.contains("BEGIN CERTIFICATE") {
        let certs = parse_bytes("certificate", trimmed.as_bytes())?;
        return certs
            .into_iter()
            .next()
            .map(|c| c.der)
            .context("no certificate found in PEM input");
    }
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .context("expected PEM certificate or base64-encoded DER")
}

fn decode_bundle_input(raw: &str) -> Result<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.contains("BEGIN CERTIFICATE")
        || trimmed.starts_with('{')
        || trimmed.starts_with('[')
    {
        return Ok(trimmed.as_bytes().to_vec());
    }
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(trimmed) {
        if decoded.first() == Some(&0x30) {
            return Ok(decoded);
        }
    }
    Ok(raw.as_bytes().to_vec())
}
