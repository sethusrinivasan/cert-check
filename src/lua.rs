//! Sandboxed Lua 5.4 policy execution engine for custom `--lua-check` scripts.
//!
//! Enforces strict execution boundaries (text-only chunks, stripped loader globals,
//! 16 MiB heap cap, 1M instruction budget, output/finding caps, and fail-closed
//! severity validation) while reusing the single X.509 extraction path in
//! [`crate::x509::extract_certificate_facts`].

use anyhow::{Context, Result};
use mlua::{HookTriggers, Lua, LuaSerdeExt, SerializeOptions, StdLib};
use serde::Serialize;
use std::{
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};
use x509_parser::prelude::*;

use crate::{
    model::Finding,
    revocation::ExternalArtifact,
    x509::{extract_certificate_facts, AccessDescriptionFact, ExtensionFact},
};

/// Maximum size of a user-supplied Lua policy script (256 KiB).
const MAX_LUA_SOURCE_BYTES: usize = 256 * 1024;
/// Maximum Lua VM heap usage per certificate check (16 MiB) to prevent host OOM.
const MAX_LUA_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum Lua VM instructions allowed per certificate check to bound CPU time.
const MAX_LUA_INSTRUCTIONS: usize = 1_000_000;
/// Maximum serialized JSON payload returned by a Lua `check(cert)` call (64 KiB).
const MAX_LUA_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum number of findings returned by a Lua `check(cert)` call per certificate.
const MAX_LUA_FINDINGS: usize = 100;

/// Certificate fact table serialized into the Lua `check(cert)` sandbox.
#[derive(Debug, Serialize)]
struct LuaCertificate {
    der_hex: String,
    fingerprint_sha256: String,
    spki_fingerprint_sha256: String,
    subject: String,
    issuer: String,
    not_before: String,
    not_after: String,
    not_before_ts: i64,
    not_after_ts: i64,
    validity_days: f64,
    is_ca: bool,
    self_issued: bool,
    signature_algorithm: String,
    public_key_algorithm: String,
    serial_number: String,
    certificate_version: String,
    der_size_bytes: usize,
    key_size_bits: usize,
    rsa_exponent: Option<u64>,
    extension_oids: Vec<String>,
    critical_extension_oids: Vec<String>,
    san_dns_names: Vec<String>,
    san_ip_addresses: Vec<String>,
    san_uri_names: Vec<String>,
    san_rfc822_names: Vec<String>,
    key_usage: Vec<String>,
    extended_key_usage_oids: Vec<String>,
    path_len_constraint: Option<u32>,
    public_key_der_hex: String,
    public_key_bits_hex: String,
    signature_value_hex: String,
    signature_algorithm_parameters_hex: Option<String>,
    authority_info_access: Vec<AccessDescriptionFact>,
    crl_distribution_points: Vec<String>,
    subject_key_identifier_hex: Option<String>,
    authority_key_identifier_hex: Option<String>,
    certificate_policy_oids: Vec<String>,
    extensions: Vec<ExtensionFact>,
    private_key_available: bool,
    private_key_match: Option<bool>,
    private_key_material_exposed: bool,
    sct_timestamps: Vec<String>,
    external_artifacts: Vec<ExternalArtifact>,
}

impl LuaCertificate {
    /// Build the Lua `cert` input table from strict DER bytes and pre-fetched external artifacts.
    fn from_der(der: &[u8], external_artifacts: &[ExternalArtifact]) -> Result<Self> {
        let (rem, cert) =
            parse_x509_certificate(der).context("parsing certificate for Lua check")?;
        if !rem.is_empty() {
            anyhow::bail!(
                "certificate has {} trailing bytes after DER structure",
                rem.len()
            );
        }

        let facts = extract_certificate_facts(der, &cert);
        let validity_days = if facts.not_after_ts > facts.not_before_ts {
            (facts.not_after_ts - facts.not_before_ts) as f64 / 86_400.0
        } else {
            0.0
        };

        Ok(Self {
            der_hex: hex::encode(der),
            fingerprint_sha256: facts.fingerprint_sha256,
            spki_fingerprint_sha256: facts.spki_fingerprint_sha256,
            subject: facts.subject,
            issuer: facts.issuer,
            not_before: facts.not_before,
            not_after: facts.not_after,
            not_before_ts: facts.not_before_ts,
            not_after_ts: facts.not_after_ts,
            validity_days,
            is_ca: facts.is_ca,
            self_issued: facts.self_issued,
            signature_algorithm: facts.signature_algorithm,
            public_key_algorithm: facts.key_algorithm,
            serial_number: facts.serial_number,
            certificate_version: facts.certificate_version,
            der_size_bytes: facts.der_size_bytes,
            key_size_bits: facts.key_size_bits,
            rsa_exponent: facts.rsa_exponent,
            extension_oids: facts.extension_oids,
            critical_extension_oids: facts.critical_extension_oids,
            san_dns_names: facts.san_dns_names,
            san_ip_addresses: facts.san_ip_addresses,
            san_uri_names: facts.san_uri_names,
            san_rfc822_names: facts.san_rfc822_names,
            key_usage: facts.key_usage,
            extended_key_usage_oids: facts.extended_key_usage_oids,
            path_len_constraint: facts.path_len_constraint,
            public_key_der_hex: facts.public_key_der_hex,
            public_key_bits_hex: facts.public_key_bits_hex,
            signature_value_hex: facts.signature_value_hex,
            signature_algorithm_parameters_hex: facts.signature_algorithm_parameters_hex,
            authority_info_access: facts.authority_info_access,
            crl_distribution_points: facts.crl_distribution_points,
            subject_key_identifier_hex: facts.subject_key_identifier_hex,
            authority_key_identifier_hex: facts.authority_key_identifier_hex,
            certificate_policy_oids: facts.certificate_policy_oids,
            extensions: facts.extensions,
            // Private keys are never parsed, persisted, or exposed to Lua.
            private_key_available: false,
            private_key_match: None,
            private_key_material_exposed: false,
            sct_timestamps: facts.sct_timestamps,
            external_artifacts: external_artifacts.to_vec(),
        })
    }
}

/// Restricted in-process Lua 5.4 policy runner.
pub struct LuaChecker {
    source: String,
}

impl LuaChecker {
    /// Load and statically validate a Lua policy file before scanning begins.
    pub fn load(path: &Path) -> Result<Self> {
        let source = std::fs::read_to_string(path)
            .with_context(|| format!("reading Lua check {}", path.display()))?;
        if source.len() > MAX_LUA_SOURCE_BYTES {
            anyhow::bail!("Lua check is larger than 256 KiB");
        }
        if !source.contains("function check") && !source.contains("check = function") {
            anyhow::bail!("Lua check must define check(cert)");
        }
        Ok(Self { source })
    }

    /// Evaluate `check(cert)` inside a fresh sandboxed Lua 5.4 VM for one certificate.
    pub fn run(&self, der: &[u8], external_artifacts: &[ExternalArtifact]) -> Result<Vec<Finding>> {
        let input = LuaCertificate::from_der(der, external_artifacts)?;
        let lua = build_sandboxed_lua()?;

        // Require text-only chunks to block precompiled Lua bytecode injection.
        lua.load(&self.source)
            .set_mode(mlua::ChunkMode::Text)
            .exec()
            .map_err(|error| anyhow::anyhow!("executing Lua check: {error}"))?;

        let check: mlua::Function = lua
            .globals()
            .get("check")
            .map_err(|error| anyhow::anyhow!("Lua check() is missing: {error}"))?;

        // Serialize Option::None as Lua `nil` rather than lightuserdata `null`,
        // so checks like `cert.rsa_exponent ~= nil` work naturally in Lua scripts.
        let ser_opts = SerializeOptions::new().serialize_none_to_null(false);
        let input_value = lua
            .to_value_with(&input, ser_opts)
            .map_err(|error| anyhow::anyhow!("serializing Lua input: {error}"))?;

        let result: mlua::Value = check
            .call(input_value)
            .map_err(|error| anyhow::anyhow!("calling Lua check: {error}"))?;

        let json = lua
            .from_value::<serde_json::Value>(result)
            .map_err(|error| {
                anyhow::anyhow!("Lua check must return an array of findings: {error}")
            })?;

        parse_and_validate_findings(json)
    }
}

/// Construct an isolated Lua 5.4 runtime with minimal stdlib, memory limit, and instruction hook.
fn build_sandboxed_lua() -> Result<Lua> {
    let lua = Lua::new_with(
        StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::UTF8,
        Default::default(),
    )
    .map_err(|error| anyhow::anyhow!("creating Lua runtime: {error}"))?;

    // Enforce a hard heap memory cap so scripts cannot trigger host OOM.
    let _ = lua.set_memory_limit(MAX_LUA_MEMORY_BYTES);

    // Strip dynamic code-loading / file-loading primitives from base globals.
    for name in ["dofile", "loadfile", "load", "loadstring"] {
        let _ = lua.globals().set(name, mlua::Value::Nil);
    }

    // Enforce a bounded VM instruction budget per certificate evaluation.
    let instructions = AtomicUsize::new(0);
    lua.set_hook(
        HookTriggers::new().every_nth_instruction(1000),
        move |_lua, _debug| {
            let total = instructions.fetch_add(1000, Ordering::Relaxed) + 1000;
            if total > MAX_LUA_INSTRUCTIONS {
                Err(mlua::Error::RuntimeError(
                    "Lua instruction limit exceeded".into(),
                ))
            } else {
                Ok(mlua::VmState::Continue)
            }
        },
    );

    Ok(lua)
}

/// Enforce output caps and fail-closed schema/severity validation on Lua-returned findings.
fn parse_and_validate_findings(json: serde_json::Value) -> Result<Vec<Finding>> {
    let encoded = serde_json::to_vec(&json)?;
    if encoded.len() > MAX_LUA_OUTPUT_BYTES {
        anyhow::bail!("Lua check output is larger than 64 KiB");
    }

    // An empty Lua table `{}` serializes as a JSON object; treat it as zero findings.
    let mut findings: Vec<Finding> = if json == serde_json::json!({}) {
        Vec::new()
    } else {
        serde_json::from_value(json.clone()).map_err(|error| {
            anyhow::anyhow!(
                "Lua findings must contain severity, code, message, and remediation: {error}; output={json}"
            )
        })?
    };

    if findings.len() > MAX_LUA_FINDINGS {
        anyhow::bail!("Lua check returned more than 100 findings");
    }

    for finding in &mut findings {
        finding.severity = finding.severity.trim().to_ascii_lowercase();
        if !matches!(
            finding.severity.as_str(),
            "critical" | "high" | "medium" | "low"
        ) {
            anyhow::bail!(
                "Lua finding '{}' has invalid severity '{}' (expected critical|high|medium|low)",
                finding.code,
                finding.severity
            );
        }
        if finding.code.trim().is_empty() {
            anyhow::bail!("Lua finding code must not be empty");
        }
    }

    Ok(findings)
}
