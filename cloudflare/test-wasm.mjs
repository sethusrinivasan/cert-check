import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..");
const wasmBytes = fs.readFileSync(path.join(here, "build/cert_check_wasm.wasm"));
const uiHtml = fs.readFileSync(path.join(here, "build/ui.html"), "utf8");
const workerJs = fs.readFileSync(path.join(here, "src/worker.js"), "utf8");
const bundlesIndex = JSON.parse(
  fs.readFileSync(path.join(here, "build/assets/bundles/index.json"), "utf8")
);

assert(uiHtml.includes("cert-check Web &amp; MCP Scanner"), "UI HTML missing expected title");
assert(uiHtml.includes("/api/scan"), "UI HTML missing /api/scan call");
assert(uiHtml.includes("/mcp"), "UI HTML missing /mcp snippet");
assert(uiHtml.includes("bundle-preset"), "UI HTML missing well-known bundle dropdown");
assert(uiHtml.includes("share-url-input"), "UI HTML missing shareable report URL field");
assert(uiHtml.includes("copyShareUrl"), "UI HTML missing Copy Direct URL action");
assert(uiHtml.includes("select-all-btn"), "UI HTML missing Select All button");
assert(uiHtml.includes("deselect-all-btn"), "UI HTML missing Deselect All button");
assert(uiHtml.includes("toggleFindingPreview"), "UI HTML missing per-finding preview button");
assert(uiHtml.includes("CHECKS-AND-POLICIES.md"), "UI HTML missing Learn more links to CHECKS-AND-POLICIES.md");
assert(uiHtml.includes("opt-exhaustive-ec"), "UI HTML missing exhaustive EC scalar sweep checkbox");
assert(uiHtml.includes("check-timeout"), "UI HTML missing per-check timeout input");
assert(uiHtml.includes("/api/scalar-sweep"), "UI HTML missing /api/scalar-sweep call");
assert(uiHtml.includes("MAX_UPLOAD_BYTES = 1048576"), "UI HTML missing 1 MB upload limit");
assert(
  uiHtml.includes("https://github.com/sethusrinivasan/cert-check"),
  "UI HTML missing GitHub repository link"
);
assert(
  uiHtml.includes("https://sethusrinivasan.github.io/cert-check/"),
  "UI HTML missing recent sample reports link"
);
assert(workerJs.includes("MAX_HTTP_BODY_BYTES = 1048576"), "worker.js missing 1 MB body limit");
assert(workerJs.includes("Content-Security-Policy"), "worker.js missing CSP header");

assert(bundlesIndex.bundles.length >= 20, "expected >= 20 bundled well-known corpora");
for (const entry of bundlesIndex.bundles) {
  const rel = entry.pem_path.replace(/^\/+/, "");
  const assetPath = path.join(here, "build/assets", rel);
  assert(fs.existsSync(assetPath), `missing bundled PEM asset: ${assetPath}`);
}

const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const exports = instance.exports;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function callWasm(fnName, payload, nowUnix = null) {
  let ptr = 0;
  let len = 0;
  if (payload !== null) {
    const encoded = encoder.encode(JSON.stringify(payload));
    len = encoded.length;
    ptr = exports.alloc(len);
    new Uint8Array(exports.memory.buffer, ptr, len).set(encoded);
  }
  try {
    const packed =
      nowUnix === null
        ? exports[fnName](ptr, len)
        : exports[fnName](ptr, len, BigInt(nowUnix));
    const outPtr = Number(packed >> 32n);
    const outLen = Number(packed & 0xffffffffn);
    const jsonText = decoder.decode(new Uint8Array(exports.memory.buffer, outPtr, outLen));
    exports.dealloc(outPtr, outLen);
    return JSON.parse(jsonText);
  } finally {
    if (ptr !== 0 && len > 0) exports.dealloc(ptr, len);
  }
}

const nowUnix = Math.floor(Date.now() / 1000);

// 1. Policies
const policies = callWasm("wasm_list_policies", null);
assert.equal(policies.presets.length, 6, "expected 6 policy presets");
assert(policies.default_blocklist.cert_sha256_count > 0, "expected curated blocklist entries");

// 2. Inspect first RDS cert
const rdsPem = fs.readFileSync(path.join(repoRoot, "samples/rds-global-bundle.pem"), "utf8");
const inspected = callWasm("wasm_inspect_certificate", { certificate: rdsPem });
assert(inspected.fingerprint_sha256.length === 64, "expected SHA-256 fingerprint");
assert(inspected.subject.includes("CN="), "expected parsed subject");

// 3. Scan BadSSL corpus + PQC policy
const badsslPem = fs.readFileSync(path.join(repoRoot, "samples/badssl/normalized.pem"), "utf8");
const scanRes = callWasm(
  "wasm_scan_certificates",
  {
    bundle: badsslPem,
    use_default_blocklist: true,
    allow_revocation_unknown: true,
    policies: ["deep-posture", "pqc-nsa-advisory"],
  },
  nowUnix
);
assert(scanRes.metrics.certificates.total >= 10, "expected >= 10 badssl certs");
const codes = new Set(scanRes.finding_summary.map((f) => f.code));
assert(codes.has("expired"), "expected expired finding");
assert(codes.has("non_pqc_classical_cryptography"), "expected PQC finding");
assert(scanRes.markdown.includes("# Certificate & Trust-Store Security Report"));

// 4. Blocklist check on Mozilla bundle (contains emSign Root CA - G1)
const mozillaPem = fs.readFileSync(path.join(repoRoot, "samples/mozilla/normalized.pem"), "utf8");
const blRes = callWasm("wasm_check_blocklist", { bundle: mozillaPem });
assert(blRes.results.some((r) => r.matched === true), "expected blocklist match in Mozilla sample");

// 5. MCP JSON-RPC initialize, notification, tools/list, tools/call
const initResp = callWasm(
  "wasm_handle_mcp",
  { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
  nowUnix
);
assert.equal(initResp.result.serverInfo.name, "cert-check");

const notifResp = callWasm(
  "wasm_handle_mcp",
  { jsonrpc: "2.0", method: "notifications/initialized" },
  nowUnix
);
assert.equal(notifResp, null, "notifications must return null");

const toolsResp = callWasm(
  "wasm_handle_mcp",
  { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
  nowUnix
);
const toolNames = toolsResp.result.tools.map((t) => t.name);
assert(toolNames.includes("scan_certificates"));
assert(toolNames.includes("scalar_sweep"));
assert(!toolNames.includes("scan_local_source"), "HTTP/WASM MCP must not expose local fs tool");

// 6. Bounded exhaustive EC scalar sweep via WASM (extract_only + compact targets)
const prepRes = callWasm("wasm_scalar_sweep", {
  bundle: badsslPem,
  extract_only: true,
  check_timeout_secs: 60,
});
assert(Array.isArray(prepRes.targets) && prepRes.targets.length >= 1, "expected extracted EC targets");
const sweepRes = callWasm("wasm_scalar_sweep", {
  targets: prepRes.targets,
  start_d: 513,
  count: 512,
  check_timeout_secs: 60,
});
assert.equal(sweepRes.checked_from, 513);
assert.equal(sweepRes.last_checked_d, 1024);
assert.equal(sweepRes.timed_out, false);
assert(uiHtml.includes("isEdgeLimit"), "UI HTML missing resilient non-JSON/edge error handling");
assert(uiHtml.includes("mergeBatchReports"), "UI HTML missing adaptive batch merge fallback");

const callResp = callWasm(
  "wasm_handle_mcp",
  {
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "get_rule_metadata", arguments: { code: "low_entropy_ec_key" } },
  },
  nowUnix
);
assert.equal(callResp.result.isError, false);
assert(callResp.result.structuredContent.classification_basis.includes("Q = d*G"));
assert(callResp.result.structuredContent.evidence.some((e) => e.includes("CVE-2026-111943")));

console.log("Cloudflare WASM & MCP smoke tests passed.");
