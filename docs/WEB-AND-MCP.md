# Web UI, MCP Server & Cloudflare Deployment Guide

`cert-check` exposes its certificate inspection, trust-chain validation,
cryptographic entropy audits (`CVE-2026-111943` small-scalar EC checks),
distrust blocklist, and policy presets through three interfaces alongside the
CLI:

1. **Cloudflare Workers Web UI & Remote MCP:** Live at [`https://cert-check.cancun.workers.dev`](https://cert-check.cancun.workers.dev) (Web UI at `/`, Streamable HTTP MCP at `/mcp`).
2. **Local Web UI & HTTP MCP (`cert-check serve`):** Full native Rust engine (including `ring` signature verification) on `http://127.0.0.1:8080`.
3. **Local Stdio MCP (`cert-check mcp`):** Line-delimited JSON-RPC 2.0 over stdin/stdout for desktop/CLI AI agents.

---

## 1. Web Interface & REST API

Start locally with:

```bash
cargo run -- serve --host 127.0.0.1 --port 8080
```

Or use the Cloudflare-hosted Web UI directly at `https://cert-check.cancun.workers.dev/`.

### HTTP Endpoints

| Method & Path | Purpose |
|---|---|
| `GET /` | Interactive Web UI (select a well-known bundle from the dropdown, copy/open shareable `?bundle=<id>&policies=...` direct report links, paste PEM/JSON, or upload `.pem`/`.crt`/`.der` up to 1 MB, toggle policies/blocklist, view findings & rendered Markdown report). |
| `GET /bundles/index.json` | Lists the curated well-known bundles (`badssl`, `rds-global`, `mozilla`, `us-top100-tls`, platform trust stores) with cert counts and upstream source URLs. |
| `GET /bundles/<id>.pem` | Returns the raw PEM corpus for a well-known bundle ID. |
| `GET /api/health` | Runtime health check (`mode`, `version`, `mcp_endpoint`). |
| `GET /api/policies` | Returns the 5 policy presets (`deep-posture`, `tls-baseline-2026`, `ca-hygiene`, `pqc-nsa-advisory`, `ca-owner`) and curated blocklist stats. |
| `POST /api/inspect` | Parses one PEM or base64 DER `certificate` (max HTTP payload 1 MB) and returns normalized X.509 facts. |
| `POST /api/scan` | Scans a `bundle` string (max HTTP payload 1 MB) with optional `trust_store`, `blocklist`, `use_default_blocklist`, `min_rsa_bits`, `allow_revocation_unknown`, and `policies`; returns JSON `Report` + `markdown`. |
| `POST /api/blocklist` | Checks `bundle` PEMs, `sha256`, or `spki_sha256` against `policies/distrusted-cas.txt` + optional custom lines. |
| `GET /mcp` / `POST /mcp` | Streamable HTTP MCP JSON-RPC 2.0 endpoint. |

---

## 2. MCP Server for AI Agents

### Available MCP Tools

| Tool | Inputs | Description |
|---|---|---|
| `inspect_certificate` | `certificate` (PEM or base64 DER) | Extracts Subject/Issuer DNs, serial, validity, key algorithm/bits, signature algorithm, fingerprints, SANs, Key Usage, and EKU. |
| `scan_certificates` | `bundle`, optional `trust_store`, `blocklist`, `use_default_blocklist`, `min_rsa_bits`, `allow_revocation_unknown`, `policies` | Runs posture, crypto entropy, chain, blocklist, and policy checks; returns structured JSON + Markdown report. |
| `check_blocklist` | `bundle`, `sha256`, or `spki_sha256`, optional `blocklist` | Checks digests or certificates against the curated distrust list (`CVE-2026-111943` eMudhra/emSign, Entrust, Camerfirma). |
| `list_policies` | none | Lists policy presets and blocklist metadata. |
| `get_rule_metadata` | `code` | Returns severity classification basis and RFC/NIST/CVE references for any rule code. |
| `scan_local_source` | `source` (local file path), optional `trust_store`, `min_rsa_bits`, `allow_revocation_unknown`, `policies` | **Stdio `cert-check mcp` only** (disabled in remote HTTP/Cloudflare modes). |

### Client Configuration Examples

**Remote Streamable HTTP MCP (Cloudflare Worker):**

```json
{
  "mcpServers": {
    "cert-check": {
      "url": "https://cert-check.cancun.workers.dev/mcp"
    }
  }
}
```

**Local Stdio MCP (`cert-check mcp`):**

```json
{
  "mcpServers": {
    "cert-check": {
      "command": "cert-check",
      "args": ["mcp"]
    }
  }
}
```

---

## 3. Cloudflare Workers Architecture & Auto-Deployment

Under [`cloudflare/`](../cloudflare/):

- [`cloudflare/wasm/`](../cloudflare/wasm/Cargo.toml) compiles `cert-check` with `--no-default-features --target wasm32-unknown-unknown --release` into `cloudflare/build/cert_check_wasm.wasm` (~676 KiB), reusing [`src/engine.rs`](../src/engine.rs), [`src/mcp.rs`](../src/mcp.rs), [`src/x509.rs`](../src/x509.rs), [`src/crypto_audit.rs`](../src/crypto_audit.rs), [`src/chain.rs`](../src/chain.rs), and [`policies/distrusted-cas.txt`](../policies/distrusted-cas.txt) with zero duplicated logic.
- [`cloudflare/build.sh`](../cloudflare/build.sh) builds the WASM module and copies [`src/web_ui.html`](../src/web_ui.html) into `cloudflare/build/ui.html`.
- [`cloudflare/src/worker.js`](../cloudflare/src/worker.js) instantiates the WASM module and serves `/`, `/api/*`, and `/mcp`.

### Local Manual Deploy

```bash
rustup target add wasm32-unknown-unknown
bash cloudflare/build.sh
node cloudflare/test-wasm.mjs
cd cloudflare && npx wrangler deploy
```

### Automatic Deployment via GitHub Actions

[`.github/workflows/cloudflare-deploy.yml`](../.github/workflows/cloudflare-deploy.yml) automatically builds the WASM bundle, runs `node cloudflare/test-wasm.mjs`, and deploys to Cloudflare Workers on pushes to `main` touching `src/**`, `cloudflare/**`, `policies/**`, or Cargo manifests.

To enable live auto-deploy in GitHub Actions:
1. Create a Cloudflare API Token with the **Edit Cloudflare Workers** template (`Workers Scripts: Edit`, `Account Settings: Read`).
2. In your GitHub repository go to **Settings -> Secrets and variables -> Actions** and add repository secret **`CLOUDFLARE_API_TOKEN`** (and optionally `CLOUDFLARE_ACCOUNT_ID`).
