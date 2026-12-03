# cert-check Design

## Purpose

`cert-check` is a local-first, resumable certificate inventory, trust-chain
validator, and security posture scanner. It accepts certificate material from
files, directories, HTTP(S) URLs, stdin, JSON bundles, and read-only AWS
account / AWS Emulator discovery; normalizes each certificate to DER; persists
inventory, scan-run telemetry, and findings in SQLite; validates trust chains
and cryptographic key health; evaluates optional user-defined Lua policies; and
emits JSON, HTML, Markdown, and metrics reports.

The design intentionally separates:

1. **Certificate facts:** validity windows, issuer/subject DNs, serial/version,
   Key Usage / Extended Key Usage, SANs, key algorithms, exact bit lengths, and
   SHA-256 / SPKI digests.
2. **Trust decisions:** explicit CA trust anchors (`--trust-store`) and explicit
   distrust rules (`--blocklist` supporting certificate and SPKI SHA-256s),
   because removing a root is much broader than blocking a compromised
   intermediate or SPKI.
3. **Operational evidence:** provenance, atomic batch checkpoints, scan-run
   metrics, revocation verification status, and standards-backed remediation.

## Architecture

| Module / Artifact | Responsibility |
|---|---|
| [`src/bundle.rs`](../src/bundle.rs) | Bounded ingestion and normalization from PEM, DER, directories, HTTP(S) (with 24h cache), stdin, and JSON bundles. |
| [`src/aws.rs`](../src/aws.rs) | Optional passwordless read-only AWS account collector (`aws-scan`) for `elbv2`, `rolesanywhere`, `acm`, `acm-pca`, and `iam`, plus local `aws/aws-emulator` endpoint/CA auto-discovery. |
| [`src/x509.rs`](../src/x509.rs) | Single source of truth for X.509 metadata extraction, exact RSA/EC/DSA/EdDSA bit sizing, and rule rationale/evidence metadata. |
| [`src/crypto_audit.rs`](../src/crypto_audit.rs) | `paranoid_crypto`-style audits: small-scalar NIST P-256/P-384 key checks (`CVE-2026-111943` class), curve-point validation, RSA small-factor/exponent checks, shared SPKI detection, and ECDSA nonce (`r`) reuse detection. |
| [`src/chain.rs`](../src/chain.rs) | Cycle-safe trust-chain construction, `BasicConstraints` / `KeyUsage` / `pathLenConstraint` checks, `ring` signature verification, and `--blocklist` distrust precedence. |
| [`src/db.rs`](../src/db.rs) | SQLite WAL store for content-addressed certificates, findings, scan-run checkpoints, `--rescan` resets, and aggregated posture metrics. |
| [`src/scanner.rs`](../src/scanner.rs) | Parallel batch orchestration, progress/ETA reporting, `SIGINT`/`SIGTERM` checkpointing, hardened Lua 5.4 sandbox, cached SSRF-hardened external fetcher, and JSON/HTML/Markdown/metrics report renderers. |
| [`src/model.rs`](../src/model.rs) | Additive serde data models for certificates, findings, reports, status, and metrics. |
| [`src/engine.rs`](../src/engine.rs) | Pure-Rust in-memory inspection, policy preset evaluation, metrics aggregation, and Markdown rendering shared by CLI, Web/MCP, and Cloudflare WASM. |
| [`src/mcp.rs`](../src/mcp.rs) | MCP (Model Context Protocol) JSON-RPC 2.0 server (`cert-check mcp` stdio and `POST /mcp` HTTP). |
| [`src/web.rs`](../src/web.rs) | Lightweight local HTTP server (`cert-check serve`) hosting [`src/web_ui.html`](../src/web_ui.html), REST APIs, and `POST /mcp`. |
| [`cloudflare/`](../cloudflare/wrangler.toml) | Cloudflare Workers wrapper compiling `cert-check` (`default-features = false`) to `wasm32-unknown-unknown` alongside `src/web_ui.html`. |
| [`src/main.rs`](../src/main.rs) | Clap CLI (`ingest`, `scan`, `report`, `status`, `aws-scan`, `mcp`, `serve`) with `--fail-on` CI gates. |
| [`specs/`](../specs/README.md) | Formal TLA+ specifications for resumable batch persistence and trust-chain distrust precedence. |
| [`docs/TESTING.md`](TESTING.md) | Test suites, formal invariant verification, offline runner, and AWS Emulator testing workflow. |

## Data Flow & Resumability

1. **Ingest:** Read source material and normalize certificates to DER. Duplicates
   are ignored by content-addressed SHA-256 fingerprint (`INSERT OR IGNORE`).
   New certificates start in `state = 'pending'`.
2. **Optional AWS / Emulator Discovery (`aws-scan`):** Authenticates via
   passwordless OIDC, `aws login` / `aws sso login`, attached IAM roles, or a
   local loopback `aws/aws-emulator` instance (`--emulator` / `--endpoint-url`).
   Writes exclusively to `aws-cert-check.sqlite` by default and refuses to mix
   with non-AWS inventories.
3. **Index:** Build the candidate CA index from `--trust-store` (if provided)
   plus all imported inventory certificates, and compute inventory-wide
   cross-certificate anomalies (`duplicate_key_across_subjects`,
   `ecdsa_nonce_reuse`).
4. **Batch Scan:** Process `pending` certificates in `--batch-size` chunks
   (default `64`) using Rayon parallelism:
   - Built-in posture rules (`inspect_at`) + cryptographic key audits
   - Trust-chain resolution and signature/constraint verification (`ChainValidator`)
   - Optional restricted Lua policy (`check(cert)`)
5. **Atomic Checkpoints & Mid-Scan Reporting:** After each batch commits in a
   single SQLite transaction, `scan_runs` is updated via `checkpoint_run`, a
   progress/ETA line is written to `stderr`, and an optional
   `--checkpoint-report` file is atomically refreshed (`tmp` + `rename`).
   Because SQLite runs in WAL mode, a second terminal can run `cert-check status`
   or `cert-check report` at any point during a long scan to inspect live
   partial results (`is_partial: true`, `completion_percent`).
6. **Graceful Interrupt & Resume:** On `SIGINT`/`SIGTERM` (or after any hard
   crash), committed batches stay `scanned` while uncommitted certificates remain
   `pending`. Re-running `cert-check scan` automatically resumes from the
   remaining `pending` rows; passing `--rescan` resets all rows cleanly to
   re-evaluate with a new policy or trust store.

## Report Contract

- **JSON (`--format json`)** is the canonical machine-readable output containing
  `is_partial`, `completion_percent`, `sources`, `status` (with `last_run`
  telemetry), `metrics` (severity, population, expiry horizon, trust-chain, and
  algorithm distributions), `finding_summary`, and per-certificate `certificates`.
- **Markdown (`--format markdown` or `md`)** renders a disclosure-ready summary
  of scan metadata, findings, and remediation references.
- **Metrics (`--format metrics`)** emits a compact summary without the full
  per-certificate list for dashboards and monitoring pipelines.
- **HTML (`--format html`)** renders an interactive sortable, filterable review
  view (including a partial-scan banner whenever `is_partial` is true, plus
  Copy, Preview, and Download Markdown actions).

## Lua Extensibility Contract

`check(cert)` receives a read-only `cert` table whose fields match the
normalized report facts plus raw hex encodings (`der_hex`, `public_key_der_hex`,
`signature_value_hex`, `extensions`, `authority_info_access`,
`crl_distribution_points`, `sct_timestamps`, and `external_artifacts`).
Optional fields set to `None` in Rust serialize as Lua `nil` (never
lightuserdata `NULL`), and private keys are never loaded, persisted, or exposed.
