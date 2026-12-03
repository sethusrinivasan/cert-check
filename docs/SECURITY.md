# Security Model

## Threat Model

`cert-check` processes potentially untrusted certificate bytes, untrusted
URLs embedded in X.509 AIA/CRL extensions (when `--fetch-external` is enabled),
user-supplied Lua policy scripts, and optional read-only AWS / AWS Emulator
responses. The scanner is designed to **fail closed**: malformed inputs, broken
chains, failed custom checks, and unverified revocation status never silently
produce a compliant result.

## Controls Implemented

### Input & X.509 Parsing Safety
- Strict ASN.1 DER decoding via `x509-parser`; malformed certificates or
  trailing unparsed bytes after the certificate structure emit `parse_error`
  (`critical`).
- Local file ingestion is capped at 64 MiB per file; HTTP(S) ingestion and
  stdin are capped at 32 MiB with a 30-second HTTP timeout and max 5 redirects.
- Content is deduplicated by SHA-256 fingerprint in SQLite WAL mode with
  foreign keys enabled and parameterized SQL queries throughout.

### Trust-Chain & Cryptographic Controls
- Explicit distrust blocklists (`--blocklist`) match both full-certificate
  SHA-256 digests and `spki:<sha256>` public-key digests across the certificate
  and every issuing ancestor in its chain (`blocked_certificate` /
  `blocked_chain_ancestor`), overriding any trust-store anchor.
- Cryptographic signature verification uses `ring` (via `x509-parser`
  `verify`), catching forged or mismatched signatures (`invalid_chain_signature` /
  `invalid_self_signature`).
- Built-in cryptographic audits (`src/crypto_audit.rs`) detect:
  - Low-entropy small-scalar ECDSA keys (`d <= 512` on NIST P-256 / P-384, the
    failure class behind `CVE-2026-111943` / `2026-150-AWS`).
  - Degenerate or off-curve EC public keys (`invalid_ec_public_key`).
  - RSA small prime factors, invalid/even exponents, and `e=3`
    (`weak_rsa_small_factor`, `weak_rsa_exponent`, `low_rsa_exponent`).
  - Cross-inventory SPKI reuse across distinct Subject DNs
    (`duplicate_key_across_subjects`) and repeated ECDSA signature `r` values
    indicating nonce `k` reuse (`ecdsa_nonce_reuse`).

### Lua Policy Sandbox
- Standard libraries are restricted to `table`, `string`, `math`, and `utf8`;
  filesystem, OS process, package, debug, and network libraries are absent, and
  `dofile`, `loadfile`, `load`, and `loadstring` are removed from globals.
- Precompiled Lua bytecode is blocked via `ChunkMode::Text`.
- Source size is capped at 256 KiB; per-certificate VM heap memory is capped at
  16 MiB; execution is bounded at 1,000,000 VM instructions per certificate; and
  outputs are capped at 100 findings and 64 KiB JSON.
- Returned `severity` values are strictly validated (`critical`, `high`,
  `medium`, `low`). Script or validation failures emit `custom_check_error`
  (`high`).

### SSRF & Output Hardening
- `--fetch-external` is opt-in, caches results per scan run, caps responses at
  8 seconds and 2 MiB, and enforces HTTPS-only across the initial URL and up to
  3 redirects.
- `validate_external_url` blocks `localhost`, `*.localhost`, loopback,
  private RFC 1918, link-local (`169.254.0.0/16`, `fe80::/10`), CGNAT, and
  unspecified/multicast literal IPs before connecting and on every redirect hop.
- HTML reports escape `& < > " '` in all dynamic certificate and finding fields;
  Markdown exports (`--format markdown`) avoid raw HTML injection surfaces.

### AWS Scan & Emulator Isolation Controls
- `cert-check aws-scan` performs strictly read-only AWS CLI calls (`sts`,
  `elbv2`, `rolesanywhere`, `acm`, `acm-pca`, `iam`), isolates its inventory in
  `aws-cert-check.sqlite` by default, and refuses to mix with non-AWS
  certificates.
- For live AWS accounts, `validate_passwordless_auth` fails closed if static
  `AWS_ACCESS_KEY_ID=AKIA...` keys or un-tokenized `AWS_SECRET_ACCESS_KEY`
  variables are present. When `--role-arn` and `--web-identity-token-file` are
  supplied, ambient static AWS credential environment variables are stripped
  from child `aws` processes.
- Emulator credential relaxation and loopback HTTP allowance are gated
  strictly on `--emulator` / `is_loopback_endpoint` (`127.0.0.1`, `localhost`,
  or `[::1]`). Passing `--emulator` with a non-loopback `--endpoint-url` fails
  closed.
- Self-signed AWS Emulator HTTPS certificates are verified by pinning the
  configured `--ca-bundle` / `AWS_CA_BUNDLE` / `~/.aws/emulator/<port>/ca.pem`
  certificate in `reqwest`; TLS certificate verification is never disabled.

### Web UI, MCP & Cloudflare Edge Isolation Controls (OWASP-Aligned)
- **OWASP A01:2021 (Broken Access Control & Path Traversal):**
  - `cert-check serve` binds `127.0.0.1` by default so local scans are not exposed to external networks unless explicitly requested via `--host`.
  - Remote HTTP MCP (`POST /mcp` in both `src/web.rs` and `cloudflare/src/worker.js`) hardcodes `allow_local_fs = false`, omitting `scan_local_source` from `tools/list` and failing closed on `tools/call`. `cert-check mcp` writes JSON-RPC responses strictly to `stdout` and sends diagnostic logs to `stderr`.
  - Local well-known bundle serving (`GET /bundles/<id>.pem` in `src/web.rs`) restricts `<id>` to ASCII `[a-z0-9-]+` and verifies a matching checked-in manifest under `samples/`, rejecting traversal payloads with HTTP `404`.
- **OWASP API4:2023 (Unrestricted Resource Consumption / Upload DoS):**
  - Web UI uploads (`src/web_ui.html`), the native HTTP server (`src/web.rs`), and the Cloudflare Worker (`cloudflare/src/worker.js`) enforce a strict **1 MiB (`1,048,576` byte)** upload and HTTP request body limit (`Content-Length` pre-check and UTF-8 body byte count), returning HTTP `413 Payload Too Large` before invoking the scanner.
  - `src/web.rs` caps header counts (`<= 64`) and rejects `Transfer-Encoding` headers with HTTP `400` to prevent HTTP request parsing desync.
- **OWASP A03:2021 (XSS & Injection) & Browser Hardening:**
  - HTML responses from `src/web_ui.html`, `src/web.rs`, and `cloudflare/src/worker.js` emit `Content-Security-Policy` (`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`. API responses set `Cache-Control: no-store`.
  - All dynamic certificate DNs, SANs, findings, and rendered Markdown segments pass through strict HTML entity escaping (`& < > " '`), and external links use `target="_blank" rel="noopener noreferrer"` to mitigate reverse tabnabbing.
- **OWASP A04 / A05 (Edge Sandboxing & CI/CD Security):**
  - `cloudflare/wasm` builds with `default-features = false` (no SQLite, Lua VM, local filesystem, environment variables, or outbound socket capabilities imported into the WASM module), processing public certificate material statelessly with zero persisted state or private keys.
  - `.github/workflows/cloudflare-deploy.yml` scopes job permissions to `contents: read` and gates deployment solely on `secrets.CLOUDFLARE_API_TOKEN`.
- **OWASP LLM01 / Tool Output Handling (MCP):**
  - Untrusted X.509 Subjects, Issuers, SANs, and blocklist labels are returned strictly as structured JSON/Markdown data; MCP clients and LLM orchestrators must treat extracted certificate strings as untrusted data rather than executable instructions.

### Dependency Security Baseline
- `rusqlite` is pinned at `0.43` (`libsqlite3-sys 0.40.0`, bundling patched
  SQLite `>= 3.54.0` to address `CVE-2026-119375` / `RUSTSEC-2026-0459`).
- `rustls` (`0.23.47`) and `rustls-webpki` (`0.103.17`) are updated in
  `Cargo.lock` and tracked in [`docs/sbom.cdx.json`](sbom.cdx.json).

## Important Limitations

- The in-process Lua VM is a policy extension sandbox, not a hostile-code OS
  isolation boundary. Run untrusted multi-tenant Lua scripts inside an isolated
  non-root container with read-only rootfs, no network namespace, CPU/memory
  cgroups, and seccomp/AppArmor restrictions.
- Offline scans do not perform live OCSP POST queries or full CRL revocation
  enforcement; revocation remains flagged as `revocation_not_verified` unless
  explicitly waived with `--allow-revocation-unknown`.
- Hostname-based DNS rebinding on external CRL/AIA endpoints is not blocked at
  the socket layer when `--fetch-external` is enabled against untrusted
  certificates; pair `--fetch-external` with an egress-filtered proxy/network
  policy in sensitive environments.
- **WASM / Cloudflare Worker Chain Signatures:** The `wasm32-unknown-unknown`
  build omits `ring`-backed cryptographic signature verification (`x509-parser/verify`),
  so the Cloudflare Worker enforces structural RFC 5280 validation
  (`BasicConstraints`, `KeyUsage`, `pathLenConstraint`, validity, SKI/AKI, cycle
  detection, and blocklist precedence) plus entropy checks. Use native CLI
  (`cert-check scan`, `cert-check serve`, or `cert-check mcp`) when full
  cryptographic chain signature verification is required.
- **Public Endpoint Rate Limiting:** Both `cert-check serve` and the unauthenticated
  Cloudflare Workers demo rely on the 1 MiB body cap and Workers per-request
  CPU limits rather than user authentication or per-IP throttling. For public
  multi-tenant production deployments, place them behind Cloudflare WAF rate
  limiting rules or Cloudflare Access authentication.
