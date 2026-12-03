# Technical Capabilities, Policies & Automation Details

This document holds the detailed technical reference for `cert-check`. For a quick overview, see the root [`README.md`](../README.md).

---

## 1. Ingestion & 24-Hour Download Cache ([`src/bundle.rs`](../src/bundle.rs))

- Accepts local PEM/DER files, directories (recursively skipping non-certificate metadata files with warnings), stdin (`-`), JSON bundles, and HTTP(S) URLs.
- **Automatic 1-day cache refresh:** Downloaded HTTP(S) bundles are cached in `$XDG_CACHE_HOME/cert-check/bundles` (or `~/.cache/cert-check/bundles`). Cached copies younger than **24 hours** are reused; copies `>= 24 hours` old are automatically re-downloaded. Override with `--cache-ttl-hours`, `--cache-dir`, `--refresh`, or `--no-cache`.

---

## 2. Built-In X.509, Cryptographic Key & Threat Advisories ([`src/x509.rs`](../src/x509.rs), [`src/crypto_audit.rs`](../src/crypto_audit.rs))

- Exact RSA modulus bit sizing (strips ASN.1 DER leading `0x00` sign bytes) and full RFC 5280 `KeyUsage` (all 9 flags) and `ExtendedKeyUsage` (all 7 standard OIDs + custom OIDs) extraction.
- Built-in posture rules:
  - `parse_error` (including trailing DER bytes)
  - `expired`, `not_yet_valid`, `expires_within_30_days` (for example catching legacy expired firmware/OEM roots such as `MicCor*2011`)
  - `weak_signature_algorithm` (MD2/MD4/MD5/SHA-1)
  - `weak_rsa_key` (default `--min-rsa-bits 2048`), `weak_ec_key` (`< 224` bits)
  - `missing_constraints`
  - `revocation_not_verified` (unless `--allow-revocation-unknown`)
- **`paranoid_crypto`-style audits:**
  - `low_entropy_ec_key`: O(1) detection of NIST P-256 and P-384 public keys matching tiny private scalars ($d \le 512$), the flaw behind [`CVE-2026-111943`](https://nvd.nist.gov/vuln/detail/CVE-2026-111943) / [`AWS-2026-150`](https://aws.amazon.com/security/security-bulletins/2026-150-AWS/) / [`RHSB-2026-012`](https://access.redhat.com/security/cve/cve-2026-111943).
  - `invalid_ec_public_key`: curve equation and range checks for P-256 / P-384.
  - `weak_rsa_small_factor`, `degenerate_rsa_key`, `weak_rsa_exponent`, `low_rsa_exponent` (`e = 3`).
  - Cross-inventory checks: `duplicate_key_across_subjects` (shared SPKI across distinct Subject DNs) and `ecdsa_nonce_reuse` (identical ECDSA `r` across distinct TBS payloads from the same issuer).
- **Post-Quantum Readiness (`checks/pqc-nsa-advisory.lua`):**
  - Aligns with [*NSA Advises Immediate Transition to Post-Quantum Cryptography*](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) (Article `4662430`, Dec 2, 2026) and NSA/CISA/ONCD Cybersecurity Advisory `PP-26-4956` ([*Immediate Actions to Push Toward Post-Quantum*](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)), which advise immediate cryptographic inventory and transition to **CNSA 2.0** (`ML-DSA`, `ML-KEM`, `LMS`/`XMSS`), especially for long-lived PKI and firmware roots. Pass `--lua-check checks/pqc-nsa-advisory.lua` to flag classical keys as **`HIGH`**.

---

## 3. Trust-Chain & Blocklist Validation ([`src/chain.rs`](../src/chain.rs))

- Pass `--trust-store <SOURCE>` (PEM, DER, directory, JSON, or URL) to verify chains against trusted root anchors, and `--blocklist <FILE>` to flag distrusted certificate SHA-256 or `spki:<sha256>` digests (`policies/distrusted-cas.txt`).
- Verifies cycle-free path resolution, `BasicConstraints` (`CA=true`, `pathLenConstraint`), `KeyUsage` (`keyCertSign`), issuer validity windows, and cryptographic signatures via `ring`.
- **Strict distrust precedence:** Any blocked certificate or SPKI in the chain marks the chain `broken_chain` even if anchored to a trusted root.

---

## 4. Resumable Batches, Checkpoints & Reporting ([`src/db.rs`](../src/db.rs), [`src/scanner.rs`](../src/scanner.rs))

- Scans run in parallel batches (`--batch-size`, default `64`) committed atomically to SQLite (WAL mode).
- **Progress & ETA:** Live progress lines (`scanned/total`, `%`, findings, errors, certs/s, ETA) print to `stderr` (suppress with `--quiet`).
- **Graceful abort & resume:** `SIGINT`/`SIGTERM` finishes the current batch, marks the run `interrupted`, and exits `130`; re-running `cert-check scan` automatically resumes remaining `pending` rows. Use `--rescan` to reset and re-evaluate the full inventory.
- **Mid-scan incremental reporting:** Query `cert-check status` or `cert-check report` from another terminal while a scan is active, or pass `--checkpoint-report <PATH> [--checkpoint-format json|html|metrics] [--checkpoint-every N]`. Partial reports set `is_partial: true` and `completion_percent`.
- **Interactive & Copyable Outputs:** `json`, `html` (sortable tables + one-click **Copy report as Markdown**, **Preview Markdown**, and **Download .md** controls), `markdown` (`md`), and `metrics`.
- **CI gating:** Pass `--fail-on <critical|high|medium|low>` to `scan`, `report`, or `aws-scan`.

---

## 5. Restricted Lua Policy Checks ([`checks/`](../checks/))

Custom policies define `check(cert)` and return findings (`severity`, `code`, `message`, `remediation`, optional `classification_basis` / `evidence`):

- [`checks/ca-owner.lua`](../checks/ca-owner.lua): Minimal CA ownership governance rule.
- [`checks/deep-posture.lua`](../checks/deep-posture.lua): Algorithm-aware key sizing, RSA exponent, CA Key Usage, leaf SAN, revocation endpoint, and embedded SCT checks.
- [`checks/tls-baseline-2026.lua`](../checks/tls-baseline-2026.lua): CA/B Forum TLS Baseline checks (200-day / 398-day leaf lifetime caps, 64-bit serial entropy, CA KeyUsage misuse on leaves, multi-wildcard / large SAN fan-out, and `anyExtendedKeyUsage`).
- [`checks/ca-hygiene.lua`](../checks/ca-hygiene.lua): RFC 5280 & root-program CA hygiene checks (critical `BasicConstraints`, unconstrained intermediate CAs lacking `pathLenConstraint`/`NameConstraints`, and multi-purpose CA EKU mixing).
- [`checks/pqc-nsa-advisory.lua`](../checks/pqc-nsa-advisory.lua): Marks non-quantum-resistant classical certificates (`RSA`, `ECDSA`, `Ed25519`, `DSA`) as **`HIGH`** per NSA CSA `PP-26-4956` and NSA Article `4662430` (CNSA 2.0 transition).
- **Sandbox limits:** `Text`-only chunks (no bytecode), 256 KiB source cap, 16 MiB VM heap cap, 1,000,000 instructions/cert, `table|string|math|utf8` stdlibs only (`dofile`/`loadfile`/`load` stripped), `Option::None` mapped to Lua `nil`, 64 KiB / 100 findings output cap, and SSRF-hardened `--fetch-external` caching.

---

## 6. Optional Passwordless AWS Account & AWS Emulator Scan (`aws-scan`, [`src/aws.rs`](../src/aws.rs))

- **Strictly opt-in & AWS-only:** Invoked only via `cert-check aws-scan`; defaults to `aws-cert-check.sqlite` and refuses to mix with non-AWS certificates.
- **Read-only discovery:** Inspects ELBv2 Trust Stores (`elbv2`), IAM Roles Anywhere Trust Anchors (`rolesanywhere`), ACM (`acm`), ACM Private CA (`acm-pca`), and IAM Server Certificates (`iam`). Creates zero AWS resources.
- **No static access keys or tokens (live AWS):** Refuses `AWS_ACCESS_KEY_ID=AKIA...`; relies solely on OIDC web identity (`--role-arn` + `--web-identity-token-file`), `aws login` / `aws sso login`, or compute IAM Roles. See [`docs/AWS-OIDC-SETUP.md`](AWS-OIDC-SETUP.md).
- **Local AWS Emulator (`https://github.com/aws/aws-emulator`):** Pass `--emulator` (or `--endpoint-url <URL>` + `--ca-bundle <PATH>`, or `AWS_ENDPOINT_URL` / `AWS_CA_BUNDLE`) to run `aws-scan` locally without an AWS account. Auto-discovers `~/.aws/emulator/<port>/{ca.pem,emulator_credentials,config}`.

---

## 7. Web Interface, MCP Server & GitHub Actions Automation (21 Sample Corpora)

- **Web UI & REST API (`cert-check serve` & Cloudflare Worker):** Serves an interactive browser scanner at `/` plus `/api/health`, `/api/policies`, `/api/inspect`, `/api/scan`, `/api/blocklist`, and `/mcp`. Deployed on Cloudflare Workers at [`https://cert-check.cancun.workers.dev`](https://cert-check.cancun.workers.dev).
- **MCP Server (`cert-check mcp` & `POST /mcp`):** Exposes `inspect_certificate`, `scan_certificates`, `check_blocklist`, `list_policies`, `get_rule_metadata`, and (in local stdio mode) `scan_local_source` over JSON-RPC 2.0. See [`docs/WEB-AND-MCP.md`](WEB-AND-MCP.md).
- [`.github/workflows/cloudflare-deploy.yml`](../.github/workflows/cloudflare-deploy.yml): Builds `cloudflare/wasm` (`wasm32-unknown-unknown`), runs `node cloudflare/test-wasm.mjs`, and deploys to Cloudflare Workers on pushes to `main`.
- [`.github/workflows/ci.yml`](../.github/workflows/ci.yml): `cargo clippy --all-targets -- -D warnings`, `cargo test`, `aws-scan --setup-guide`, and `./scripts/demo.sh`.
- [`.github/workflows/weekly-report.yml`](../.github/workflows/weekly-report.yml): Weekly cron (Monday `06:00 UTC`) refreshing stale bundles (`scripts/refresh-stale-bundles.py`), regenerating all 21 sample JSON/HTML/Markdown reports (`scripts/collect-samples.sh`), committing updates to `main`, and redeploying GitHub Pages.
- [`.github/workflows/pages.yml`](../.github/workflows/pages.yml): Publishes [`samples/report.html`](../samples/report.html) (`index.html`), per-corpus HTML reports, and `vendor-report.md` files.
- [`.github/workflows/aws-oidc-scan.yml`](../.github/workflows/aws-oidc-scan.yml): Manual-dispatch GitHub Actions OIDC AWS trust-store audit workflow.
