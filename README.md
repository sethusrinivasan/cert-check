# cert-check

[![CI](https://github.com/sethusrinivasan/cert-check/actions/workflows/ci.yml/badge.svg)](https://github.com/sethusrinivasan/cert-check/actions/workflows/ci.yml)
[![Weekly Sample Report Refresh](https://github.com/sethusrinivasan/cert-check/actions/workflows/weekly-report.yml/badge.svg)](https://github.com/sethusrinivasan/cert-check/actions/workflows/weekly-report.yml)
[![GitHub Pages Report](https://img.shields.io/badge/GitHub%20Pages-Live%20Report-0969da?logo=github)](https://sethusrinivasan.github.io/cert-check/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust: 1.80+](https://img.shields.io/badge/Rust-stable-orange.svg?logo=rust)](Cargo.toml)

`cert-check` is a resumable Rust CLI for certificate inventory, trust-chain
validation, cryptographic key auditing, and security posture reporting.

It separates **certificate facts** (validity, keys, extensions, signatures),
**trust decisions** (`--trust-store` roots and `--blocklist` SHA-256/SPKI
distrust entries), and **operational evidence** (provenance, batch checkpoints,
metrics, and standards-backed remediation).

---

## Quick Start

```bash
# 1. Ingest a PEM/DER/JSON bundle, directory, URL (cached 24h), or stdin (`-`)
cargo run -- ingest samples/rds-global-bundle.pem \
  --source-kind aws-rds \
  --source-reference https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem

# 2. Scan pending certificates (resumable in batches; supports Ctrl-C checkpoints)
cargo run -- scan \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua

# 3. Inspect status/metrics or render JSON, HTML, or compact metrics reports
cargo run -- status
cargo run -- report --format json --output report.json
cargo run -- report --format html --output report.html
cargo run -- report --format metrics
```

Run the reproducible RDS demo (and see captured output in
[`samples/demo-output.txt`](samples/demo-output.txt)):

```bash
./scripts/demo.sh
```

---

## Key Capabilities

### 1. Ingestion & 24-Hour Download Cache ([`src/bundle.rs`](src/bundle.rs))
* Accepts local PEM/DER files, directories (recursively skipping non-certificate
  metadata files with warnings), stdin (`-`), JSON bundles, and HTTP(S) URLs.
* **Automatic 1-day cache refresh:** Downloaded HTTP(S) bundles are cached in
  `$XDG_CACHE_HOME/cert-check/bundles` (or `~/.cache/cert-check/bundles`).
  Cached copies younger than **24 hours** are reused; copies `>= 24 hours` old
  are automatically re-downloaded. Override with `--cache-ttl-hours`,
  `--cache-dir`, `--refresh`, or `--no-cache`.

### 2. Built-In X.509 & Cryptographic Key Audits ([`src/x509.rs`](src/x509.rs), [`src/crypto_audit.rs`](src/crypto_audit.rs))
* Exact RSA modulus bit sizing (strips ASN.1 DER leading `0x00` sign bytes) and
  full RFC 5280 `KeyUsage` (all 9 flags) and `ExtendedKeyUsage` (all 7 standard
  OIDs + custom OIDs) extraction.
* Built-in posture rules: `parse_error` (including trailing DER garbage),
  `expired`, `not_yet_valid`, `expires_within_30_days`,
  `weak_signature_algorithm` (MD2/MD4/MD5/SHA-1), `weak_rsa_key` (default
  `--min-rsa-bits 2048`), `weak_ec_key` (`< 224` bits), `missing_constraints`,
  and `revocation_not_verified` (unless `--allow-revocation-unknown`).
* **`paranoid_crypto`-style audits:**
  * `low_entropy_ec_key`: O(1) detection of NIST P-256 and P-384 public keys
    matching tiny private scalars ($d \le 512$, the flaw behind
    `CVE-2026-111943` / `2026-150-AWS`).
  * `invalid_ec_public_key`: curve equation and range checks for P-256 / P-384.
  * `weak_rsa_small_factor`, `degenerate_rsa_key`, `weak_rsa_exponent`,
    `low_rsa_exponent` (`e = 3`).
  * Cross-inventory checks: `duplicate_key_across_subjects` (shared SPKI across
    distinct Subject DNs) and `ecdsa_nonce_reuse` (identical ECDSA `r` across
    distinct TBS payloads from the same issuer).

### 3. Trust-Chain & Blocklist Validation ([`src/chain.rs`](src/chain.rs))
* Pass `--trust-store <SOURCE>` (PEM, DER, directory, JSON, or URL) to verify
  chains against trusted root anchors, and `--blocklist <FILE>` to flag
  distrusted certificate SHA-256 or `spki:<sha256>` digests.
* Verifies cycle-free path resolution, `BasicConstraints` (`CA=true`,
  `pathLenConstraint`), `KeyUsage` (`keyCertSign`), issuer validity windows,
  and cryptographic signatures via `ring`.
* **Strict distrust precedence:** Any blocked certificate or SPKI in the chain
  marks the chain `broken_chain` even if anchored to a trusted root.

### 4. Long-Running Scans, Checkpoints & Mid-Scan Reporting ([`src/db.rs`](src/db.rs), [`src/scanner.rs`](src/scanner.rs))
* Scans run in parallel batches (`--batch-size`, default `64`) committed
  atomically to SQLite (WAL mode).
* **Progress & ETA:** Live progress lines (`scanned/total`, `%`, findings,
  errors, certs/s, ETA) print to `stderr` (suppress with `--quiet`).
* **Graceful abort & resume:** `SIGINT`/`SIGTERM` finishes the current batch,
  marks the run `interrupted`, and exits `130`; re-running `cert-check scan`
  automatically resumes remaining `pending` rows. Use `--rescan` to reset and
  re-evaluate the full inventory.
* **Mid-scan incremental reporting:** Query `cert-check status` or
  `cert-check report` from another terminal while a scan is active, or pass
  `--checkpoint-report <PATH> [--checkpoint-format json|html|metrics] [--checkpoint-every N]`
  to write atomic snapshots during execution. Partial reports clearly set
  `is_partial: true` and `completion_percent`.
* **CI gating:** Pass `--fail-on <critical|high|medium|low>` to `scan` or
  `report` to exit non-zero when findings meet or exceed that severity.

### 5. Restricted Lua Policy Checks ([`checks/`](checks/))
Custom checks define `check(cert)` and return findings (`severity`, `code`,
`message`, `remediation`, and optional `classification_basis` / `evidence`):
* [`checks/ca-owner.lua`](checks/ca-owner.lua): Minimal CA ownership governance rule.
* [`checks/deep-posture.lua`](checks/deep-posture.lua): Algorithm-aware key sizing,
  RSA exponent, CA Key Usage, leaf SAN, revocation endpoint, and embedded SCT checks.
* [`checks/tls-baseline-2026.lua`](checks/tls-baseline-2026.lua): CA/B Forum TLS
  Baseline checks (200-day / 398-day leaf lifetime caps, 64-bit serial entropy,
  CA KeyUsage misuse on leaves, multi-wildcard / large SAN fan-out, and
  `anyExtendedKeyUsage`).
* [`checks/ca-hygiene.lua`](checks/ca-hygiene.lua): RFC 5280 & root-program CA
  hygiene checks (critical `BasicConstraints`, unconstrained intermediate CAs
  lacking `pathLenConstraint`/`NameConstraints`, and multi-purpose CA EKU mixing).
* Sandbox limits: `Text`-only chunks (no bytecode), 256 KiB source cap, 16 MiB
  VM heap cap, 1,000,000 instructions/cert, `table|string|math|utf8` stdlibs only
  (`dofile`/`loadfile`/`load` removed), `Option::None` mapped to Lua `nil`,
  64 KiB / 100 findings output cap, and SSRF-hardened `--fetch-external` caching.

### 6. Optional Passwordless AWS Account Trust Store Scan (`aws-scan`, [`src/aws.rs`](src/aws.rs))
Invoke `cert-check aws-scan` ONLY when you want to audit Trust Stores and
certificates inside a single AWS account. Standard `ingest`/`scan`/`report`
commands never call AWS CLI or touch AWS credentials.

* **Account-only isolation:** Defaults to `aws-cert-check.sqlite` (and fails
  closed if pointed at a DB containing non-AWS certificates) so AWS reports
  never mix with local files or sample corpora.
* **Strictly read-only (zero created resources):** Inspects ELBv2 Trust Stores
  (`elbv2`), IAM Roles Anywhere Trust Anchors (`rolesanywhere`), ACM (`acm`),
  ACM Private CA (`acm-pca`), and IAM Server Certificates (`iam`).
* **No static access keys or tokens:** Refuses `AWS_ACCESS_KEY_ID=AKIA...` and
  never prompts for keys or tokens. Relies solely on OIDC web identity
  federation (`--role-arn` + `--web-identity-token-file`), `aws login` /
  `aws sso login` (`--profile`), or attached compute IAM Roles.
* **Guided setup & permission diagnostics:** Run `cert-check aws-scan --setup-guide`
  for step-by-step OIDC + least-privilege IAM instructions using
  [`policies/aws-trust-scan-iam-policy.json`](policies/aws-trust-scan-iam-policy.json)
  and [`policies/aws-oidc-trust-policy.example.json`](policies/aws-oidc-trust-policy.example.json).
  If your session lacks specific read-only permissions, `aws-scan` flags the
  exact missing IAM actions (use `--strict-permissions` to fail closed on any
  blocked service).

```bash
# Print full OIDC + read-only IAM setup steps without touching AWS
cargo run -- aws-scan --setup-guide

# OIDC web identity scan focused solely on your AWS account
cargo run -- aws-scan \
  --role-arn arn:aws:iam::<ACCOUNT_ID>:role/CertCheckTrustAuditRole \
  --web-identity-token-file "$AWS_WEB_IDENTITY_TOKEN_FILE" \
  --region us-east-1 \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua \
  --format html \
  --output aws-trust-report.html

# Local developer browser login (AWS CLI v2 >= 2.32.0) or SSO profile
aws login --profile cert-audit
cargo run -- aws-scan --profile cert-audit --region us-east-1 --output aws-trust-report.json
```

See [`docs/AWS-OIDC-SETUP.md`](docs/AWS-OIDC-SETUP.md) for complete OIDC trust
policies, IAM permissions, and service scoping.

---

## Sample Corpus & Vendor Reports

The [`samples/`](samples/) directory contains 19 normalized trust stores,
vendor root bundles, and live TLS chain corpora (1,779 scanned certificates
total): AWS RDS, AWS Trust Services, Google PKI, CCADB Mozilla Websites,
Python `certifi`, Ubuntu `ca-certificates`, US Top-100 Corporate TLS Chains,
Mozilla, Java, Android, Apple, Microsoft, Amazon Linux, Bottlerocket, Wolfi,
Go, Envoy, Kubernetes, and `badssl`.

* Open [`samples/report.html`](samples/report.html) for the sortable global
  dashboard. Each row has **Copy vendor report**, **Preview**, and **Markdown**
  actions backed by per-folder `vendor-report.md` files (and
  [`samples/rds-global-vendor-report.md`](samples/rds-global-vendor-report.md))
  citing source provenance, timestamps, issue summary, and full technical
  details and references for every `Critical` finding.
* Refresh stale (`>= 1 day` old) upstream downloads and regenerate all sample
  reports locally:
  ```bash
  cargo build --release
  python3 scripts/refresh-stale-bundles.py
  ./scripts/collect-samples.sh
  ```

---

## Verification, Formal Specs & Documentation

| Artifact | Purpose |
|---|---|
| [`AGENTS.md`](AGENTS.md) | Coding-agent & contributor guide: architecture, invariants, and extension recipes. |
| [`docs/DESIGN.md`](docs/DESIGN.md) | Data flow, batch resumability, report contract, and Lua contract. |
| [`docs/AWS-OIDC-SETUP.md`](docs/AWS-OIDC-SETUP.md) | Passwordless OIDC & least-privilege read-only IAM guide for `cert-check aws-scan`. |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Threat model, Lua/SSRF/SQLite/dependency security controls, and limitations. |
| [`docs/TRUST-STORE-ANALYSIS.md`](docs/TRUST-STORE-ANALYSIS.md) | Deep dive on `CVE-2026-111943` (`2026-150-AWS`), Entrust/Camerfirma, `CVE-2026-119375`, and 19-corpus results (incl. US Top-100 TLS). |
| [`docs/CERTIFICATE-SOURCES.md`](docs/CERTIFICATE-SOURCES.md) | Source coverage matrix and future intelligence/CT/OCSP adapters. |
| [`docs/SAMPLE-AUDIT.md`](docs/SAMPLE-AUDIT.md) | Sample corpus regeneration audit and provenance boundaries. |
| [`docs/SBOM.md`](docs/SBOM.md) / [`docs/sbom.cdx.json`](docs/sbom.cdx.json) | CycloneDX 1.5 dependency inventory. |
| [`specs/`](specs/README.md) | TLA+ formal models (`CertCheckResumableScan.tla`, `TrustChainValidation.tla`) + [`scripts/verify-tla.sh`](scripts/verify-tla.sh). |

Run all Rust checks and tests:
```bash
cargo clippy --all-targets -- -D warnings
cargo test
```

---

## GitHub Actions & GitHub Pages

* [`.github/workflows/ci.yml`](.github/workflows/ci.yml): Runs `cargo clippy --all-targets -- -D warnings`, `cargo test`, `aws-scan --setup-guide`, and `./scripts/demo.sh` on every push to `main` and pull request.
* [`.github/workflows/weekly-report.yml`](.github/workflows/weekly-report.yml): Runs weekly (Monday 06:00 UTC) and on manual dispatch to refresh stale public bundles (`scripts/refresh-stale-bundles.py`), regenerate all sample JSON/HTML/Markdown vendor reports (`scripts/collect-samples.sh`), commit updates back to `main`, and redeploy GitHub Pages.
* [`.github/workflows/pages.yml`](.github/workflows/pages.yml): Publishes [`samples/report.html`](samples/report.html) (as `index.html`), all per-corpus HTML reports, and `vendor-report.md` files to GitHub Pages using GitHub Actions.
* [`.github/workflows/aws-oidc-scan.yml`](.github/workflows/aws-oidc-scan.yml): Manual-dispatch workflow running passwordless AWS OIDC account scans via `aws-actions/configure-aws-credentials`.

To publish this repository and enable GitHub Pages (`build_type: workflow`):
```bash
gh repo create cert-check --public --source=. --remote=origin --push
gh api -X POST repos/sethusrinivasan/cert-check/pages -f build_type=workflow
```

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (see also [NOTICE](NOTICE)).
