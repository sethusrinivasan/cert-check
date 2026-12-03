# Developer & Coding-Agent Guide (`AGENTS.md`)

This guide gives engineers and coding agents everything needed to understand,
safely modify, and incrementally evolve `cert-check`.

---

## 1. Repository Map

```text
src/
  lib.rs            Library root exporting all modules for tests and reuse
  main.rs           Clap CLI (`ingest`, `scan`, `report`, `status`) + `--fail-on`
  model.rs          JSON/report/metrics/status structs (treat JSON fields as additive)
  bundle.rs         PEM/DER/JSON/directory/stdin/HTTP(S) loader + 24h URL download cache
  aws.rs            Optional passwordless AWS account collector (`aws-scan`, OIDC/IAM only)
  x509.rs           Shared X.509 fact extractor, exact key-bit sizing, rule_metadata()
  crypto_audit.rs   Small-scalar EC check (P-256/P-384), curve checks, RSA factor/e checks,
                    shared SPKI & ECDSA nonce `r` reuse detection
  chain.rs          Cycle-safe RFC 5280 chain builder, signature verification, blocklist precedence
  db.rs             SQLite WAL store, batch commits, scan_runs checkpoints, metrics aggregation
  scanner.rs        Parallel batch scan loop, SIGINT/SIGTERM handling, Lua sandbox,
                    SSRF-safe external fetcher, JSON/HTML/metrics renderers
checks/
  ca-owner.lua          Minimal CA governance policy example
  deep-posture.lua      Extended cryptographic & X.509 posture policy
  tls-baseline-2026.lua CA/B Forum 2026 TLS lifetime, serial, SAN & leaf hygiene policy
  ca-hygiene.lua        RFC 5280 critical BasicConstraints, pathLen & EKU separation policy
policies/
  distrusted-cas.txt Curated SHA-256 + SPKI blocklist (CVE-2026-111943, Entrust, Camerfirma)
specs/
  CertCheckResumableScan.tla / .cfg  TLA+ spec for atomic batch resume & --rescan
  TrustChainValidation.tla / .cfg    TLA+ spec for cycles & distrust precedence
tests/
  common/mod.rs           Pure-Rust ASN.1 DER X.509 generator + `ring` signers
  integration_tests.rs    End-to-end ingestion, posture, crypto, chain, Lua, cache & CLI tests
  formal_invariants.rs    Executable Rust checks matching TLA+ safety invariants
scripts/
  demo.sh                 Reproducible RDS demo
  collect-samples.sh      Validates manifests and regenerates all 13 sample reports
  generate-samples-index.py Builds samples/report.html + vendor copyable disclosure reports
  generate-sbom.py        Converts `cargo metadata` into CycloneDX 1.5 `docs/sbom.cdx.json`
  verify-tla.sh           Runs TLC when `java` and `tla2tools.jar` are available
```

---

## 2. Core Invariants (Do Not Break)

1. **Fail Closed:** Parse errors, trailing DER bytes, broken chains, failed Lua
   scripts, invalid Lua severities, and unverified revocation (unless
   `--allow-revocation-unknown`) must always produce explicit findings—never
   silent compliance.
2. **Single X.509 Extraction Path:** Add new certificate fields in
   [`src/x509.rs`](src/x509.rs) (`extract_certificate_facts`) so JSON/HTML
   reports and Lua `check(cert)` never diverge.
3. **Distrust Precedence:** Any `--blocklist` match (cert SHA-256 or
   `spki:<sha256>`) on a certificate or any ancestor in its chain must override
   `--trust-store` anchors (`broken_chain`). Keep
   [`specs/TrustChainValidation.tla`](specs/TrustChainValidation.tla) in sync.
4. **Atomic Batch Resumability:** Persist results via `Database::save_scan_batch`
   and update `scan_runs` via `checkpoint_run` after every batch. Pending rows
   must never expose stale or partial findings. Keep
   [`specs/CertCheckResumableScan.tla`](specs/CertCheckResumableScan.tla) in sync.
5. **Lua Sandbox Boundaries:** Keep `ChunkMode::Text`, 16 MiB memory cap, 1M
   instruction budget, 256 KiB source / 64 KiB output / 100 findings caps,
   `SerializeOptions::new().serialize_none_to_null(false)` (`None` -> `nil`),
   and strip `dofile`/`loadfile`/`load`/`loadstring`. Never pass private keys to
   Lua or persist them.
6. **Additive Report Schema:** Treat [`src/model.rs`](src/model.rs) fields as
   additive so downstream consumers and [`scripts/generate-samples-index.py`](scripts/generate-samples-index.py)
   continue working cleanly.

---

## 3. Common Extension Recipes

### Adding a New Built-In Rule
1. Add the check in `scanner::inspect_at` (`src/scanner.rs`) or
   `crypto_audit::audit_certificate_key` (`src/crypto_audit.rs`).
2. Add authoritative rationale and RFC/NIST/CVE citations in
   `x509::rule_metadata` (`src/x509.rs`).
3. Add a deterministic fixture test in [`tests/integration_tests.rs`](tests/integration_tests.rs).

### Adding a New Source Adapter (e.g., AWS ACM, RDS, EKS, CT Logs)
1. Keep provider SDK/network logic in a separate adapter module (or pre-ingest
   collector) that normalizes into `Vec<CertificateInput>` with explicit
   `source` and `source_kind` provenance.
2. Reuse `bundle::DownloadCacheConfig` for HTTP(S) feeds so 24-hour caching and
   `--refresh` work consistently.
3. Never mutate checked-in `samples/*/manifest.json` without updating its
   `sha256`, `certificate_count`, and provenance notes.

### Updating Sample Reports or Dashboard
```bash
cargo build --release
./scripts/collect-samples.sh
```
Notice `samples/report.html` is generated exclusively by
[`scripts/generate-samples-index.py`](scripts/generate-samples-index.py); edit
the generator script rather than hand-editing `samples/report.html`.

---

## 4. Verification Commands

```bash
cargo clippy --all-targets -- -D warnings
cargo test
./scripts/demo.sh
./scripts/collect-samples.sh
```
If `java` and `tla2tools.jar` are installed:
```bash
./scripts/verify-tla.sh
```

---

## 5. High-Value Next Increments (Roadmap)

1. **Live OCSP POST & Delta-CRL Verification:** Extend `ExternalFetcher` in
   `src/scanner.rs` to construct RFC 6960 OCSP requests against discovered AIA
   responders and check serial numbers against parsed CRLs.
2. **NameConstraints & CertificatePolicies Validation:** Enforce RFC 5280
   `NameConstraints` (permitted/excluded DNS & IP subtrees) across CA hops in
   `src/chain.rs`.
3. **Read-Only Cloud Inventory Adapters:** Add opt-in adapters for AWS ACM,
   RDS instances, ALB/CloudFront listeners, and Kubernetes Secrets producing
   `CertificateInput` + ownership metadata.
4. **CT-Log & Root-Program Sync:** Add bounded, cached ingest adapters for
   Mozilla Included/Distrusted CSVs and CT monitors (`crt.sh` / static CT).
5. **Distributed Worker Leases:** Add lease columns and an event table if moving
   beyond single-host SQLite WAL execution.
