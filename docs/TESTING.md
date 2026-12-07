# Testing & Verification Guide

This document describes the test suites, formal invariant checks, local check
runners, and AWS Emulator verification workflows in `cert-check`.

---

## 1. Quick Test & Check Commands

| Command | Purpose | Requires Live AWS? |
|---|---|---|
| `./run-tests.sh` | Runs the Rust unit, integration, and formal invariant test suites (`cargo test`). | No |
| `./run-aws-emulator-tests.sh` | Runs AWS-specific Rust tests (`cargo test aws_`) and then a full 5-service `aws-scan` against local `aws/aws-emulator` (scrubs live AWS env vars). | No |
| `./run-local-checks.sh` | Runs all non-AWS-account `cert-check` scans: all 21 sample corpora, trust chains, blocklists, all 6 Lua policies, exhaustive EC scalar sweep, all report formats, MCP stdio, and Cloudflare WASM smoke tests (`--quick` limits to core corpora; `--emulator` adds `aws-scan --emulator`). | No |
| `cargo clippy --all-targets -- -D warnings` | Enforces lint-free builds across library, binary, and test targets. | No |
| `./scripts/demo.sh` | Reproducible RDS global-bundle demo generating JSON and HTML reports. | No |
| `./scripts/collect-samples.sh` | Validates manifests and regenerates all 21 sample reports + dashboard. | No |
| `./scripts/verify-tla.sh` | Runs TLC model checking on `specs/*.tla` when `java` and `tla2tools.jar` are installed. | No |
| `.devcontainer/post-create.sh` | Automatically runs `cargo build`, `./run-tests.sh`, and `./run-local-checks.sh` once when opening in GitHub Codespaces. | No |
| `node cloudflare/test-wasm.mjs` | Builds and tests the Cloudflare WASM module (`inspect`, `scan`, `blocklist`, `policies`, and `mcp` JSON-RPC tools). | No |

---

## 2. Rust Test Suites (`tests/`)

### Test Harness ([`tests/common/mod.rs`](../tests/common/mod.rs))
- Pure-Rust ASN.1 DER X.509 generator with `ring` ECDSA P-256 / P-384 and Ed25519 signers for deterministic certificate, chain, extension, and weak-key fixtures.

### Integration Tests ([`tests/integration_tests.rs`](../tests/integration_tests.rs))
Covers end-to-end behavior across all modules:
- **Ingestion & Caching:** PEM, DER, JSON, directory traversal, trailing DER rejection, and 24-hour HTTP download cache TTL/refresh behavior.
- **Posture & Crypto Audits:** Validity windows, RSA/EC key sizing, small-scalar NIST P-256/P-384 keys (`CVE-2026-111943` class), off-curve EC keys, RSA small factors and low exponents, duplicate SPKIs across subjects, and ECDSA nonce `r` reuse.
- **Trust Chains & Blocklists:** Cycle detection, `BasicConstraints` / `pathLenConstraint` / `KeyUsage`, signature verification, and strict certificate + SPKI distrust precedence over trust anchors.
- **Lua Sandbox:** Policy evaluation, severity validation, instruction/memory/output caps, `nil` handling, bytecode rejection, and SSRF URL filtering (`validate_external_url`).
- **Resumability & Reports:** Atomic batch commits, interrupted run resume, `--rescan`, `--fail-on`, JSON/HTML/Markdown/metrics outputs, and HTML escaping.
- **AWS Scan & Emulator Validation:** JSON payload parsers (`elbv2`, `rolesanywhere`, `acm`, `acm-pca`, `iam`), OIDC flag validation, static `AKIA` refusal, child-process key isolation, permission-gap diagnostics, and loopback endpoint checks for `--emulator`.

### Formal Invariant Tests ([`tests/formal_invariants.rs`](../tests/formal_invariants.rs))
Executable Rust checks verifying the live `Database`, `ChainValidator`, and
`scan_pending` implementation against the TLA+ invariants in [`specs/`](../specs/README.md):
- `PartitionInvariant`, `NoPartialFindingsForPending`, `AtomicBatchVisibility`, and `FailureNeverCompliant`
- `DistrustPrecedence`, `BlockedParentNeverTrusted`, and `TrustedRootInvariant`

---

## 3. Local Offline CLI Runner (`./run-local-checks.sh`)

`./run-local-checks.sh` exercises all `cert-check` scans and checks except those
that require a live AWS account:
1. Verifies `cert-check aws-scan --setup-guide`.
2. Scans `samples/rds-global-bundle.pem` with `policies/distrusted-cas.txt`, `--exhaustive-ec-sweep --check-timeout-secs 60`, `--checkpoint-report`, `--rescan`, `status`, all Lua policies (`deep-posture`, `pqc-nsa-advisory`, `ca-hygiene`, `ca-owner`, `firmware-workload`), and exports `json`, `html`, `markdown`, and `metrics` reports.
3. Validates `samples/us-top100-tls/normalized.pem` against `--trust-store samples/ubuntu-ca-certificates/normalized.pem` with `checks/tls-baseline-2026.lua`.
4. Scans negative and firmware/hardware corpora (`badssl`, `uefi-secure-boot`, `hardware-attestation`) with `deep-posture` / `firmware-workload` and `--exhaustive-ec-sweep`.
5. Scans all remaining normalized corpora under `samples/` (all 21 corpora total unless `--quick` is passed) into `OUT_DIR` (defaults to `/tmp/cert-check-local-run` so the git tree remains clean).
6. Verifies the `cert-check mcp` stdio server (`initialize`, `tools/list`, `list_policies`, `get_rule_metadata`).
7. Runs `./cloudflare/build.sh` and `node cloudflare/test-wasm.mjs` when `node` and `wasm32-unknown-unknown` are installed (skip with `--skip-wasm`).
8. With `--emulator`, runs `cert-check aws-scan --emulator` against a local `aws/aws-emulator` instance and writes JSON, HTML, and Markdown reports into `OUT_DIR`.

---

## 4. Testing `aws-scan` Against `aws/aws-emulator`

Run [`./run-aws-emulator-tests.sh`](../run-aws-emulator-tests.sh) to force all
AWS-specific tests through a local [`aws/aws-emulator`](https://github.com/aws/aws-emulator)
instance (scrubbing live AWS credentials, launching an isolated local emulator
if needed, seeding test certificates across `elbv2`, `rolesanywhere`, `acm`,
`acm-pca`, and `iam`, and verifying `cert-check aws-scan --emulator`):

```bash
./run-aws-emulator-tests.sh
# Skip auto-building the emulator Docker image when testing without Docker build:
./run-aws-emulator-tests.sh --no-build-docker
```

You can also invoke `cert-check aws-scan` directly against a running emulator:

```bash
# Default port 9297 (auto-discovers ~/.aws/emulator/9297/{ca.pem,emulator_credentials,config})
cert-check aws-scan --emulator --region us-east-1 \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua \
  --format json --output /tmp/emulator-report.json

# Or with explicit endpoint and CA bundle flags
cert-check aws-scan \
  --endpoint-url https://127.0.0.1:9297 \
  --ca-bundle ~/.aws/emulator/9297/ca.pem \
  --region us-east-1
```

See [`docs/AWS-OIDC-SETUP.md`](AWS-OIDC-SETUP.md) for emulator setup details.

### Known `aws/aws-emulator` gaps

Tested with `aws/aws-emulator` v1.0.1030, all 10 read-only calls used by
`cert-check` pass, including STS, ELBv2 and its presigned S3 bundle download,
Roles Anywhere, ACM, active ACM-PCA, and IAM. The following upstream gaps
limit additional scenarios:

- [aws-emulator#638](https://github.com/aws/aws-emulator/issues/638): ELBv2
  and ACM calls succeed even when the caller's IAM policy denies them. This
  prevents testing `--strict-permissions` and `AccessDenied` permission-gap
  handling against the emulator; mock CLI tests in
  [`tests/aws_scan.rs`](../tests/aws_scan.rs) cover that
  behavior.
- [aws-emulator#663](https://github.com/aws/aws-emulator/issues/663):
  `ImportCertificateAuthorityCertificate` is rejected when the ACM-PCA
  certificate authority is already `ACTIVE`, limiting CA rotation coverage.
- [aws-emulator#60](https://github.com/aws/aws-emulator/issues/60): ACM
  certificates requested with `CertificateAuthorityArn` report
  `Type = AMAZON_ISSUED` rather than `PRIVATE`.

An additional observed behavior, not yet tracked upstream, is that calling
`acm-pca get-certificate-authority-certificate` on a
`PENDING_CERTIFICATE` CA returns `InvalidStateException` with a CSR-state
message instead of a missing-certificate message.

The emulator serves HTTPS with its self-signed `ca.pem`; pass it via
`--ca-bundle` or `AWS_CA_BUNDLE` rather than disabling TLS verification.
Unclean emulator termination can leave files under
`~/.aws/emulator/<port>/`. The test runner checks that the port is listening
before reusing existing emulator state.
