# Formal TLA+ Specifications

This directory contains TLA+ specifications and TLC model-checking
configurations for the two critical state machines in `cert-check`:

1. [`CertCheckResumableScan.tla`](CertCheckResumableScan.tla)
   ([`CertCheckResumableScan.cfg`](CertCheckResumableScan.cfg)):
   Models content-addressed SQLite ingestion (`INSERT OR IGNORE`), bounded
   parallel worker batching, atomic batch commits, crash/interrupt recovery,
   and `--rescan` resets. Verifies:
   - `PartitionInvariant`: imported certificates are strictly `pending` or `scanned`.
   - `NoPartialFindingsForPending`: pending certificates never expose stale/partial findings.
   - `AtomicBatchVisibility`: uncommitted in-flight batches do not mutate persisted state.
   - `FailureNeverCompliant`: certificates with parse, policy, or blocklist failures are never marked compliant.

2. [`TrustChainValidation.tla`](TrustChainValidation.tla)
   ([`TrustChainValidation.cfg`](TrustChainValidation.cfg)):
   Models bounded X.509 path construction, cycle detection, RFC 5280
   `BasicConstraints` / `KeyUsage` (`keyCertSign`) / `pathLenConstraint`
   checks, and strict certificate + SPKI distrust precedence (for incidents such
   as `CVE-2026-111943` / `2026-150-AWS`). Verifies:
   - `DistrustPrecedence`
   - `BlockedParentNeverTrusted`
   - `TrustedRootInvariant`

## Running TLC

If Java and `tla2tools.jar` are installed:

```bash
./scripts/verify-tla.sh
```

Note: In `CertCheckResumableScan.cfg`, add a `ModelHasError(c) == c \in {"c1", "c2"}`
definition in the TLC Toolbox or pass via an MC wrapper module if using CLI TLC
directly. The Rust test suite (`tests/formal_invariants.rs`) also executes an
exhaustive state-space and graph verification directly against the live Rust
`Database`, `ChainValidator`, and `scan_pending` implementation.
