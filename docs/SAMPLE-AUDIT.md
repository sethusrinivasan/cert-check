# Sample Regeneration Audit

This audit tracks the reproducible scan pipeline over the 21 checked-in sample
trust stores, firmware roots, and live corporate chain corpora under [`samples/`](../samples/).

## Pipeline Coverage & Behavior

[`scripts/collect-samples.sh`](../scripts/collect-samples.sh) verifies each
manifest's SHA-256 digest and PEM certificate count before scanning and fails
closed if any manifest or normalized input is missing or stale.

By default, regeneration scans the checked-in normalized artifacts offline
without re-downloading upstream URLs so reports stay bit-for-bit reproducible
against the recorded `manifest.json` snapshots. (For live URL ingestion via
`cert-check ingest <url>`, `cert-check` automatically caches downloads locally
and re-downloads whenever a cached copy is `>= 24 hours` old.)

Each bundle is scanned with:
* Built-in X.509, trust-chain, and cryptographic audits (`src/x509.rs`, `src/chain.rs`, `src/crypto_audit.rs`)
* [`policies/distrusted-cas.txt`](../policies/distrusted-cas.txt) (`--blocklist`)
* [`checks/deep-posture.lua`](../checks/deep-posture.lua) (`--lua-check`)
* For `us-top100-tls`: anchored against [`samples/ubuntu-ca-certificates/normalized.pem`](../samples/ubuntu-ca-certificates/normalized.pem) via `--trust-store`

After scanning all 21 corpora,
[`scripts/generate-samples-index.py`](../scripts/generate-samples-index.py)
rebuilds [`samples/report.html`](../samples/report.html) with severity totals,
links to every individual JSON/HTML report, and per-row **Copy vendor report** /
**Preview** buttons containing source provenance, capture/scan timestamps, issue
summaries, and full technical details with references for every `Critical`
finding.

## Corpus Totals (Current Snapshot)

* **21 corpora**: `rds-global`, `aws-trust-services`, `google-pki`,
  `ccadb-mozilla-websites`, `python-certifi`, `ubuntu-ca-certificates`,
  `us-top100-tls`, `amazon-linux`, `android`, `apple`, `badssl`, `bottlerocket`,
  `envoy`, `go`, `hardware-attestation`, `java`, `kubernetes`, `microsoft`,
  `mozilla`, `uefi-secure-boot`, `wolfi`
* **1,793 scanned certificates** across the corpus (`envoy/normalized.pem`
  deduplicates 14 PEM blocks to 5 unique SHA-256 certs; `us-top100-tls`
  deduplicates 271 served leaf+intermediate PEMs from 99/100 US corporate HTTPS
  endpoints to 148 unique certificates)
* See [`docs/TRUST-STORE-ANALYSIS.md`](TRUST-STORE-ANALYSIS.md) for the full
  per-store breakdown and CVE correlation.

## Known Provenance Boundaries

Some platform stores (`amazon-linux`, `bottlerocket`, `go`, `microsoft`, and
`wolfi`) do not publish a single canonical standalone PEM bundle; their folders
retain original source artifacts/notes alongside a clearly labeled normalized
comparison corpus in `manifest.json`. `kubernetes` uses an explicitly labeled
generated test CA. `us-top100-tls` captures publicly served TLS handshake chains
for 99 of 100 flagship US corporate domains (`www.starbucks.com` timed out at
5 seconds) rather than private internal enterprise CA bundles.
