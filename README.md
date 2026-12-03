# cert-check

[![CI](https://github.com/sethusrinivasan/cert-check/actions/workflows/ci.yml/badge.svg)](https://github.com/sethusrinivasan/cert-check/actions/workflows/ci.yml)
[![Weekly Sample Report Refresh](https://github.com/sethusrinivasan/cert-check/actions/workflows/weekly-report.yml/badge.svg)](https://github.com/sethusrinivasan/cert-check/actions/workflows/weekly-report.yml)
[![GitHub Pages Report](https://img.shields.io/badge/GitHub%20Pages-Live%20Report-0969da?logo=github)](https://sethusrinivasan.github.io/cert-check/)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/sethusrinivasan/cert-check?quickstart=1)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust: stable](https://img.shields.io/badge/Rust-stable-orange.svg?logo=rust)](Cargo.toml)

`cert-check` is a resumable Rust CLI for X.509 certificate inventory, trust-chain
validation, cryptographic key auditing, and security posture reporting across
local trust bundles, firmware/hardware roots, TLS endpoints, and AWS accounts.

![cert-check live CLI demo](docs/demo.gif)

---

## Motivation

Relying on pre-packaged OS/browser root bundles, vendor firmware stores, or
cloud Mutual TLS trust stores without independent verification creates severe
security blind spots:

* **Critical Key Flaws Inside Trusted Bundles (eMudhra / `CVE-2026-111943`):**
  Incidents such as [`CVE-2026-111943`](https://nvd.nist.gov/vuln/detail/CVE-2026-111943)
  ([`AWS-2026-150`](https://aws.amazon.com/security/security-bulletins/2026-150-AWS/),
  [`RHSB-2026-012`](https://access.redhat.com/security/cve/cve-2026-111943))
  showed weak small-scalar ECDSA CA keys shipping inside widely distributed root
  chains. Built-in key entropy checks and distrust blocklists detect these roots
  before production reliance.
* **Cloud & Firmware Trust Store Gaps:**
  Cloud admission checks (such as ELBv2 Trust Stores, [Issue #1](https://github.com/sethusrinivasan/cert-check/issues/1))
  and OEM UEFI/hardware bundles often retain expired CAs (`MicCor*2011`), missing
  RFC 5280 constraints, or weak EC scalars without surfacing alerts.
* **Immediate Post-Quantum Transition (NSA CSA `PP-26-4956` & CNSA 2.0):**
  In [*NSA Advises Immediate Transition to Post-Quantum Cryptography*](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
  (Article `4662430`, Dec 2, 2026) and Cybersecurity Advisory `PP-26-4956`
  [*Immediate Actions to Push Toward Post-Quantum*](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF),
  NSA/CISA/ONCD advise immediate cryptographic inventory and transition to
  **CNSA 2.0** (`ML-DSA`, `ML-KEM`, `LMS`/`XMSS`), especially for hard-to-update
  PKI and firmware roots. Pass `--lua-check checks/pqc-nsa-advisory.lua` to flag
  non-PQC classical certificates as **`HIGH`**.

---

## Quick Start

```bash
# 1. Ingest and scan a local, OS, firmware, or URL certificate bundle
cargo run -- ingest samples/rds-global-bundle.pem --source-kind aws-rds
cargo run -- scan --allow-revocation-unknown --blocklist policies/distrusted-cas.txt --lua-check checks/deep-posture.lua
cargo run -- report --format html --output report.html

# 2. Check NSA CNSA 2.0 Post-Quantum readiness (flags classical keys as HIGH)
cargo run -- scan --rescan --allow-revocation-unknown --lua-check checks/pqc-nsa-advisory.lua

# 3. Optional passwordless AWS account scan (OIDC / aws login / IAM role; no access keys)
cargo run -- aws-scan --setup-guide
cargo run -- aws-scan --region us-east-2 --blocklist policies/distrusted-cas.txt --lua-check checks/deep-posture.lua --format html --output aws-trust-report.html
```

Run the reproducible RDS demo and all Rust tests:
```bash
./scripts/demo.sh
cargo clippy --all-targets -- -D warnings && cargo test
```

---

## Live Sample Dashboard (21 Corpora)

View the sortable dashboard on **[GitHub Pages](https://sethusrinivasan.github.io/cert-check/)**
(or [`samples/report.html`](samples/report.html)), refreshed weekly via GitHub
Actions—covering AWS RDS, AWS Trust Services, Google PKI, Mozilla/CCADB, Apple,
Microsoft, Android, Linux/container distros, US Top-100 Corporate TLS chains,
UEFI Secure Boot (`PK`/`KEK`/`DB`), and Hardware Attestation Roots (`AMD SEV-SNP`,
`Intel SGX`, `Yubico PIV`). HTML reports include built-in **Copy report as Markdown**,
**Preview**, and **Download `.md`** actions.

---

## Documentation (`docs/` & `specs/`)

| Guide | Contents |
|---|---|
| [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) | Full CLI architecture, X.509/crypto/chain rules, Lua policies, AWS scan flags & CI/Pages automation. |
| [`docs/AWS-OIDC-SETUP.md`](docs/AWS-OIDC-SETUP.md) | Step-by-step passwordless OIDC, `aws login`, and least-privilege read-only IAM policy setup. |
| [`docs/DESIGN.md`](docs/DESIGN.md) | Data flow, SQLite WAL batch resumability, report schema, and Lua sandbox contract. |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Threat model, SSRF controls, Lua VM limits, and known boundaries. |
| [`docs/TRUST-STORE-ANALYSIS.md`](docs/TRUST-STORE-ANALYSIS.md) | Research findings on `CVE-2026-111943`, Entrust/Camerfirma, and sample corpora. |
| [`docs/CERTIFICATE-SOURCES.md`](docs/CERTIFICATE-SOURCES.md) | Non-classified public bundle & firmware/hardware source catalog. |
| [`docs/SAMPLE-AUDIT.md`](docs/SAMPLE-AUDIT.md) | Sample corpus provenance, caching, and regeneration workflow. |
| [`docs/SBOM.md`](docs/SBOM.md) / [`docs/sbom.cdx.json`](docs/sbom.cdx.json) | CycloneDX 1.5 dependency inventory. |
| [`specs/README.md`](specs/README.md) | TLA+ safety models and verification scripts. |
| [`AGENTS.md`](AGENTS.md) | Contributor & coding-agent guide. |

---

## Attributions & References

* **Advisories & Standards:** NSA/CISA/ONCD PQC Advisory ([`Article 4662430`](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/),
  [CSA `PP-26-4956` PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)),
  CNSA 2.0, NIST FIPS 203–205 / SP 800-56A / SP 800-57, [`CVE-2026-111943`](https://nvd.nist.gov/vuln/detail/CVE-2026-111943)
  ([`AWS-2026-150`](https://aws.amazon.com/security/security-bulletins/2026-150-AWS/),
  [`RHSB-2026-012`](https://access.redhat.com/security/cve/cve-2026-111943)),
  RFC 5280 / 6960 / 8708, CA/B Forum TLS Baseline & Ballot SC-081v3, and `paranoid_crypto`.
* **Public Corpora:** Mozilla/curl.se, CCADB, AWS RDS & Trust Services, Google PKI, Microsoft Trusted Root & `secureboot_objects`, AMD SEV-SNP KDS, Intel SGX Root CA, Yubico PIV, Apple, Android AOSP, Ubuntu, `certifi`, Amazon Linux, Bottlerocket, Wolfi, Go, Envoy, Kubernetes, and `badssl.com`.
* **Libraries:** `x509-parser`, `ring`, `mlua` (Lua 5.4), `rusqlite` (SQLite), `reqwest` (`rustls-tls`), `rayon`, `clap`, `serde`, `sha2`, `chrono`, `time`, and `tracing`.

---

## Disclaimer & Limitation of Liability

**Educational & Security Awareness Only:** `cert-check` was created for educational, research, and security awareness purposes. It does not constitute formal compliance certification or security advice. Only scan endpoints, bundles, and AWS accounts you own or are explicitly authorized to assess.

**No Warranty & Zero Liability:** THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. THE AUTHORS AND CONTRIBUTORS ASSUME NO LIABILITY WHATSOEVER FOR ANY DIRECT, INDIRECT, INCIDENTAL, CONSEQUENTIAL, OR SPECIAL DAMAGES, LOSS OF DATA, SERVICE DISRUPTION, AUDIT RELIANCE, OR OTHER CLAIMS ARISING FROM THE USE OR MISUSE OF THIS TOOL (SEE [`LICENSE`](LICENSE) SECTIONS 7 AND 8).

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (see [NOTICE](NOTICE)).
