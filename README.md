# cert-check

[![CI](https://img.shields.io/github/actions/workflow/status/sethusrinivasan/cert-check/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/sethusrinivasan/cert-check/actions/workflows/ci.yml)
[![Weekly Report](https://img.shields.io/github/actions/workflow/status/sethusrinivasan/cert-check/weekly-report.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=Weekly%20Report)](https://github.com/sethusrinivasan/cert-check/actions/workflows/weekly-report.yml)
[![GitHub Pages Report](https://img.shields.io/badge/Live%20Report-GitHub%20Pages-0969da?style=flat&logo=github&logoColor=white)](https://sethusrinivasan.github.io/cert-check/)
[![Web Scanner & MCP](https://img.shields.io/badge/Web%20%26%20MCP-Cloudflare%20Workers-f38020?style=flat&logo=cloudflare&logoColor=white)](https://cert-check.cancun.workers.dev/)
[![Open in GitHub Codespaces](https://img.shields.io/badge/Codespaces-Open%20Workspace-24292f?style=flat&logo=github&logoColor=white)](https://codespaces.new/sethusrinivasan/cert-check?quickstart=1)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue?style=flat)](LICENSE)
[![Rust: stable](https://img.shields.io/badge/Rust-stable-orange?style=flat&logo=rust&logoColor=white)](Cargo.toml)

`cert-check` is a fast, resumable Rust CLI for auditing X.509 certificates,
trust chains, and cryptographic keys across local certificate bundles, firmware
roots, TLS endpoints, and AWS accounts.

![cert-check live CLI demo](docs/demo.gif)

---

## Why Use It

- **Catch weak or compromised keys early:** Detects known cryptographic flaws
  (such as weak ECDSA scalars and small RSA factors) and flags distrusted CAs
  before they reach production.
- **Find hidden trust-store gaps:** Surfaces expired roots, missing RFC 5280
  constraints, and broken chains in OS, container, firmware, and cloud trust
  bundles.
- **Track post-quantum readiness & custom rules:** Evaluates certificates
  against built-in posture checks or sandboxed Lua policies (including
  post-quantum readiness checks) and exports JSON, HTML, Markdown, and metrics
  reports.

---

## Quick Start

```bash
# 1. Scan a local certificate bundle and generate an HTML report
cargo run -- ingest samples/rds-global-bundle.pem --source-kind aws-rds
cargo run -- scan --allow-revocation-unknown --blocklist policies/distrusted-cas.txt --lua-check checks/deep-posture.lua
cargo run -- report --format html --output report.html

# 2. Run all offline local checks (no live AWS account needed)
./run-local-checks.sh

# 3. Run the full test suite or force AWS tests through local AWS Emulator
./run-tests.sh
./run-aws-emulator-tests.sh

# 4. Scan an AWS account (passwordless OIDC/IAM) or a local AWS Emulator
cargo run -- aws-scan --setup-guide
cargo run -- aws-scan --emulator --region us-east-1
# 5. Start the local Web UI / HTTP MCP server or stdio MCP server
cargo run -- serve --port 8080
cargo run -- mcp
```

- Live sample dashboard across 21 public trust-store and firmware corpora: **[GitHub Pages](https://sethusrinivasan.github.io/cert-check/)** (or [`samples/report.html`](samples/report.html)).
- Hosted Web Scanner & Remote MCP endpoint: **[Cloudflare Workers Web UI](https://cert-check.cancun.workers.dev/)** (`https://cert-check.cancun.workers.dev/mcp`).

---

## Documentation

| Guide | What It Covers |
|---|---|
| [`docs/CAPABILITIES.md`](docs/CAPABILITIES.md) | CLI commands, X.509/crypto/PQC rules, Lua policies, AWS & emulator options, Web/MCP, and CI automation. |
| [`docs/CHECKS-AND-POLICIES.md`](docs/CHECKS-AND-POLICIES.md) | Exhaustive reference for every built-in rule, blocklist, Lua policy pack, and EC scalar sweep. |
| [`docs/WEB-AND-MCP.md`](docs/WEB-AND-MCP.md) | Web UI (`serve`), AI-agent MCP server (`mcp` & `/mcp`), and Cloudflare Workers auto-deploy setup. |
| [`docs/DESIGN.md`](docs/DESIGN.md) | Architecture, SQLite WAL resumable batching, report formats, and Lua sandbox contract. |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Threat model, parsing limits, blocklist precedence, Lua VM sandbox, SSRF, and AWS/emulator safety controls. |
| [`docs/TESTING.md`](docs/TESTING.md) | Test suites, formal invariants, local check runner, and AWS Emulator testing. |
| [`docs/AWS-OIDC-SETUP.md`](docs/AWS-OIDC-SETUP.md) | Passwordless AWS OIDC, `aws login`, read-only IAM policy, and local AWS Emulator setup. |
| [`docs/TRUST-STORE-ANALYSIS.md`](docs/TRUST-STORE-ANALYSIS.md) | Deep dive on `CVE-2026-111943`, Entrust/Camerfirma distrust, and sample corpus findings. |
| [`docs/CERTIFICATE-SOURCES.md`](docs/CERTIFICATE-SOURCES.md) | Public certificate bundle and firmware/hardware root sources. |
| [`docs/SAMPLE-AUDIT.md`](docs/SAMPLE-AUDIT.md) | Sample corpus provenance, caching, and regeneration steps. |
| [`docs/SBOM.md`](docs/SBOM.md) / [`docs/sbom.cdx.json`](docs/sbom.cdx.json) | CycloneDX 1.5 software bill of materials. |
| [`specs/README.md`](specs/README.md) | Formal TLA+ specifications for resumability and trust-chain distrust precedence. |

---

## Disclaimer & License

**Educational & Security Awareness Only:** `cert-check` is provided for
educational, research, and security awareness purposes and does not constitute
formal compliance certification. Only scan endpoints, bundles, and AWS accounts
you own or are authorized to assess.

Provided "AS IS" without warranty or liability (see [`LICENSE`](LICENSE) Sections
7 and 8). Licensed under the [Apache License, Version 2.0](LICENSE) (see
[NOTICE](NOTICE)).
