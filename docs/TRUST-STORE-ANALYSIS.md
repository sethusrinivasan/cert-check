# Trust-Store & Recent Certificate CVE Analysis

This document explains the major 2025–2026 certificate authority and
cryptographic library vulnerabilities analyzed in `cert-check`, how the
weaknesses work technically, how `cert-check` detects them, and what scanning
the checked-in **21-corpus (1,793-certificate)** benchmark revealed.

---

## 1. Deep Dive: eMudhra / emSign P-384 Key Compromise (`CVE-2026-111943` / `2026-150-AWS`)

### What Happened
In April 2025, eMudhra generated eight subordinate CA certificates (six TLS
intermediates and two code-signing intermediates) using NIST P-384 keys. On
October 17, 2026, researchers auditing Certificate Transparency (CT) logs with
`paranoid_crypto` discovered that the private keys for all eight intermediate
CAs had suffered catastrophic entropy failure during a key-wrapping/ceremony
script error: instead of 384-bit random scalars, the private scalars ($d$) were
tiny single-byte integers (`4, 56, 66, 115, 155, 156, 230, 237`).

### How Researchers Found It & Why Anyone Could Recover the Keys
An ECDSA public key $Q$ on NIST P-384 is defined by scalar multiplication
$Q = d \cdot G$, where $G$ is the standard curve generator point. Normally,
finding $d$ from $Q$ requires solving the elliptic-curve discrete logarithm
problem (ECDLP, $\approx 2^{192}$ operations for P-384). When $d$ is restricted
to a small integer such as `4` or `237`, an auditor or attacker simply computes
$1 \cdot G, 2 \cdot G, \dots, N \cdot G$ and checks whether the resulting point
matches $Q$ in the public X.509 certificate—recovering the private key in a
fraction of a second on standard laptop hardware.

### Ecosystem Tracking & Impact
Even after browsers pushed emergency CRLSets/OneCRL blocks, non-browser runtimes,
container images, and system `ca-certificates` packages remained exposed until
patched:
* **AWS Security Bulletin `2026-150-AWS`** / `ALAS2ECS-2026-150`: purged affected
  emSign/eMudhra paths from AWS service and SDK trust bundles.
* **Red Hat `CVE-2026-114406` / `RHSB-2026-012` / `RHSA-2026:88669`**: updated
  `ca-certificates` trust stores.
* **Go `CVE-2026-111943`** (Go 1.26.10 / 1.27.3): added hardcoded `crypto/x509`
  intermediate denylisting (`RUSTSEC-2026-0382` addressed an analogous gap in
  `rustls-webpki`).
* **Java `CVE-2026-114820`** & **Perl `Mozilla::CA` `CVE-2026-113812`**: removed
  affected `emsignrootcag1`, `emsignrootcag2`, `emsigneccrootcag3`, and
  cross-signed paths from runtime trust stores.

### How `cert-check` Codifies Detection
1. **Intrinsic Public-Key Entropy Check (`low_entropy_ec_key` in `src/crypto_audit.rs`)**:
   Every NIST P-256 and P-384 certificate scanned is checked in $O(1)$ against a
   precomputed table of $1 \cdot G \dots 512 \cdot G$ (`OnceLock`). Any match
   triggers a `critical` `low_entropy_ec_key` finding directly from the public
   key—without needing an external blocklist or waiting for a vendor advisory.
2. **Invalid-Curve / Off-Curve Validation (`invalid_ec_public_key`)**:
   Verifies $y^2 \equiv x^3 - 3x + b \pmod p$ and rejects out-of-range or
   identity points.
3. **SPKI & Certificate Blocklist Precedence (`--blocklist` + `src/chain.rs`)**:
   [`policies/distrusted-cas.txt`](../policies/distrusted-cas.txt) records both
   the root SHA-256 and `spki:<sha256>` digests for the affected emSign roots.
   If any ancestor (or its SPKI across cross-signs) matches the blocklist,
   `ChainValidator` raises `blocked_chain_ancestor` (`critical`) and forces
   `broken_chain`, even if the root is in `--trust-store` (verified in
   [`specs/TrustChainValidation.tla`](../specs/TrustChainValidation.tla)).
4. **Additional `paranoid_crypto`-Style Audits (`src/crypto_audit.rs`)**:
   * RSA small prime factors (`<= 997`), invalid/even exponents, and `e = 3`.
   * Cross-inventory shared SPKIs across distinct Subject DNs
     (`duplicate_key_across_subjects`).
   * Cross-inventory ECDSA signature `r` reuse from the same issuer
     (`ecdsa_nonce_reuse`).

---

## 2. Other Critical Trust-Store & Dependency CVEs Addressed

| Advisory / Incident | Affected Component | Fix Applied in `cert-check` |
|---|---|---|
| **Entrust TLS Distrust (2024–2026)** | Legacy & modern Entrust roots (`Entrust Root Certification Authority`, `G2`, `EC1`, `G4`, `Entrust.net 2048`) | Included in [`policies/distrusted-cas.txt`](../policies/distrusted-cas.txt); also note `Entrust Root Certification Authority` (`73c17643...`) expired on **2026-11-27** and triggers `expired` (`critical`) automatically. |
| **AC Camerfirma Distrust** | `Chambers of Commerce Root - 2008`, `Global Chambersign Root - 2008` | Included in [`policies/distrusted-cas.txt`](../policies/distrusted-cas.txt) and flagged by SHA-1 `weak_signature_algorithm`. |
| **`CVE-2026-119375` / `RUSTSEC-2026-0459`** | `libsqlite3-sys` `< 0.39.0` (SQLite `< 3.54.0` WAL page-size memory disclosure) | Upgraded `rusqlite` to `0.43.0` (`libsqlite3-sys 0.40.0`) in [`Cargo.toml`](../Cargo.toml) and [`Cargo.lock`](../Cargo.lock). |
| **`RUSTSEC-2026-0382` / `rustls-webpki`** | Intermediate distrust & CRL `BIT STRING` edge cases | Updated `rustls` (`0.23.47`) and `rustls-webpki` (`0.103.17`) in [`Cargo.lock`](../Cargo.lock) and refreshed [`docs/sbom.cdx.json`](sbom.cdx.json). |

---

## 3. Findings Across the 21 Sample Trust Stores, Firmware & Corporate TLS Audit

All 21 checked-in normalized bundles were scanned with `--blocklist policies/distrusted-cas.txt`,
`--allow-revocation-unknown`, and `--lua-check checks/deep-posture.lua`
(with `us-top100-tls` additionally anchored against `ubuntu-ca-certificates`):

| Corpus | Scanned | Compliant | Findings | Notable Issues Detected |
|---|---:|---:|---:|---|
| `rds-global` | 114 | 114 | 0 | All 76 RSA-2048/4096 and 38 ECC-384 AWS RDS roots pass cleanly. |
| `aws-trust-services` | 5 | 5 | 0 | All 5 Amazon Trust Services roots (`AmazonRootCA1..4`, `SFSRootCAG2`) pass cleanly. |
| `google-pki` | 21 | 21 | 0 | All 21 Google Trust Services roots pass cleanly. |
| `ubuntu-ca-certificates` | 112 | 108 | 7 | Already purged `emSign Root CA - G1`; retains 3 legacy SHA-1 roots and `NetLock Arany` (`e=43147`). |
| `python-certifi` | 113 | 108 | 8 | Still carries `emSign Root CA - G1` (`blocked_certificate`), 3 SHA-1 roots, and `NetLock Arany` (`e=43147`). |
| `ccadb-mozilla-websites` | 112 | 107 | 8 | Live CCADB Mozilla Website-trusted export includes `emSign Root CA - G1` (`blocked_certificate`), 3 SHA-1 roots, and `e=43147`. |
| `mozilla`, `java`, `go`, `microsoft`, `amazon-linux`, `bottlerocket`, `wolfi` | 118 | 113 | 8 | 1 `blocked_certificate` (`emSign Root CA - G1`), 3 SHA-1 roots (`weak_signature_algorithm`), 1 non-65537 RSA exponent (`NetLock Arany`, `e=43147`). |
| `android` | 149 | 116 | 70 | 8 `blocked_certificate` (4 emSign + 4 Entrust), 2 `expired` (`Baltimore CyberTrust Root`, `Entrust Root CA`), 2 `low_rsa_exponent` (`e=3` on Starfield/GoDaddy Class 2), 3 `ca_missing_key_usage`, 26 SHA-1 roots. |
| `apple` | 158 | 122 | 79 | 9 `blocked_certificate` (2 emSign + 5 Entrust + 2 Camerfirma), 1 `expired`, 2 `low_rsa_exponent`, 4 `ca_missing_key_usage`, 30 SHA-1 roots. |
| `us-top100-tls` | 148 | 139 | 9 | Live TLS chains from 99/100 top US companies (1 failed: `www.starbucks.com` timed out at 5s). All 99 leaves chain cleanly to Ubuntu's trust store with **0** `emSign`/`Entrust`/SHA-1/weak keys; **4** flagship leaves expire within 30 days (`*.www.meta.com`, `*.qualcomm.com`, `www.costco.com`, `www.boeing.com`) and **5** served legacy cross-signs lack removed cross-signing parents (`VeriSign G5`, `AAA Certificate Services`, `GlobalSign Root CA`) in modern Ubuntu roots. |
| `badssl` | 15 | 1 | 31 | 12 `broken_chain`, 4 `expired`, 3 `expired_chain_issuer`, 4 `duplicate_key_across_subjects`, 1 SHA-1 intermediate. |
| `envoy` | 5 | 1 | 4 | 4 `no_embedded_sct` (private mTLS test certs chaining cleanly). |
| `kubernetes` | 1 | 0 | 1 | 1 `ca_missing_key_usage` on the generated test CA. |
| `uefi-secure-boot` | 8 | 0 | 13 | 8 `broken_chain`, 3 `expired` (legacy UEFI/MicCor 2011 roots), 1 `leaf_missing_san`, 1 `no_embedded_sct`. |
| `hardware-attestation` | 6 | 6 | 0 | All 6 AMD SEV-SNP, Intel SGX, and Yubico PIV roots pass cleanly. |

For interactive inspection and one-click vendor disclosure export (with full
provenance, timestamps, and technical references for every `Critical` finding),
open [`samples/report.html`](../samples/report.html).
