# Exhaustive Guide to `cert-check` Security Checks & Policies

Every check and policy pack in `cert-check` maps directly to a concrete RFC, NIST, CA/B Forum, NSA, or real-world incident failure mode. All built-in rules fail closed so malformed encodings, broken chains, compromised key structures, or unverified revocation never silently pass.

---

## Built-In Posture & Cryptographic Audits

Always enabled on every CLI, Web UI, Cloudflare WASM, and MCP scan (`src/engine.rs`, `src/crypto_audit.rs`, `src/chain.rs`):

| Rule Code | Severity | What It Checks | Why It Matters & Authoritative Standards |
|---|---|---|---|
| `parse_error` | `critical` | Strict ASN.1 DER decoding with zero trailing bytes | Parser differentials and trailing DER bytes can allow signature/extension smuggling across verification stacks ([RFC 5280](https://datatracker.ietf.org/doc/html/rfc5280)). |
| `expired` / `not_yet_valid` / `expires_within_30_days` | `critical` / `high` | X.509 `validity` bounds vs current UTC timestamp | Expired credentials cause production outages; near-term expiration highlights automation gaps ([RFC 5280 §6.1.3](https://datatracker.ietf.org/doc/html/rfc5280)). |
| `weak_signature_algorithm` | `critical` | MD2, MD4, MD5, SHA-1 signatures **plus** `RSASSA-PSS` wrapping SHA-1/MD5/MD4/MD2 parameters | Collision attacks allow chosen-prefix forged intermediates and subscriber certificates ([NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)). |
| `weak_rsa_key` / `weak_ec_key` | `high` | RSA `< --min-rsa-bits` (default 2048); EC `< 224` bits | Below 112-bit minimum classical security strength ([NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)). |
| `low_entropy_ec_key` | `critical` | NIST P-256 and P-384 points `Q = d*G` matching small scalars `d <= 512` | Catastrophic private key recovery in O(1) lookup without solving ECDLP — the exact flaw behind [CVE-2026-111943](https://nvd.nist.gov/vuln/detail/CVE-2026-111943), [AWS-2026-150](https://aws.amazon.com/security/security-bulletins/2026-150-AWS/), and [Red Hat RHSB-2026-012](https://access.redhat.com/security/cve/cve-2026-111943). |
| `invalid_ec_public_key` | `critical` | SEC1 range, point at infinity, P-256/P-384/P-521 curve equations, and Ed25519 low-order torsion points | Off-curve or small-subgroup points permit invalid-curve attacks and signature forgery ([NIST SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final), [RFC 5480](https://datatracker.ietf.org/doc/html/rfc5480)). |
| `roca_vulnerable_rsa_key` | `critical` | Nemec et al. (ACM CCS 2017) ROCA primorial subgroup fingerprint (`38` primes `3..167`) | Detects Infineon TPM/smartcard/HSM weak RSA keys factorizable via Coppersmith ([CVE-2017-15361](https://nvd.nist.gov/vuln/detail/CVE-2017-15361)). |
| `fermat_factorizable_rsa_key` | `critical` | Prime proximity around `sqrt(N)` (`|p - q|` near zero) | Violates [NIST SP 800-56B Rev. 2](https://csrc.nist.gov/pubs/sp/800/56/b/r2/final) prime separation and factors near-instantly via Fermat's method. |
| `shared_rsa_prime_factor` | `critical` | Cross-inventory Bernstein product/remainder-tree Batch GCD across distinct RSA moduli | Detects weak CSPRNG entropy where two distinct RSA keys share a prime `gcd(N1, N2) > 1`, factoring both keys immediately. |
| `weak_rsa_small_factor` / `degenerate_rsa_key` / `weak_rsa_exponent` / `low_rsa_exponent` | `critical` / `medium` | Small prime factors `< 1000`, `N <= 1`, even/`< 3` exponents, `e = 3` | Screens algebraic RSA generation flaws and low-exponent padding weaknesses ([RFC 8017](https://datatracker.ietf.org/doc/html/rfc8017)). |
| `nonstandard_ec_curve` | `high` | Explicit EC parameters (instead of `namedCurve` OID) or deprecated curves (`P-192`, `secp160*`) | Prohibited by [RFC 5480 §2.1.1](https://datatracker.ietf.org/doc/html/rfc5480). |
| `duplicate_key_across_subjects` | `medium` | Same SPKI SHA-256 across multiple distinct Subject DNs | Breaks cryptographic key separation across independent workloads ([NIST SP 800-57](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final)). |
| `ecdsa_nonce_reuse` | `critical` | Repeated ECDSA `r` coordinate across distinct TBS hashes from the same issuer | Reveals repeated ephemeral nonce `k`, allowing direct recovery of the issuer's private signing key ([RFC 6979](https://datatracker.ietf.org/doc/html/rfc6979), [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final)). |
| `unrecognized_critical_extension` | `high` | Unknown extension marked `critical = true` outside supported RFC 5280 OIDs | Relying parties must reject unrecognized critical extensions rather than ignore security constraints ([RFC 5280 §4.2](https://datatracker.ietf.org/doc/html/rfc5280)). |
| `name_constraint_violation` | `critical` | Ancestor CA `NameConstraints` (`2.5.29.30`) permitted/excluded DNS, IP CIDR, and RFC822 subtree checks | Prevents unconstrained or out-of-scope sub-CAs from issuing for disallowed namespaces ([RFC 5280 §4.2.1.10](https://datatracker.ietf.org/doc/html/rfc5280)). |
| `chain_eku_mismatch` | `high` | Child EKU OIDs outside parent CA's non-empty EKU restriction | Enforces hierarchical EKU scoping across CA -> intermediate -> leaf ([Chrome Root Program Policy](https://www.chromium.org/Home/chromium-security/root-ca-policy/)). |
| `invalid_chain_signature` / `invalid_self_signature` / `chain_constraint_violation` / `broken_chain` / `expired_chain_issuer` / `untrusted_root` / `untrusted_chain` | `critical` / `high` | Full cycle-safe path building, `BasicConstraints`, `KeyUsage (keyCertSign)`, `pathLenConstraint`, `ring` signature verification (native CLI/server) | Enforces end-to-end [RFC 5280 §6](https://datatracker.ietf.org/doc/html/rfc5280) trust-path integrity. |

---

## Distrust Blocklist

File: [`policies/distrusted-cas.txt`](../policies/distrusted-cas.txt) (embedded by default in Web UI, Cloudflare Worker, and MCP).

- **What It Checks:** Matches full certificate SHA-256 digests and `spki:<sha256>` public-key digests across the scanned certificate (`blocked_certificate`) and **every ancestor CA in its chain** (`blocked_chain_ancestor`). Blocklist matches strictly override `--trust-store` anchors (`broken_chain`).
- **Included Incidents:** `CVE-2026-111943` (eMudhra / emSign weak P-384 root & intermediates), historical Entrust and Camerfirma distrusted roots/CAs.
- **References:**
  - [NVD CVE-2026-111943](https://nvd.nist.gov/vuln/detail/CVE-2026-111943)
  - [AWS Security Bulletin 2026-150-AWS](https://aws.amazon.com/security/security-bulletins/2026-150-AWS/)
  - [Mozilla Root Store Policy](https://www.mozilla.org/en-US/about/governance/policies/security-group/certs/policy/)

---

## Deep Posture

Preset: `deep-posture` | Policy file: [`checks/deep-posture.lua`](../checks/deep-posture.lua)

- **Checks:** Deprecated signatures (`deprecated_signature_algorithm`), algorithm-aware minimums (`RSA >= 2048`, `EC >= 256` -> `insufficient_public_key_size`), non-`65537` RSA exponents (`nonstandard_rsa_exponent`), CA `KeyUsage` presence and `keyCertSign` (`ca_missing_key_usage`, `ca_cannot_sign_certificates`), leaf DNS SAN requirement (`leaf_missing_san`), revocation endpoints (`no_revocation_endpoints`), and embedded CT SCTs (`no_embedded_sct`).
- **Why It Matters:** Bridges bare RFC 5280 syntax validity and modern TLS operational baselines by ensuring leaves carry verifiable identities, revocation hints, and CT evidence.
- **References:**
  - [RFC 5280: Certificate Extensions & Profiles](https://datatracker.ietf.org/doc/html/rfc5280)
  - [RFC 6962: Certificate Transparency](https://datatracker.ietf.org/doc/html/rfc6962)

---

## TLS Baseline 2026

Preset: `tls-baseline-2026` | Policy file: [`checks/tls-baseline-2026.lua`](../checks/tls-baseline-2026.lua)

- **Checks:**
  - Staged leaf validity ceilings (`tls_lifetime_exceeds_398d` High, `tls_lifetime_exceeds_200d` Medium for 2026 Ballot `SC-081v3`, and `tls_lifetime_exceeds_100d` Low ahead of 2027/2029 100d -> 47d reductions).
  - Minimum 64-bit / 8-octet CSPRNG serial entropy (`low_serial_entropy`).
  - Leaf CA `KeyUsage` misuse (`leaf_with_ca_key_usage`).
  - Broad/multi-wildcard SANs (`malformed_or_broad_wildcard_san`) and large multi-domain SAN fanout `> 50` (`large_san_fanout`).
  - Internal/non-public DNS namespaces (`.local`, `.internal`, `.corp`, `.home.arpa`, single-label names) and RFC 1918 / loopback IP SANs (`non_public_san_namespace`).
  - Unconstrained `anyExtendedKeyUsage` on leaves (`leaf_any_eku`).
- **References:**
  - [CA/B Forum TLS Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/requirements/)
  - [RFC 6125: Service Identity in X.509](https://datatracker.ietf.org/doc/html/rfc6125)

---

## CA Hygiene

Preset: `ca-hygiene` | Policy file: [`checks/ca-hygiene.lua`](../checks/ca-hygiene.lua)

- **Checks:** Mandatory `critical = true` flag on CA `BasicConstraints` (`ca_basic_constraints_not_critical`), unconstrained subordinate intermediates lacking both `pathLenConstraint` and `NameConstraints` (`unconstrained_intermediate_ca`), and mixing `serverAuth` with `codeSigning`/`emailProtection` EKUs (`ca_multipurpose_eku`).
- **References:**
  - [Google Chrome Root Program Policy](https://www.chromium.org/Home/chromium-security/root-ca-policy/)
  - [Mozilla Root Store Policy](https://www.mozilla.org/en-US/about/governance/policies/security-group/certs/policy/)

---

## NSA PQC / CNSA 2.0

Preset: `pqc-nsa-advisory` | Policy file: [`checks/pqc-nsa-advisory.lua`](../checks/pqc-nsa-advisory.lua)

- **Checks:** Verifies both SPKI public key OID and signature OID against standardized post-quantum / CNSA 2.0 OIDs (`ML-DSA-44/65/87`, `ML-KEM-512/768/1024`, `SLH-DSA`, `HSS-LMS`, `XMSS`), flagging classical Shor-vulnerable cryptography (`RSA`, `ECDSA`, `Ed25519`, `DSA`) as **`HIGH`** (`non_pqc_classical_cryptography`).
- **References:**
  - [NSA Press Release (Dec 2, 2026, Article 4662430): Immediate Transition to Post-Quantum Cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
  - [NSA/CISA/ONCD Advisory PP-26-4956: Push Toward Post-Quantum (PDF)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)

---

## Firmware & Workload Identity

Preset: `firmware-workload` | Policy file: [`checks/firmware-workload.lua`](../checks/firmware-workload.lua)

- **Checks:**
  - Code-signing (`1.3.6.1.5.5.7.3.3`) and long-lived firmware/UEFI/root anchors (`> 25 years`) must meet `>= 3072`-bit RSA or `>= 384`-bit ECC (`firmware_code_signing_weak_key`).
  - SPIFFE/mTLS workload identities (`spiffe://...` URI SANs) must not include wildcard DNS SANs or > 30-day TTLs (`workload_identity_policy_violation`).
- **References:**
  - [NIST SP 800-193: Platform Firmware Resiliency Guidelines](https://csrc.nist.gov/pubs/sp/800/193/final)
  - [SPIFFE X.509-SVID Workload Identity Standard](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md)

---

## CA Owner Governance

Preset: `ca-owner` | Policy file: [`checks/ca-owner.lua`](../checks/ca-owner.lua)

- **Checks:** Flags every CA certificate (`is_ca = true`) with `custom_ca_owner_required` (`medium`) so trust-store operators attach asset ownership, approval tickets, and rotation contacts before promotion to production trust stores.

---

## Exhaustive EC Small-Scalar Sweep

Option: `--exhaustive-ec-sweep` / `--check-timeout-secs 60` (CLI) | Web UI **Exhaustive EC Scalar Sweep** + **Per-Check Timeout (sec)**

- **Behavior:** Scans all NIST P-256 and P-384 certificates beyond the instant `1..=512` startup table using Montgomery batch inversion to test `Q = +/- d * G` for larger low-entropy private scalars (`d = 513..65535+`), detecting any CA or leaf key generated with the same small-scalar failure class as `CVE-2026-111943` (eMudhra / emSign).
- **Fair Timeout Scheduling:** Each check respects the user-configured timeout (default `60` seconds). If a sweep hits the timeout ceiling, it emits `check_timed_out` cleanly and yields so subsequent checks still execute.
- **References:**
  - [NVD CVE-2026-111943](https://nvd.nist.gov/vuln/detail/CVE-2026-111943)
  - [NIST SP 800-56A Rev. 3](https://csrc.nist.gov/pubs/sp/800/56/a/r3/final)

---

## Revocation Status Checks

Option: `--allow-revocation-unknown` (CLI) / `allow_revocation_unknown` (Web/MCP) / `--fetch-external` (live HTTPS CRL & OCSP POST)

- **Behavior:** Offline scans fail closed (`revocation_not_verified`) unless `--allow-revocation-unknown` is explicitly set. Enabling `--fetch-external` on CLI executes SSRF-hardened HTTPS CRL downloads (checking serial membership + `nextUpdate` freshness -> `revoked_certificate` / `stale_revocation_data`) and RFC 6960 DER OCSP `POST` requests against AIA responders.
- **References:**
  - [RFC 6960: X.509 Internet PKI Online Certificate Status Protocol (OCSP)](https://datatracker.ietf.org/doc/html/rfc6960)
  - [RFC 5280 §6.3: CRL Validation](https://datatracker.ietf.org/doc/html/rfc5280)
