# Security Model

## Threat Model

`cert-check` processes potentially untrusted certificate bytes, untrusted
URLs embedded in X.509 AIA/CRL extensions (when `--fetch-external` is enabled),
user-supplied Lua policy scripts, and optional read-only AWS / AWS Emulator
responses. The scanner is designed to **fail closed**: malformed inputs, broken
chains, failed custom checks, and unverified revocation status never silently
produce a compliant result.

## Controls Implemented

### Input & X.509 Parsing Safety
- Strict ASN.1 DER decoding via `x509-parser`; malformed certificates or
  trailing unparsed bytes after the certificate structure emit `parse_error`
  (`critical`).
- Local file ingestion is capped at 64 MiB per file; HTTP(S) ingestion and
  stdin are capped at 32 MiB with a 30-second HTTP timeout and max 5 redirects.
- Content is deduplicated by SHA-256 fingerprint in SQLite WAL mode with
  foreign keys enabled and parameterized SQL queries throughout.

### Trust-Chain & Cryptographic Controls
- Explicit distrust blocklists (`--blocklist`) match both full-certificate
  SHA-256 digests and `spki:<sha256>` public-key digests across the certificate
  and every issuing ancestor in its chain (`blocked_certificate` /
  `blocked_chain_ancestor`), overriding any trust-store anchor.
- Cryptographic signature verification uses `ring` (via `x509-parser`
  `verify`), catching forged or mismatched signatures (`invalid_chain_signature` /
  `invalid_self_signature`).
- Built-in cryptographic audits (`src/crypto_audit.rs`) detect:
  - Low-entropy small-scalar ECDSA keys (`d <= 512` on NIST P-256 / P-384, the
    failure class behind `CVE-2026-111943` / `2026-150-AWS`).
  - Degenerate or off-curve EC public keys (`invalid_ec_public_key`).
  - RSA small prime factors, invalid/even exponents, and `e=3`
    (`weak_rsa_small_factor`, `weak_rsa_exponent`, `low_rsa_exponent`).
  - Cross-inventory SPKI reuse across distinct Subject DNs
    (`duplicate_key_across_subjects`) and repeated ECDSA signature `r` values
    indicating nonce `k` reuse (`ecdsa_nonce_reuse`).

### Lua Policy Sandbox
- Standard libraries are restricted to `table`, `string`, `math`, and `utf8`;
  filesystem, OS process, package, debug, and network libraries are absent, and
  `dofile`, `loadfile`, `load`, and `loadstring` are removed from globals.
- Precompiled Lua bytecode is blocked via `ChunkMode::Text`.
- Source size is capped at 256 KiB; per-certificate VM heap memory is capped at
  16 MiB; execution is bounded at 1,000,000 VM instructions per certificate; and
  outputs are capped at 100 findings and 64 KiB JSON.
- Returned `severity` values are strictly validated (`critical`, `high`,
  `medium`, `low`). Script or validation failures emit `custom_check_error`
  (`high`).

### SSRF & Output Hardening
- `--fetch-external` is opt-in, caches results per scan run, caps responses at
  8 seconds and 2 MiB, and enforces HTTPS-only across the initial URL and up to
  3 redirects.
- `validate_external_url` blocks `localhost`, `*.localhost`, loopback,
  private RFC 1918, link-local (`169.254.0.0/16`, `fe80::/10`), CGNAT, and
  unspecified/multicast literal IPs before connecting and on every redirect hop.
- HTML reports escape `& < > " '` in all dynamic certificate and finding fields;
  Markdown exports (`--format markdown`) avoid raw HTML injection surfaces.

### AWS Scan & Emulator Isolation Controls
- `cert-check aws-scan` performs strictly read-only AWS CLI calls (`sts`,
  `elbv2`, `rolesanywhere`, `acm`, `acm-pca`, `iam`), isolates its inventory in
  `aws-cert-check.sqlite` by default, and refuses to mix with non-AWS
  certificates.
- For live AWS accounts, `validate_passwordless_auth` fails closed if static
  `AWS_ACCESS_KEY_ID=AKIA...` keys or un-tokenized `AWS_SECRET_ACCESS_KEY`
  variables are present. When `--role-arn` and `--web-identity-token-file` are
  supplied, ambient static AWS credential environment variables are stripped
  from child `aws` processes.
- Emulator credential relaxation and loopback HTTP allowance are gated
  strictly on `--emulator` / `is_loopback_endpoint` (`127.0.0.1`, `localhost`,
  or `[::1]`). Passing `--emulator` with a non-loopback `--endpoint-url` fails
  closed.
- Self-signed AWS Emulator HTTPS certificates are verified by pinning the
  configured `--ca-bundle` / `AWS_CA_BUNDLE` / `~/.aws/emulator/<port>/ca.pem`
  certificate in `reqwest`; TLS certificate verification is never disabled.

### Dependency Security Baseline
- `rusqlite` is pinned at `0.43` (`libsqlite3-sys 0.40.0`, bundling patched
  SQLite `>= 3.54.0` to address `CVE-2026-119375` / `RUSTSEC-2026-0459`).
- `rustls` (`0.23.47`) and `rustls-webpki` (`0.103.17`) are updated in
  `Cargo.lock` and tracked in [`docs/sbom.cdx.json`](sbom.cdx.json).

## Important Limitations

- The in-process Lua VM is a policy extension sandbox, not a hostile-code OS
  isolation boundary. Run untrusted multi-tenant Lua scripts inside an isolated
  non-root container with read-only rootfs, no network namespace, CPU/memory
  cgroups, and seccomp/AppArmor restrictions.
- Offline scans do not perform live OCSP POST queries or full CRL revocation
  enforcement; revocation remains flagged as `revocation_not_verified` unless
  explicitly waived with `--allow-revocation-unknown`.
- Hostname-based DNS rebinding on external CRL/AIA endpoints is not blocked at
  the socket layer when `--fetch-external` is enabled against untrusted
  certificates; pair `--fetch-external` with an egress-filtered proxy/network
  policy in sensitive environments.
