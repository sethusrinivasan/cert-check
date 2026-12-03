# Certificate source coverage

Certificate failures are not confined to one PEM bundle. The collection plan is
organized around the recurring failure classes seen in CA compromises,
misissuance, expiry outages, weak-key incidents, revocation failures, and trust
store lag.

## Bundle and trust-store sources

| Source family | Example artifact or adapter | Primary risks exercised |
|---|---|---|
| AWS/RDS | RDS global bundle; ACM and service-specific trust stores | CA rotation, stale roots, managed-service dependencies |
| Mozilla/NSS | curl/Mozilla CA bundle | Public-root posture, weak keys, legacy signatures |
| Java | JKS/PKCS#12 `cacerts` exported with `keytool` | Runtime-specific trust-store drift |
| Android | AOSP hashed PEM directory | Platform root rotation and filename/index handling |
| Apple | Apple OSS DER roots | DER ingestion and platform-specific roots |
| Microsoft | CTL/CAB Root Certificate Program artifacts | Windows trust-store and CTL conversion |
| Linux distributions | Debian/Ubuntu, RHEL/Fedora, Alpine, Amazon Linux, Bottlerocket | Image/package drift and minimal OS omissions |
| Language runtimes | Python certifi, Go `crypto/x509`, Node.js, .NET | Application trust differing from host trust |
| Container images | Distroless, Wolfi, scratch-derived images | Missing or stale CA packages in production images |
| Application stacks | Envoy, Istio, NGINX, Kubernetes ingress and cluster CAs | Private PKI constraints, chain ordering, mTLS usage |
| Test corpora | badssl and deliberately malformed/expired chains | Regression coverage for known validation failures |

The checked-in `samples/` directory contains the sources that have stable,
reproducible public artifacts today. Sources without a single canonical PEM
file should retain the original JKS, CTL, CAB, RPM, DER directory, or image
metadata and be converted through an explicit adapter rather than silently
substituted with another trust store.

## Intelligence and live-evidence sources

These are not certificate bundles but are essential for comprehensive posture
analysis and should become bounded, opt-in adapters:

- Certificate Transparency logs and monitors: crt.sh, Google-operated CT logs,
  Let's Encrypt CT, Cert Spotter, and vendor CT APIs for detecting
  misissuance.
- CAA/DNS and DNSSEC: authoritative CAA records, issuer authorization, and
  DNS change evidence.
- Revocation: OCSP responders, CRL Distribution Points, delta CRLs, and CA
  revocation lists.
- Trust-store change feeds: browser root-program updates, Mozilla policy,
  Microsoft Root Program, Apple trust-store updates, and distro security
  advisories.
- Standards and advisories: RFC 5280, RFC 6962, CA/B Forum Baseline
  Requirements, CISA advisories, vendor incident reports, and AWS security
  bulletins.
- Network discovery: controlled endpoint scans that capture the served chain,
  TLS versions, signature algorithms, SCTs, stapled OCSP, and chain ordering.

Live adapters must record URL, retrieval time, response hash, parser status,
size/time limits, and the policy decision that allowed the fetch. They should
never replace the static source artifact used for a reproducible report.
