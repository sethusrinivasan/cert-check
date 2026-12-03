# Certificate & Trust-Store Security Assessment: badssl

## 1. Source Provenance & Scan Metadata
- **Target / Corpus:** `badssl` (`sample-badssl`)
- **Upstream Source URL:** https://badssl.com/
- **Source Artifact / Normalized File:** `*.pem` (bundle SHA-256: `7b09f9d494df27bde6a348ae28dac4128a73462161982c2ffe457c1ab46f4836`)
- **Collection / Normalization Note:** Certificates fetched from public badssl test endpoints.
- **Upstream Snapshot Date (Manifest UTC):** 2026-12-03
- **Database Capture Timestamp (UTC):** 2026-12-03 05:21:58
- **Report Generated Timestamp (UTC):** 2026-12-03T05:21:59.086116651+00:00
- **Certificates Scanned:** 15 (Compliant: 1, Total Findings: 31)
- **Severity Breakdown (Occurrences / Affected Certs):** Critical=6 (4), High=15 (12), Medium=4 (4), Low=6 (4)

## 2. Executive Issue Summary
- **[CRITICAL] `deprecated_signature_algorithm`** — 1 occurrence(s) across 1 certificate(s): Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (1.2.840.113549.1.1.5) (Remediation: Reissue the certificate with SHA-256 or a stronger approved signature algorithm.)
- **[CRITICAL] `expired`** — 4 occurrence(s) across 4 certificate(s): Certificate has expired. (Remediation: Replace the certificate immediately and update every dependent endpoint or trust store.)
- **[CRITICAL] `weak_signature_algorithm`** — 1 occurrence(s) across 1 certificate(s): Certificate uses a deprecated signature algorithm (sha1WithRSAEncryption / 1.2.840.113549.1.1.5). (Remediation: Reissue from a CA using SHA-256 or stronger modern signing algorithms.)
- **[HIGH] `broken_chain`** — 12 occurrence(s) across 12 certificate(s): Intermediate CA chain is incomplete; parent CA could not be resolved. (Remediation: Include the full intermediate/root chain or configure --trust-store with the issuing root CA.)
- **[HIGH] `expired_chain_issuer`** — 3 occurrence(s) across 3 certificate(s): Issuing CA (sha256:4f32d5dc00f71525) is outside its validity window. (Remediation: Rotate the expired or not-yet-valid intermediate/root CA certificate.)
- **[MEDIUM] `duplicate_key_across_subjects`** — 4 occurrence(s) across 4 certificate(s): Public key (SPKI) is shared across 3 distinct Subject DNs in the inventory. (Remediation: Investigate whether key reuse across unrelated identities is intentional or reflects broken key generation.)
- **[LOW] `no_embedded_sct`** — 4 occurrence(s) across 4 certificate(s): Leaf certificate has no embedded Signed Certificate Timestamp (Remediation: Confirm CT coverage through the deployment and issuance records.)
- **[LOW] `no_revocation_endpoints`** — 2 occurrence(s) across 2 certificate(s): Non-CA certificate exposes no AIA or CRL Distribution Point (Remediation: Confirm an alternate revocation/status mechanism or reissue with reachable discovery endpoints.)

## 3. Critical Findings — Technical Details, Affected Certificates & References

### Critical Rule: `deprecated_signature_algorithm`
- **Summary:** Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (1.2.840.113549.1.1.5)
- **Technical Background & Classification Basis:** Policy rejects MD2, MD4, MD5, and SHA-1 certificate signatures because collision attacks weaken authenticity assurances.
- **Recommended Remediation:** Reissue the certificate with SHA-256 or a stronger approved signature algorithm.
- **Authoritative References & Evidence:**
  - RFC 5280 signatureAlgorithm field
  - Certificate signature algorithm OID
- **Affected Certificates (1):**
  - **Subject:** `C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO SSL CA`
    - **Issuer:** `C=SE, O=AddTrust AB, OU=AddTrust External TTP Network, CN=AddTrust External CA Root`
    - **Cert SHA-256:** `179b3b8dc791ebfc5fe5f22dae1f713ac18fd8bc696f17e90ded680faa12f8ef`
    - **SPKI SHA-256:** `e33dce95ebafe69f90c12e8974fc8c09fa87d33f667a54594aa4ac5d0b3b4bd4`
    - **Serial:** `6e:ba:f0:8f:79:83:fa:9d:e1:b2:6f:96:fc:6e:98:bf` | **Validity:** `Aug 23 00:00:00 2011 +00:00` to `May 30 10:48:38 2020 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha1WithRSAEncryption`
    - **Observed Detail:** Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (1.2.840.113549.1.1.5)

### Critical Rule: `expired`
- **Summary:** Certificate has expired.
- **Technical Background & Classification Basis:** Critical because an expired certificate is outside its validity interval during TLS path validation.
- **Recommended Remediation:** Replace the certificate immediately and update every dependent endpoint or trust store.
- **Authoritative References & Evidence:**
  - RFC 5280, sections 4.1.2.5 and 6.1.3
  - X.509 validity.notAfter field observed in the scanned certificate
- **Affected Certificates (4):**
  - **Subject:** `OU=Domain Control Validated, OU=PositiveSSL Wildcard, CN=*.badssl.com`
    - **Issuer:** `C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO RSA Domain Validation Secure Server CA`
    - **Cert SHA-256:** `ba105ce02bac76888ecee47cd4eb7941653e9ac993b61b2eb3dcc82014d21b4f`
    - **SPKI SHA-256:** `f522e496c72fccc623f1ffb9da5a79cdefe16340851f22d23d0cd2a58608066f`
    - **Serial:** `4a:e7:95:49:fa:9a:be:3f:10:0f:17:a4:78:e1:69:09` | **Validity:** `Apr  9 00:00:00 2015 +00:00` to `Apr 12 23:59:59 2015 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha256WithRSAEncryption`
    - **Observed Detail:** Certificate has expired.
  - **Subject:** `C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO RSA Certification Authority`
    - **Issuer:** `C=SE, O=AddTrust AB, OU=AddTrust External TTP Network, CN=AddTrust External CA Root`
    - **Cert SHA-256:** `4f32d5dc00f715250abcc486511e37f501a899deb3bf7ea8adbbd3aef1c412da`
    - **SPKI SHA-256:** `82b5f84daf47a59c7ab521e4982aefa40a53406a3aec26039efa6b2e0e7244c1`
    - **Serial:** `27:66:ee:56:eb:49:f3:8e:ab:d7:70:a2:fc:84:de:22` | **Validity:** `May 30 10:48:38 2000 +00:00` to `May 30 10:48:38 2020 +00:00`
    - **Key / Signature:** `rsa-4096` / `sha384WithRSAEncryption`
    - **Observed Detail:** Certificate has expired.
  - **Subject:** `OU=Domain Control Validated, OU=COMODO SSL Wildcard, CN=*.badssl.com`
    - **Issuer:** `C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO SSL CA`
    - **Cert SHA-256:** `500a77e0eb1ff3492ee6a407499699f36e44d15e72f67a4035074172b0d71771`
    - **SPKI SHA-256:** `f522e496c72fccc623f1ffb9da5a79cdefe16340851f22d23d0cd2a58608066f`
    - **Serial:** `00:be:00:42:69:d7:58:79:57:10:3c:04:e7:aa:4e:d8:b2` | **Validity:** `Apr 13 00:00:00 2017 +00:00` to `May 30 23:59:59 2020 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha256WithRSAEncryption`
    - **Observed Detail:** Certificate has expired.
  - **Subject:** `C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO SSL CA`
    - **Issuer:** `C=SE, O=AddTrust AB, OU=AddTrust External TTP Network, CN=AddTrust External CA Root`
    - **Cert SHA-256:** `179b3b8dc791ebfc5fe5f22dae1f713ac18fd8bc696f17e90ded680faa12f8ef`
    - **SPKI SHA-256:** `e33dce95ebafe69f90c12e8974fc8c09fa87d33f667a54594aa4ac5d0b3b4bd4`
    - **Serial:** `6e:ba:f0:8f:79:83:fa:9d:e1:b2:6f:96:fc:6e:98:bf` | **Validity:** `Aug 23 00:00:00 2011 +00:00` to `May 30 10:48:38 2020 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha1WithRSAEncryption`
    - **Observed Detail:** Certificate has expired.

### Critical Rule: `weak_signature_algorithm`
- **Summary:** Certificate uses a deprecated signature algorithm (sha1WithRSAEncryption / 1.2.840.113549.1.1.5).
- **Technical Background & Classification Basis:** Critical because the certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm susceptible to collision attacks.
- **Recommended Remediation:** Reissue from a CA using SHA-256 or stronger modern signing algorithms.
- **Authoritative References & Evidence:**
  - RFC 5280 certificate signatureAlgorithm processing
  - NIST SP 800-131A Rev. 2 / CA/B Forum deprecated hash policy
- **Affected Certificates (1):**
  - **Subject:** `C=GB, ST=Greater Manchester, L=Salford, O=COMODO CA Limited, CN=COMODO SSL CA`
    - **Issuer:** `C=SE, O=AddTrust AB, OU=AddTrust External TTP Network, CN=AddTrust External CA Root`
    - **Cert SHA-256:** `179b3b8dc791ebfc5fe5f22dae1f713ac18fd8bc696f17e90ded680faa12f8ef`
    - **SPKI SHA-256:** `e33dce95ebafe69f90c12e8974fc8c09fa87d33f667a54594aa4ac5d0b3b4bd4`
    - **Serial:** `6e:ba:f0:8f:79:83:fa:9d:e1:b2:6f:96:fc:6e:98:bf` | **Validity:** `Aug 23 00:00:00 2011 +00:00` to `May 30 10:48:38 2020 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha1WithRSAEncryption`
    - **Observed Detail:** Certificate uses a deprecated signature algorithm (sha1WithRSAEncryption / 1.2.840.113549.1.1.5).

---
Generated by cert-check (https://github.com/cert-check) from verified static bundle artifacts.
