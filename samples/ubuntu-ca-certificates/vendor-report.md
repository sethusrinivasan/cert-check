# Certificate & Trust-Store Security Assessment: ubuntu-ca-certificates

## 1. Source Provenance & Scan Metadata
- **Target / Corpus:** `ubuntu-ca-certificates` (`sample-ubuntu-ca-certificates`)
- **Upstream Source URL:** https://packages.ubuntu.com/noble/ca-certificates
- **Source Artifact / Normalized File:** `/etc/ssl/certs/ca-certificates.crt` (bundle SHA-256: `9771e053d72ed372b627a1c9a30e5a0e1eca75b68a71ff4c9b42e887726cfde5`)
- **Collection / Normalization Note:** Ubuntu/Debian system ca-certificates PEM bundle captured from host /etc/ssl/certs/ca-certificates.crt.
- **Upstream Snapshot Date (Manifest UTC):** 2026-12-03
- **Database Capture Timestamp (UTC):** 2026-12-03 01:02:17
- **Report Generated Timestamp (UTC):** 2026-12-03T01:02:17.526224760+00:00
- **Certificates Scanned:** 112 (Compliant: 108, Total Findings: 7)
- **Severity Breakdown (Occurrences / Affected Certs):** Critical=6 (3), High=0 (0), Medium=1 (1), Low=0 (0)

## 2. Executive Issue Summary
- **[CRITICAL] `deprecated_signature_algorithm`** — 3 occurrence(s) across 3 certificate(s): Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (1.2.840.113549.1.1.5) (Remediation: Reissue the certificate with SHA-256 or a stronger approved signature algorithm.)
- **[CRITICAL] `weak_signature_algorithm`** — 3 occurrence(s) across 3 certificate(s): Certificate uses a deprecated signature algorithm (sha1WithRSAEncryption / 1.2.840.113549.1.1.5). (Remediation: Reissue from a CA using SHA-256 or stronger modern signing algorithms.)
- **[MEDIUM] `nonstandard_rsa_exponent`** — 1 occurrence(s) across 1 certificate(s): RSA public key uses a non-standard exponent (43147) (Remediation: Review the key-generation profile and reissue if policy requires exponent 65537.)

## 3. Critical Findings — Technical Details, Affected Certificates & References

### Critical Rule: `deprecated_signature_algorithm`
- **Summary:** Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (1.2.840.113549.1.1.5)
- **Technical Background & Classification Basis:** Policy rejects MD2, MD4, MD5, and SHA-1 certificate signatures because collision attacks weaken authenticity assurances.
- **Recommended Remediation:** Reissue the certificate with SHA-256 or a stronger approved signature algorithm.
- **Authoritative References & Evidence:**
  - RFC 5280 signatureAlgorithm field
  - Certificate signature algorithm OID
- **Affected Certificates (3):**
  - **Subject:** `CN=ACCVRAIZ1, OU=PKIACCV, O=ACCV, C=ES`
    - **Issuer:** `CN=ACCVRAIZ1, OU=PKIACCV, O=ACCV, C=ES`
    - **Cert SHA-256:** `9a6ec012e1a7da9dbe34194d478ad7c0db1822fb071df12981496ed104384113`
    - **SPKI SHA-256:** `05570ae6eb0fceb4210e6db79486b7094caf200401e149b6677441b5f25e449b`
    - **Serial:** `5e:c3:b7:a6:43:7f:a4:e0` | **Validity:** `May  5 09:37:37 2011 +00:00` to `Dec 31 09:37:37 2030 +00:00`
    - **Key / Signature:** `rsa-4096` / `sha1WithRSAEncryption`
    - **Observed Detail:** Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (1.2.840.113549.1.1.5)
  - **Subject:** `C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA`
    - **Issuer:** `C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA`
    - **Cert SHA-256:** `5c58468d55f58e497e743982d2b50010b6d165374acf83a7d4a32db768c4408e`
    - **SPKI SHA-256:** `aa2630a7b617b04d0a294bab7a8caaa5016e6dbe604837a83a85719fab667eb5`
    - **Serial:** `04:44:c0` | **Validity:** `Oct 22 12:07:37 2008 +00:00` to `Dec 31 12:07:37 2029 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha1WithRSAEncryption`
    - **Observed Detail:** Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (1.2.840.113549.1.1.5)
  - **Subject:** `C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA Root Certification Authority`
    - **Issuer:** `C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA Root Certification Authority`
    - **Cert SHA-256:** `bfd88fe1101c41ae3e801bf8be56350ee9bad1a6b9bd515edc5c6d5b8711ac44`
    - **SPKI SHA-256:** `92c46879626ef2cc1ecea50c72fb5e385844095f21cbf3b283cb82e6b9fc6a58`
    - **Serial:** `01` | **Validity:** `Aug 28 07:24:33 2008 +00:00` to `Dec 31 15:59:59 2030 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha1WithRSAEncryption`
    - **Observed Detail:** Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (1.2.840.113549.1.1.5)

### Critical Rule: `weak_signature_algorithm`
- **Summary:** Certificate uses a deprecated signature algorithm (sha1WithRSAEncryption / 1.2.840.113549.1.1.5).
- **Technical Background & Classification Basis:** Critical because the certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm susceptible to collision attacks.
- **Recommended Remediation:** Reissue from a CA using SHA-256 or stronger modern signing algorithms.
- **Authoritative References & Evidence:**
  - RFC 5280 certificate signatureAlgorithm processing
  - NIST SP 800-131A Rev. 2 / CA/B Forum deprecated hash policy
- **Affected Certificates (3):**
  - **Subject:** `CN=ACCVRAIZ1, OU=PKIACCV, O=ACCV, C=ES`
    - **Issuer:** `CN=ACCVRAIZ1, OU=PKIACCV, O=ACCV, C=ES`
    - **Cert SHA-256:** `9a6ec012e1a7da9dbe34194d478ad7c0db1822fb071df12981496ed104384113`
    - **SPKI SHA-256:** `05570ae6eb0fceb4210e6db79486b7094caf200401e149b6677441b5f25e449b`
    - **Serial:** `5e:c3:b7:a6:43:7f:a4:e0` | **Validity:** `May  5 09:37:37 2011 +00:00` to `Dec 31 09:37:37 2030 +00:00`
    - **Key / Signature:** `rsa-4096` / `sha1WithRSAEncryption`
    - **Observed Detail:** Certificate uses a deprecated signature algorithm (sha1WithRSAEncryption / 1.2.840.113549.1.1.5).
  - **Subject:** `C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA`
    - **Issuer:** `C=PL, O=Unizeto Technologies S.A., OU=Certum Certification Authority, CN=Certum Trusted Network CA`
    - **Cert SHA-256:** `5c58468d55f58e497e743982d2b50010b6d165374acf83a7d4a32db768c4408e`
    - **SPKI SHA-256:** `aa2630a7b617b04d0a294bab7a8caaa5016e6dbe604837a83a85719fab667eb5`
    - **Serial:** `04:44:c0` | **Validity:** `Oct 22 12:07:37 2008 +00:00` to `Dec 31 12:07:37 2029 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha1WithRSAEncryption`
    - **Observed Detail:** Certificate uses a deprecated signature algorithm (sha1WithRSAEncryption / 1.2.840.113549.1.1.5).
  - **Subject:** `C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA Root Certification Authority`
    - **Issuer:** `C=TW, O=TAIWAN-CA, OU=Root CA, CN=TWCA Root Certification Authority`
    - **Cert SHA-256:** `bfd88fe1101c41ae3e801bf8be56350ee9bad1a6b9bd515edc5c6d5b8711ac44`
    - **SPKI SHA-256:** `92c46879626ef2cc1ecea50c72fb5e385844095f21cbf3b283cb82e6b9fc6a58`
    - **Serial:** `01` | **Validity:** `Aug 28 07:24:33 2008 +00:00` to `Dec 31 15:59:59 2030 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha1WithRSAEncryption`
    - **Observed Detail:** Certificate uses a deprecated signature algorithm (sha1WithRSAEncryption / 1.2.840.113549.1.1.5).

---
Generated by cert-check (https://github.com/cert-check) from verified static bundle artifacts.
