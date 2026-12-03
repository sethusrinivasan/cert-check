# Certificate & Trust-Store Security Assessment: ccadb-mozilla-websites

## 1. Source Provenance & Scan Metadata
- **Target / Corpus:** `ccadb-mozilla-websites` (`sample-ccadb-mozilla-websites`)
- **Upstream Source URL:** https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Websites
- **Source Artifact / Normalized File:** `IncludedRootsPEM.txt` (bundle SHA-256: `4d5d68b49a30f7a28efb573a9dce4fbe54a91dd99cf53419fbf783638e39b852`)
- **Collection / Normalization Note:** Live Common CA Database (CCADB) Mozilla Websites-trusted root PEM export.
- **Upstream Snapshot Date (Manifest UTC):** 2026-12-03
- **Database Capture Timestamp (UTC):** 2026-12-03 05:21:59
- **Report Generated Timestamp (UTC):** 2026-12-03T05:21:59.712980473+00:00
- **Certificates Scanned:** 112 (Compliant: 107, Total Findings: 8)
- **Severity Breakdown (Occurrences / Affected Certs):** Critical=7 (4), High=0 (0), Medium=1 (1), Low=0 (0)

## 2. Executive Issue Summary
- **[CRITICAL] `blocked_certificate`** — 1 occurrence(s) across 1 certificate(s): Certificate or its public key (SPKI) is present in the configured distrust blocklist. (Remediation: Remove it from trust stores and replace dependent leaf/intermediate certificates.)
- **[CRITICAL] `deprecated_signature_algorithm`** — 3 occurrence(s) across 3 certificate(s): Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (1.2.840.113549.1.1.5) (Remediation: Reissue the certificate with SHA-256 or a stronger approved signature algorithm.)
- **[CRITICAL] `weak_signature_algorithm`** — 3 occurrence(s) across 3 certificate(s): Certificate uses a deprecated signature algorithm (sha1WithRSAEncryption / 1.2.840.113549.1.1.5). (Remediation: Reissue from a CA using SHA-256 or stronger modern signing algorithms.)
- **[MEDIUM] `nonstandard_rsa_exponent`** — 1 occurrence(s) across 1 certificate(s): RSA public key uses a non-standard exponent (43147) (Remediation: Review the key-generation profile and reissue if policy requires exponent 65537.)

## 3. Critical Findings — Technical Details, Affected Certificates & References

### Critical Rule: `blocked_certificate`
- **Summary:** Certificate or its public key (SPKI) is present in the configured distrust blocklist.
- **Technical Background & Classification Basis:** Critical because the configured distrust blocklist explicitly identifies this certificate or its public key (SPKI) as distrusted.
- **Recommended Remediation:** Remove it from trust stores and replace dependent leaf/intermediate certificates.
- **Authoritative References & Evidence:**
  - RFC 5280 trust-path processing and explicit distrust enforcement
  - Operator-supplied distrust blocklist passed with --blocklist
  - Distrust Advisories: CVE-2026-111943 / AWS-2026-150 / RHSB-2026-012 (eMudhra/emSign); browser & root-program distrust notices for Entrust and AC Camerfirma.
- **Affected Certificates (1):**
  - **Subject:** `C=IN, OU=emSign PKI, O=eMudhra Technologies Limited, CN=emSign Root CA - G1`
    - **Issuer:** `C=IN, OU=emSign PKI, O=eMudhra Technologies Limited, CN=emSign Root CA - G1`
    - **Cert SHA-256:** `40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367`
    - **SPKI SHA-256:** `376a1a7082a593dccc20d561d119e9ab8d30f11cc321d0a37fa41f0df284e01c`
    - **Serial:** `31:f5:e4:62:0c:6c:58:ed:d6:d8` | **Validity:** `Feb 18 18:30:00 2018 +00:00` to `Feb 18 18:30:00 2043 +00:00`
    - **Key / Signature:** `rsa-2048` / `sha256WithRSAEncryption`
    - **Observed Detail:** Certificate or its public key (SPKI) is present in the configured distrust blocklist.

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
