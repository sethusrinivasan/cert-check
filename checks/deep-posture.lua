-- Deep per-certificate cryptographic and X.509 posture policy.
-- All policy decisions in this file are intentionally user-extensible.
--
-- Built-in Rust checks handle parsing, expiry, distrust lists, minimum RSA/EC
-- thresholds, and trust-chain validation; this script layers stricter local
-- organizational policy on top of the normalized `cert` table.

function check(cert)
  local findings = {}

  -- Reject deprecated MD2/MD4/MD5/SHA-1 signature algorithms regardless of key type.
  local weak_signature_oids = {
    ["1.2.840.113549.1.1.2"] = true, -- md2WithRSAEncryption
    ["1.2.840.113549.1.1.3"] = true, -- md4WithRSAEncryption
    ["1.2.840.113549.1.1.4"] = true, -- md5WithRSAEncryption
    ["1.2.840.113549.1.1.5"] = true, -- sha1WithRSAEncryption
    ["1.3.14.3.2.29"] = true,        -- sha1WithRSASignature (obsolete)
    ["1.2.840.10040.4.3"] = true,    -- id-dsa-with-sha1
    ["1.2.840.10045.4.1"] = true,    -- ecdsa-with-SHA1
  }
  if weak_signature_oids[cert.signature_algorithm] then
    table.insert(findings, {
      severity = "critical",
      code = "deprecated_signature_algorithm",
      message = "Certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm (" .. cert.signature_algorithm .. ")",
      remediation = "Reissue the certificate with SHA-256 or a stronger approved signature algorithm.",
      classification_basis = "Policy rejects MD2, MD4, MD5, and SHA-1 certificate signatures because collision attacks weaken authenticity assurances.",
      evidence = {"RFC 5280 signatureAlgorithm field", "Certificate signature algorithm OID"}
    })
  end

  -- Apply algorithm-appropriate minimum key sizes (ECC bit lengths are NOT comparable to RSA bit lengths).
  local alg = cert.public_key_algorithm
  local is_rsa_or_dsa = (alg == "1.2.840.113549.1.1.1" or alg == "1.2.840.113549.1.1.10" or alg == "1.2.840.10040.4.1")
  local is_ec = (alg == "1.2.840.10045.2.1")

  if is_rsa_or_dsa and cert.key_size_bits > 0 and cert.key_size_bits < 2048 then
    table.insert(findings, {
      severity = "high",
      code = "insufficient_public_key_size",
      message = "RSA/DSA public key (" .. tostring(cert.key_size_bits) .. " bits) is below the 2048-bit policy minimum",
      remediation = "Reissue with an RSA >= 2048-bit key or an approved elliptic-curve key (P-256/P-384/Ed25519).",
      classification_basis = "Policy requires at least 2048 bits for RSA and DSA public keys.",
      evidence = {"SPKI algorithm OID " .. alg, "Measured public key bit length: " .. tostring(cert.key_size_bits)}
    })
  elseif is_ec and cert.key_size_bits > 0 and cert.key_size_bits < 256 then
    table.insert(findings, {
      severity = "high",
      code = "insufficient_public_key_size",
      message = "Elliptic-curve public key (" .. tostring(cert.key_size_bits) .. " bits) is below the 256-bit policy minimum",
      remediation = "Reissue with P-256 (256-bit), P-384 (384-bit), or Ed25519.",
      classification_basis = "Policy requires at least a 256-bit curve (e.g., NIST P-256) for ECDSA certificates.",
      evidence = {"SPKI algorithm OID " .. alg, "Measured EC key bit length: " .. tostring(cert.key_size_bits)}
    })
  end

  -- Only check rsa_exponent when present (non-nil) on RSA certificates.
  if cert.rsa_exponent ~= nil and cert.rsa_exponent ~= 65537 then
    table.insert(findings, {
      severity = "medium",
      code = "nonstandard_rsa_exponent",
      message = "RSA public key uses a non-standard exponent (" .. tostring(cert.rsa_exponent) .. ")",
      remediation = "Review the key-generation profile and reissue if policy requires exponent 65537.",
      classification_basis = "Policy treats RSA exponents other than 65537 as requiring review.",
      evidence = {"RFC 3279 RSAPublicKey exponent=" .. tostring(cert.rsa_exponent)}
    })
  end

  if cert.is_ca and #cert.key_usage == 0 then
    table.insert(findings, {
      severity = "high",
      code = "ca_missing_key_usage",
      message = "CA certificate has no parsed Key Usage values",
      remediation = "Require explicit keyCertSign/CRLSign policy on CA certificates.",
      classification_basis = "RFC 5280 CA usage control requiring explicit Key Usage on CA certificates.",
      evidence = {"RFC 5280 section 4.2.1.3 Key Usage extension"}
    })
  end

  if cert.is_ca and #cert.key_usage > 0 then
    local can_sign = false
    for _, usage in ipairs(cert.key_usage) do
      if usage == "key_cert_sign" then
        can_sign = true
        break
      end
    end
    if not can_sign then
      table.insert(findings, {
        severity = "high",
        code = "ca_cannot_sign_certificates",
        message = "CA certificate does not permit keyCertSign",
        remediation = "Correct the CA Key Usage extension or remove the certificate from the trust hierarchy.",
        classification_basis = "A CA that cannot assert keyCertSign is inconsistent with certificate path-signing use.",
        evidence = {"RFC 5280 Key Usage extension", "Parsed key_usage values"}
      })
    end
  end

  if not cert.is_ca and #cert.san_dns_names == 0 then
    table.insert(findings, {
      severity = "medium",
      code = "leaf_missing_san",
      message = "Non-CA certificate has no DNS Subject Alternative Name",
      remediation = "Use SAN-based identity and include the intended DNS names in the reissued certificate.",
      classification_basis = "Modern TLS identity validation uses Subject Alternative Name rather than the legacy Common Name.",
      evidence = {"RFC 5280 Subject Alternative Name extension", "Parsed san_dns_names values"}
    })
  end

  if not cert.is_ca and #cert.authority_info_access == 0 and #cert.crl_distribution_points == 0 then
    table.insert(findings, {
      severity = "low",
      code = "no_revocation_endpoints",
      message = "Non-CA certificate exposes no AIA or CRL Distribution Point",
      remediation = "Confirm an alternate revocation/status mechanism or reissue with reachable discovery endpoints.",
      classification_basis = "The scanner cannot discover OCSP or CRL status when both standard endpoint extensions are absent.",
      evidence = {"RFC 5280 Authority Information Access and CRL Distribution Points extensions"}
    })
  end

  if #cert.sct_timestamps == 0 and not cert.is_ca then
    table.insert(findings, {
      severity = "low",
      code = "no_embedded_sct",
      message = "Leaf certificate has no embedded Signed Certificate Timestamp",
      remediation = "Confirm CT coverage through the deployment and issuance records.",
      classification_basis = "Informational policy; absence of embedded SCT is not proof of missing CT compliance.",
      evidence = {"RFC 6962 SignedCertificateTimestampList extension (1.3.6.1.4.1.11129.2.4.2)"}
    })
  end

  for _, artifact in ipairs(cert.external_artifacts) do
    if artifact.status == "error" or artifact.status == "rejected" or artifact.status == "fetched_unparsed" then
      table.insert(findings, {
        severity = "medium",
        code = "external_artifact_unavailable",
        message = "Referenced " .. artifact.kind .. " artifact was not usable: " .. (artifact.error or "unknown error"),
        remediation = "Review the external URL, network policy, and artifact format; run a revocation-capable scan.",
        classification_basis = "External revocation/issuance evidence could not be collected or parsed.",
        evidence = {"External URL: " .. artifact.url}
      })
    end
  end

  return findings
end
