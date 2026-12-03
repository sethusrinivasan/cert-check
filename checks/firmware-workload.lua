-- Code-signing, firmware root, and SPIFFE / mTLS workload identity policy.

local function has_value(list, target)
  for _, v in ipairs(list) do
    if v == target then
      return true
    end
  end
  return false
end

function check(cert)
  local findings = {}
  local has_code_signing = has_value(cert.extended_key_usage_oids, "1.3.6.1.5.5.7.3.3")
  local is_long_root = cert.is_ca and cert.validity_days > (365.25 * 25.0)
  local alg = cert.public_key_algorithm
  local weak_rsa = (alg == "1.2.840.113549.1.1.1" or alg == "1.2.840.113549.1.1.10")
                   and cert.key_size_bits > 0 and cert.key_size_bits < 3072
  local weak_ec = (alg == "1.2.840.10045.2.1")
                  and cert.key_size_bits > 0 and cert.key_size_bits < 384

  if (has_code_signing or is_long_root) and (weak_rsa or weak_ec) then
    table.insert(findings, {
      severity = "high",
      code = "firmware_code_signing_weak_key",
      message = string.format("Code-signing or long-lived firmware/root certificate (%d bits) is below 3072-bit RSA / P-384 target", cert.key_size_bits),
      remediation = "Reissue firmware/code-signing CAs and artifacts with RSA >= 3072 bits, P-384, or CNSA 2.0 LMS/ML-DSA.",
      classification_basis = "Long-lived code-signing and UEFI/hardware trust anchors require >= 128/192-bit classical strength ahead of post-quantum migration.",
      evidence = {"CA/B Forum Code Signing Baseline Requirements section 6.1.5 / CNSA 2.0"}
    })
  end

  local has_spiffe = false
  for _, uri in ipairs(cert.san_uri_names or {}) do
    if string.sub(string.lower(uri), 1, 9) == "spiffe://" then
      has_spiffe = true
      break
    end
  end
  if has_spiffe then
    local has_wildcard = false
    for _, dns in ipairs(cert.san_dns_names or {}) do
      if string.find(dns, "%*") then
        has_wildcard = true
        break
      end
    end
    if has_wildcard or cert.validity_days > 30 then
      table.insert(findings, {
        severity = "high",
        code = "workload_identity_policy_violation",
        message = string.format("SPIFFE/mTLS workload certificate violates strict SVID hygiene (wildcard_dns=%s, validity=%.0fd)", tostring(has_wildcard), cert.validity_days),
        remediation = "Issue short-lived (<= 30 day) workload X509-SVIDs without wildcard DNS SANs.",
        classification_basis = "SPIFFE X509-SVID standards require ephemeral short-lived certificates bound to non-wildcard workload identities.",
        evidence = {"SPIFFE X509-SVID Specification"}
      })
    end
  end

  return findings
end
