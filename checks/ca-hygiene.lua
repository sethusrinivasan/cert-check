-- RFC 5280 & Root-Program CA Hierarchy Hygiene policy check.
-- Focuses on CA-specific structural controls motivated by 2025-2026 trust-store
-- transitions: critical BasicConstraints, unconstrained intermediate CAs, and
-- multi-purpose CA EKU separation.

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

  if not cert.is_ca then
    return findings
  end

  -- 1. RFC 5280 section 4.2.1.9: Conforming CAs MUST mark BasicConstraints critical.
  if has_value(cert.extension_oids, "2.5.29.19") and not has_value(cert.critical_extension_oids, "2.5.29.19") then
    table.insert(findings, {
      severity = "high",
      code = "ca_basic_constraints_not_critical",
      message = "CA BasicConstraints extension (2.5.29.19) is not marked critical",
      remediation = "Reissue the CA certificate with BasicConstraints marked critical=true.",
      classification_basis = "RFC 5280 section 4.2.1.9 mandates that BasicConstraints be marked critical in all conforming CA certificates.",
      evidence = {"RFC 5280, section 4.2.1.9 (Basic Constraints criticality requirement)"}
    })
  end

  -- 2. Unconstrained intermediate CA check: non-self-issued CAs without pathLenConstraint
  --    or NameConstraints (2.5.29.30) can delegate arbitrary subordinate CAs globally.
  local has_name_constraints = has_value(cert.extension_oids, "2.5.29.30")
  if not cert.self_issued and cert.path_len_constraint == nil and not has_name_constraints then
    table.insert(findings, {
      severity = "medium",
      code = "unconstrained_intermediate_ca",
      message = "Intermediate CA omits both pathLenConstraint and NameConstraints (2.5.29.30)",
      remediation = "Constrain subordinate CAs with pathLenConstraint=0 (when issuing leaves only) and/or NameConstraints.",
      classification_basis = "Unconstrained subordinate CAs increase blast radius if compromised (as highlighted by intermediate CA incidents such as CVE-2026-111943).",
      evidence = {
        "RFC 5280, sections 4.2.1.9 (pathLenConstraint) and 4.2.1.10 (Name Constraints)",
        "CA/B Forum TLS Baseline Requirements section 7.1.2.2"
      }
    })
  end

  -- 3. Single-purpose CA EKU separation (TLS vs Code Signing / Email Protection).
  local has_server_auth = has_value(cert.extended_key_usage_oids, "1.3.6.1.5.5.7.3.1")
  local has_code_signing = has_value(cert.extended_key_usage_oids, "1.3.6.1.5.5.7.3.3")
  local has_email = has_value(cert.extended_key_usage_oids, "1.3.6.1.5.5.7.3.4")
  if has_server_auth and (has_code_signing or has_email) then
    table.insert(findings, {
      severity = "medium",
      code = "ca_multipurpose_eku",
      message = "CA certificate combines TLS serverAuth with codeSigning or emailProtection EKU",
      remediation = "Separate TLS, code-signing, and S/MIME issuing hierarchies onto dedicated single-purpose CAs.",
      classification_basis = "Modern browser root programs require dedicated single-purpose CA hierarchies to isolate revocation and policy scope.",
      evidence = {"Google Chrome Root Program Policy / Mozilla Root Store Policy (Dedicated TLS PKI hierarchies)"}
    })
  end

  return findings
end
