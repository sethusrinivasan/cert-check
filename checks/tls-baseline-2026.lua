-- CA/B Forum TLS Baseline Requirements (2026) policy check.
-- Targets leaf/subscriber certificates for maximum validity lifetime,
-- serial-number entropy, wildcard/SAN hygiene, and EKU/KeyUsage separation.

local function has_value(list, target)
  for _, v in ipairs(list) do
    if v == target then
      return true
    end
  end
  return false
end

local function serial_octet_count(serial_str)
  if not serial_str or serial_str == "" then
    return 0
  end
  local count = 1
  for _ in string.gmatch(serial_str, ":") do
    count = count + 1
  end
  return count
end

function check(cert)
  local findings = {}

  -- Only apply subscriber/leaf baseline checks to non-CA certificates.
  if cert.is_ca then
    return findings
  end

  -- 1. CA/B Forum TLS maximum validity lifetime:
  --    398 days max (historical BR cap), stepping down to 200 days in 2026 (Ballot SC-081v3).
  if cert.validity_days > 398 then
    table.insert(findings, {
      severity = "high",
      code = "tls_lifetime_exceeds_398d",
      message = string.format("Leaf certificate validity spans %.0f days (exceeds 398-day BR maximum)", cert.validity_days),
      remediation = "Reissue with an automated ACME/CLM short-lived TLS profile (<= 200 days).",
      classification_basis = "Long-lived leaf certificates increase compromise windows and fail CA/B Forum TLS Baseline Requirements section 6.3.2.",
      evidence = {"CA/B Forum TLS Baseline Requirements, section 6.3.2 (Validity Period)"}
    })
  elseif cert.validity_days > 200 then
    table.insert(findings, {
      severity = "medium",
      code = "tls_lifetime_exceeds_200d",
      message = string.format("Leaf certificate validity spans %.0f days (exceeds 2026 200-day target)", cert.validity_days),
      remediation = "Migrate renewal automation to <= 200-day (or <= 90-day) certificate lifetimes.",
      classification_basis = "CA/B Forum Ballot SC-081v3 reduces maximum TLS leaf validity to 200 days starting March 2026.",
      evidence = {"CA/B Forum Ballot SC-081v3 (200-day maximum TLS subscriber lifetime schedule)"}
    })
  elseif cert.validity_days > 100 then
    table.insert(findings, {
      severity = "low",
      code = "tls_lifetime_exceeds_100d",
      message = string.format("Leaf certificate validity spans %.0f days (exceeds 2027 100-day CA/B Forum SC-081v3 milestone toward 47 days)", cert.validity_days),
      remediation = "Prepare ACME/automation pipelines for 100-day (2027) and 47-day (2029) TLS lifetimes.",
      classification_basis = "CA/B Forum Ballot SC-081v3 schedules further reductions to 100 days (2027) and 47 days (2029).",
      evidence = {"CA/B Forum Ballot SC-081v3 lifecycle schedule"}
    })
  end

  -- 2. Serial number entropy check (CA/B Forum BR section 7.1 requires >= 64 bits / 8 octets of CSPRNG).
  local serial_octets = serial_octet_count(cert.serial_number)
  if serial_octets > 0 and serial_octets < 8 then
    table.insert(findings, {
      severity = "medium",
      code = "low_serial_entropy",
      message = string.format("Leaf serial number is only %d octet(s), below the 64-bit (8-octet) baseline", serial_octets),
      remediation = "Verify CA serial generation uses >= 64 bits of CSPRNG output to prevent sequential collision/prediction.",
      classification_basis = "Short or sequential serial numbers fail modern public-PKI entropy requirements.",
      evidence = {"CA/B Forum TLS Baseline Requirements, section 7.1 (Serial Number >= 64 bits CSPRNG)"}
    })
  end

  -- 3. Leaf certificates must never assert CA KeyUsage bits.
  if has_value(cert.key_usage, "key_cert_sign") or has_value(cert.key_usage, "crl_sign") then
    table.insert(findings, {
      severity = "high",
      code = "leaf_with_ca_key_usage",
      message = "Non-CA leaf certificate asserts keyCertSign or cRLSign in Key Usage",
      remediation = "Reissue with subscriber Key Usage bits only (digitalSignature / keyEncipherment).",
      classification_basis = "RFC 5280 section 4.2.1.3 prohibits keyCertSign on end-entity certificates.",
      evidence = {"RFC 5280, section 4.2.1.3 (Key Usage)"}
    })
  end

  -- 4. Reject wildcard-overuse and multi-level/bare wildcards in DNS SANs.
  for _, dns in ipairs(cert.san_dns_names) do
    local _, star_count = string.gsub(dns, "%*", "*")
    if dns == "*" or star_count > 1 then
      table.insert(findings, {
        severity = "high",
        code = "malformed_or_broad_wildcard_san",
        message = "Certificate contains an overly broad or multi-wildcard DNS SAN: " .. dns,
        remediation = "Replace with specific hostnames or single-label left-most wildcards.",
        classification_basis = "Multi-wildcard or bare-wildcard SANs violate RFC 6125 / CA/B Forum wildcard issuance rules.",
        evidence = {"RFC 6125 / CA/B Forum BR section 3.2.2.6 (Wildcard Domain Validation)"}
      })
      break
    end
  end
  if #cert.san_dns_names > 50 then
    table.insert(findings, {
      severity = "low",
      code = "large_san_fanout",
      message = string.format("Certificate bundles %d DNS SANs on one keypair", #cert.san_dns_names),
      remediation = "Split unrelated services onto separate certificates to reduce key-compromise blast radius.",
      classification_basis = "Large multi-domain SAN certificates couple availability and revocation blast radius across many services.",
      evidence = {"NIST SP 800-57 key isolation guidance"}
    })
  end

  -- 5. Flag internal/non-public DNS namespaces or private IP SANs in subscriber certificates.
  for _, dns in ipairs(cert.san_dns_names) do
    local lower = string.lower(dns):gsub("%.+$", "")
    if not string.find(lower, "%.")
       or string.sub(lower, -6) == ".local"
       or string.sub(lower, -9) == ".internal"
       or string.sub(lower, -5) == ".corp"
       or string.sub(lower, -10) == ".home.arpa"
       or string.sub(lower, -10) == ".localhost"
       or string.sub(lower, -4) == ".lan" then
      table.insert(findings, {
        severity = "high",
        code = "non_public_san_namespace",
        message = "Certificate exposes internal or non-public DNS SAN: " .. dns,
        remediation = "Remove internal/reserved hostnames from publicly trusted TLS certificates or segregate to a private CA.",
        classification_basis = "CA/B Forum Baseline Requirements section 7.1.4.2.1 prohibits internal names and reserved TLDs in public TLS certificates.",
        evidence = {"CA/B Forum TLS Baseline Requirements, section 7.1.4.2.1 (Internal Names)"}
      })
      break
    end
  end

  for _, ip in ipairs(cert.san_ip_addresses or {}) do
    local lower = string.lower(ip)
    local is_private = lower == "::1" or lower == "::" or lower == "0.0.0.0"
      or string.match(lower, "^10%.")
      or string.match(lower, "^127%.")
      or string.match(lower, "^169%.254%.")
      or string.match(lower, "^192%.168%.")
      or string.match(lower, "^fc[0-9a-f][0-9a-f]:")
      or string.match(lower, "^fd[0-9a-f][0-9a-f]:")
      or string.match(lower, "^fe80:")
    if not is_private then
      local b2 = string.match(lower, "^172%.(%d+)%.")
      if b2 and tonumber(b2) >= 16 and tonumber(b2) <= 31 then
        is_private = true
      end
    end
    if is_private then
      table.insert(findings, {
        severity = "high",
        code = "non_public_san_namespace",
        message = "Certificate contains private/reserved IP SAN: " .. ip,
        remediation = "Remove RFC 1918 / loopback / link-local IP addresses from subscriber SAN extensions.",
        classification_basis = "Reserved and private IPs must not appear in publicly trusted TLS certificates.",
        evidence = {"CA/B Forum TLS Baseline Requirements, section 7.1.4.2.1 (Reserved IPs)"}
      })
      break
    end
  end

  -- 6. Disallow unconstrained anyExtendedKeyUsage on leaf certificates.
  if has_value(cert.extended_key_usage_oids, "2.5.29.37.0") then
    table.insert(findings, {
      severity = "medium",
      code = "leaf_any_eku",
      message = "Leaf certificate asserts anyExtendedKeyUsage (2.5.29.37.0)",
      remediation = "Restrict leaf Extended Key Usage to explicit purposes such as id-kp-serverAuth.",
      classification_basis = "anyExtendedKeyUsage allows a TLS leaf key to be misused across unrelated PKI contexts.",
      evidence = {"RFC 5280, section 4.2.1.12 (Extended Key Usage)"}
    })
  end

  return findings
end
