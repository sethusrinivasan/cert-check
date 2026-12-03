-- Example end-user governance policy.
-- The scanner supplies normalized, read-only certificate facts to check(cert).
function check(cert)
  local findings = {}

  if cert.is_ca then
    table.insert(findings, {
      severity = "medium",
      code = "custom_ca_owner_required",
      message = "CA certificate requires an explicit owner and trust-store scope",
      remediation = "Record the owning team, approved consumers, and expiry review date.",
      classification_basis = "CA certificates govern downstream trust paths and must have documented ownership, scope, and rotation accountability.",
      evidence = {
        "RFC 5280 Basic Constraints cA=true observed on certificate",
        "User-supplied governance policy (checks/ca-owner.lua)"
      }
    })
  end

  return findings
end
