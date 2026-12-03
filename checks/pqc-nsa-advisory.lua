-- NSA Post-Quantum Cryptography / CNSA 2.0 Transition Advisory policy check.
-- References:
--   * NSA Cybersecurity Advisory PP-26-4956 (Dec 2026):
--     "Immediate Actions to Push Toward Post-Quantum"
--     https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
--   * NSA Press Release (Dec 2, 2026), Article 4662430:
--     https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
--
-- Flags any certificate whose SubjectPublicKeyInfo or signature algorithm
-- relies solely on non-quantum-resistant classical asymmetric cryptography
-- (RSA, ECDSA, Ed25519/Ed448, DSA) as HIGH severity until migrated to
-- CNSA 2.0 / NIST post-quantum algorithms (ML-DSA, ML-KEM, LMS/HSS, XMSS).

local APPROVED_PQC_KEY_OIDS = {
  -- NIST FIPS 204 ML-DSA (CNSA 2.0 selects ML-DSA-87)
  ["2.16.840.1.101.3.4.3.17"] = "ML-DSA-44",
  ["2.16.840.1.101.3.4.3.18"] = "ML-DSA-65",
  ["2.16.840.1.101.3.4.3.19"] = "ML-DSA-87",
  -- NIST FIPS 203 ML-KEM (CNSA 2.0 selects ML-KEM-1024)
  ["2.16.840.1.101.3.4.4.1"] = "ML-KEM-512",
  ["2.16.840.1.101.3.4.4.2"] = "ML-KEM-768",
  ["2.16.840.1.101.3.4.4.3"] = "ML-KEM-1024",
  -- Stateful hash-based signatures (RFC 8708 HSS/LMS & RFC 8391/9802 XMSS)
  ["1.2.840.113549.1.9.16.3.17"] = "id-alg-hss-lms-hashsig",
  ["1.3.6.1.5.5.7.6.34"] = "XMSS",
  ["1.3.6.1.5.5.7.6.35"] = "XMSS-MT",
  ["0.4.0.127.0.15.1.1.13.0"] = "xmss-sha256",
  ["0.4.0.127.0.15.1.1.13.1"] = "xmss-sha512",
  ["0.4.0.127.0.15.1.1.14.0"] = "xmssmt-sha256",
  ["0.4.0.127.0.15.1.1.14.1"] = "xmssmt-sha512",
  -- NIST FIPS 205 SLH-DSA (stateless hash-based signatures)
  ["2.16.840.1.101.3.4.3.20"] = "SLH-DSA-SHA2-128s",
  ["2.16.840.1.101.3.4.3.21"] = "SLH-DSA-SHA2-128f",
  ["2.16.840.1.101.3.4.3.22"] = "SLH-DSA-SHA2-192s",
  ["2.16.840.1.101.3.4.3.23"] = "SLH-DSA-SHA2-192f",
  ["2.16.840.1.101.3.4.3.24"] = "SLH-DSA-SHA2-256s",
  ["2.16.840.1.101.3.4.3.25"] = "SLH-DSA-SHA2-256f",
  ["2.16.840.1.101.3.4.3.26"] = "SLH-DSA-SHAKE-128s",
  ["2.16.840.1.101.3.4.3.27"] = "SLH-DSA-SHAKE-128f",
  ["2.16.840.1.101.3.4.3.28"] = "SLH-DSA-SHAKE-192s",
  ["2.16.840.1.101.3.4.3.29"] = "SLH-DSA-SHAKE-192f",
  ["2.16.840.1.101.3.4.3.30"] = "SLH-DSA-SHAKE-256s",
  ["2.16.840.1.101.3.4.3.31"] = "SLH-DSA-SHAKE-256f",
}

local APPROVED_PQC_SIG_OIDS = {
  ["2.16.840.1.101.3.4.3.17"] = "ML-DSA-44",
  ["2.16.840.1.101.3.4.3.18"] = "ML-DSA-65",
  ["2.16.840.1.101.3.4.3.19"] = "ML-DSA-87",
  ["2.16.840.1.101.3.4.3.32"] = "HashML-DSA-44-with-SHA512",
  ["2.16.840.1.101.3.4.3.33"] = "HashML-DSA-65-with-SHA512",
  ["2.16.840.1.101.3.4.3.34"] = "HashML-DSA-87-with-SHA512",
  ["1.2.840.113549.1.9.16.3.17"] = "id-alg-hss-lms-hashsig",
  ["1.3.6.1.5.5.7.6.34"] = "XMSS",
  ["1.3.6.1.5.5.7.6.35"] = "XMSS-MT",
  ["2.16.840.1.101.3.4.3.20"] = "SLH-DSA-SHA2-128s",
  ["2.16.840.1.101.3.4.3.21"] = "SLH-DSA-SHA2-128f",
  ["2.16.840.1.101.3.4.3.22"] = "SLH-DSA-SHA2-192s",
  ["2.16.840.1.101.3.4.3.23"] = "SLH-DSA-SHA2-192f",
  ["2.16.840.1.101.3.4.3.24"] = "SLH-DSA-SHA2-256s",
  ["2.16.840.1.101.3.4.3.25"] = "SLH-DSA-SHA2-256f",
  ["2.16.840.1.101.3.4.3.26"] = "SLH-DSA-SHAKE-128s",
  ["2.16.840.1.101.3.4.3.27"] = "SLH-DSA-SHAKE-128f",
  ["2.16.840.1.101.3.4.3.28"] = "SLH-DSA-SHAKE-192s",
  ["2.16.840.1.101.3.4.3.29"] = "SLH-DSA-SHAKE-192f",
  ["2.16.840.1.101.3.4.3.30"] = "SLH-DSA-SHAKE-256s",
  ["2.16.840.1.101.3.4.3.31"] = "SLH-DSA-SHAKE-256f",
}

function check(cert)
  local findings = {}
  local key_pqc = APPROVED_PQC_KEY_OIDS[cert.public_key_algorithm]
  local sig_pqc = APPROVED_PQC_SIG_OIDS[cert.signature_algorithm]

  if not key_pqc or not sig_pqc then
    local details = {}
    if not key_pqc then
      table.insert(details, string.format("public key OID %s (%d bits)", cert.public_key_algorithm, cert.key_size_bits))
    end
    if not sig_pqc then
      table.insert(details, string.format("signature OID %s", cert.signature_algorithm))
    end
    table.insert(findings, {
      severity = "high",
      code = "non_pqc_classical_cryptography",
      message = "Certificate relies on non-quantum-resistant classical cryptography (" .. table.concat(details, ", ") .. ") and is not compliant with the NSA CNSA 2.0 post-quantum transition advisory.",
      remediation = "Inventory and transition this PKI hierarchy to NSA CNSA 2.0 / NIST post-quantum algorithms (ML-DSA-87 / ML-DSA-65, ML-KEM-1024, or LMS/XMSS) per NSA Advisory Article 4662430.",
      classification_basis = "High per NSA CSA PP-26-4956 (Dec 2026) and NSA Advisory Article 4662430 advising immediate cryptographic inventory, PKI modernization, and transition to CNSA 2.0 post-quantum algorithms.",
      evidence = {
        "NSA CSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (Dec 2026)",
        "NSA Press Release (2026-12-02, Article 4662430): Immediate Transition to Post-Quantum Cryptography",
        "CNSA 2.0 Algorithm Suite (ML-DSA-87, ML-KEM-1024, LMS/XMSS)",
        "SPKI OID: " .. cert.public_key_algorithm .. " | Signature OID: " .. cert.signature_algorithm
      }
    })
  end

  return findings
end
