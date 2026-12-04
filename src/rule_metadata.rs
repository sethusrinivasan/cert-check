//! Authoritative rationale and standards/technical evidence for built-in finding codes.

/// Return `(classification_basis, evidence_references)` for any built-in finding code.
pub fn rule_metadata(code: &str) -> (String, Vec<String>) {
    match code {
        "parse_error" => (
            "Critical because malformed or trailing-garbage DER certificate input cannot be safely validated.".into(),
            vec![
                "RFC 5280 ASN.1 DER X.509 Certificate syntax".into(),
                "Strict x509-parser DER decoding of the stored certificate bytes".into(),
            ],
        ),
        "blocked_certificate" => (
            "Critical because the configured distrust blocklist explicitly identifies this certificate or its public key (SPKI) as distrusted.".into(),
            vec![
                "RFC 5280 trust-path processing and explicit distrust enforcement".into(),
                "Operator-supplied distrust blocklist passed with --blocklist".into(),
            ],
        ),
        "blocked_chain_ancestor" => (
            "Critical because an issuing CA in this certificate's chain appears on the configured distrust blocklist (by certificate or SPKI digest).".into(),
            vec![
                "RFC 5280 certification path validation".into(),
                "Operator-supplied distrust blocklist passed with --blocklist".into(),
            ],
        ),
        "not_yet_valid" => (
            "High because the certificate is outside its validity interval and should not be accepted yet.".into(),
            vec![
                "RFC 5280, sections 4.1.2.5 and 6.1.3".into(),
                "X.509 validity.notBefore field observed in the scanned certificate".into(),
            ],
        ),
        "expired" => (
            "Critical because an expired certificate is outside its validity interval during TLS path validation.".into(),
            vec![
                "RFC 5280, sections 4.1.2.5 and 6.1.3".into(),
                "X.509 validity.notAfter field observed in the scanned certificate".into(),
            ],
        ),
        "expires_within_30_days" => (
            "High because near-term expiry creates a predictable outage and emergency-renewal risk.".into(),
            vec![
                "RFC 5280, sections 4.1.2.5 and 6.1.3".into(),
                "X.509 validity.notAfter field within 30 days of scan timestamp".into(),
            ],
        ),
        "weak_signature_algorithm" => (
            "Critical because the certificate uses a deprecated MD2/MD4/MD5/SHA-1 signature algorithm susceptible to collision attacks.".into(),
            vec![
                "RFC 5280 certificate signatureAlgorithm processing".into(),
                "NIST SP 800-131A Rev. 2 / CA/B Forum deprecated hash policy".into(),
            ],
        ),
        "weak_rsa_key" => (
            "High because the RSA modulus is below the configured minimum key-size policy.".into(),
            vec![
                "Configured --min-rsa-bits threshold".into(),
                "NIST SP 800-57 Part 1 key-management guidance".into(),
            ],
        ),
        "weak_ec_key" => (
            "High because the elliptic-curve key size is below the 224-bit security minimum.".into(),
            vec![
                "NIST SP 800-57 Part 1 / RFC 5480 elliptic-curve strength guidance".into(),
            ],
        ),
        "missing_constraints" => (
            "Medium because required CA/profile extensions are malformed or omit mandatory Basic Constraints / Key Usage assertions.".into(),
            vec![
                "RFC 5280, sections 4.2.1.3 (Key Usage) and 4.2.1.9 (Basic Constraints)".into(),
            ],
        ),
        "revocation_not_verified" => (
            "Medium because an offline scan has no evidence that OCSP or CRL status is current.".into(),
            vec![
                "RFC 5280, sections 6.3 and 6.3.3: CRL/OCSP status processing".into(),
            ],
        ),
        "invalid_chain_signature" => (
            "Critical because cryptographic signature verification against the claimed issuer public key failed.".into(),
            vec![
                "RFC 5280, section 6.1.3(a)(1) cryptographic signature verification".into(),
                "ring signature verification via x509-parser".into(),
            ],
        ),
        "invalid_self_signature" => (
            "Critical because a self-issued certificate failed cryptographic self-signature verification.".into(),
            vec![
                "RFC 5280, section 6.1.3(a)(1) signature verification".into(),
            ],
        ),
        "chain_constraint_violation" => (
            "High because an issuing CA in the chain violates Basic Constraints, Key Usage (keyCertSign), or pathLenConstraint.".into(),
            vec![
                "RFC 5280, sections 4.2.1.3, 4.2.1.9, and 6.1.4(k)-(n)".into(),
            ],
        ),
        "expired_chain_issuer" => (
            "High because an intermediate or root issuer in the resolved chain is outside its validity interval.".into(),
            vec![
                "RFC 5280, section 6.1.3(a)(2) validity check across every chain certificate".into(),
            ],
        ),
        "broken_chain" => (
            "High because the certificate's issuing CA could not be resolved in the scanned inventory or configured trust store.".into(),
            vec![
                "RFC 5280, section 6.1 certification path construction".into(),
            ],
        ),
        "untrusted_root" => (
            "High because a trust store was configured and this self-signed certificate is not present in it.".into(),
            vec![
                "RFC 5280, section 6.1 trust anchor matching against --trust-store".into(),
            ],
        ),
        "untrusted_chain" => (
            "High because the resolved certificate chain terminates at a root CA outside the configured --trust-store.".into(),
            vec![
                "RFC 5280, section 6.1 trust anchor matching against --trust-store".into(),
            ],
        ),
        "custom_check_error" => (
            "High because a failed custom control cannot be interpreted as a passing compliance result.".into(),
            vec![
                "Custom Lua policy execution error recorded by cert-check".into(),
            ],
        ),
        "low_entropy_ec_key" => (
            "Critical because the ECDSA public key Q = d*G resolves to a tiny private scalar d, permitting immediate key recovery and arbitrary certificate forgery without breaking ECDLP.".into(),
            vec![
                "NIST SP 800-56A Rev. 3, section 5.6.1.2 (EC domain parameter and private-key entropy validation)".into(),
                "RFC 5480 (Elliptic Curve Cryptography Subject Public Key Information)".into(),
                "CVE-2026-111943 / AWS Security Bulletin 2026-150-AWS / RHSB-2026-012 (eMudhra P-384 small-scalar key incident)".into(),
                "cert-check O(1) small-scalar table check (d <= 512 on NIST P-256 and P-384)".into(),
            ],
        ),
        "invalid_ec_public_key" => (
            "Critical because the EC public key fails SEC1/RFC 5480 validation (out-of-range coordinate, point at infinity, or off-curve point susceptible to invalid-curve attacks).".into(),
            vec![
                "NIST SP 800-56A Rev. 3, section 5.6.2.3.3 (ECC Full Public-Key Validation Routine)".into(),
                "RFC 5480, section 2.2 (Subject Public Key)".into(),
            ],
        ),
        "degenerate_rsa_key" | "weak_rsa_small_factor" | "weak_rsa_exponent" => (
            "Critical because the RSA public key violates fundamental algebraic invariants (trivial/composite small-factor modulus or invalid exponent), enabling trivial factorization or signature forgery.".into(),
            vec![
                "NIST SP 800-56B Rev. 2, section 6.3 (RSA Key Pair Generation and Validation)".into(),
                "RFC 8017 (PKCS #1 v2.2 RSA Cryptography Specifications)".into(),
            ],
        ),
        "low_rsa_exponent" => (
            "Medium because RSA exponent e=3 increases exposure to low-exponent padding/broadcast weaknesses compared to the standard e=65537 profile.".into(),
            vec![
                "NIST SP 800-56B Rev. 2, section 6.2 (RSA Public Exponent selection)".into(),
                "CA/B Forum Baseline Requirements, section 6.1.5 (Key Sizes and Parameters)".into(),
            ],
        ),
        "duplicate_key_across_subjects" => (
            "Medium because the exact same SubjectPublicKeyInfo (SPKI) is shared across distinct Subject Distinguished Names, violating key-separation hygiene and increasing compromise blast radius.".into(),
            vec![
                "NIST SP 800-57 Part 1 Rev. 5, section 5.2 (Key Usage and Separation)".into(),
                "Cross-inventory SPKI SHA-256 comparison performed by cert-check".into(),
            ],
        ),
        "ecdsa_nonce_reuse" => (
            "Critical because two ECDSA signatures from the same issuer share an identical `r` coordinate over distinct TBS payloads, indicating nonce `k` reuse that algebraically leaks the issuer's private scalar.".into(),
            vec![
                "RFC 6979 (Deterministic Usage of DSA and ECDSA)".into(),
                "FIPS 186-5, section 6.4 (ECDSA Signature Generation ephemeral k uniqueness)".into(),
                "Cross-inventory DER Ecdsa-Sig-Value (r, s) comparison performed by cert-check".into(),
            ],
        ),
        "roca_vulnerable_rsa_key" => (
            "Critical because the RSA modulus matches the Infineon ROCA (CVE-2017-15361) structured prime fingerprint, allowing Coppersmith factorization in practical time without guessing factors.".into(),
            vec![
                "CVE-2017-15361 / Nemec et al. (ACM CCS 2017) ROCA primorial subgroup fingerprint".into(),
                "NIST SP 800-56B Rev. 2 RSA Key Validation".into(),
            ],
        ),
        "shared_rsa_prime_factor" => (
            "Critical because two distinct RSA moduli in the scanned inventory share a non-trivial greatest common divisor gcd(N1, N2) > 1, directly factoring both keys.".into(),
            vec![
                "Cross-inventory RSA pairwise GCD analysis performed by cert-check".into(),
                "Heninger et al. / Lenstra et al. shared-prime PRNG entropy failure class".into(),
            ],
        ),
        "fermat_factorizable_rsa_key" => (
            "Critical because the RSA modulus has primes p and q close enough to sqrt(N) that Fermat factorization factors the modulus near-instantly.".into(),
            vec![
                "NIST SP 800-56B Rev. 2, section 6.3.1 (Minimum prime separation |p - q|)".into(),
                "Fermat square-root proximity test in cert-check".into(),
            ],
        ),
        "nonstandard_ec_curve" => (
            "High because the elliptic-curve certificate uses explicit parameters or a deprecated/undersized curve outside approved named curves (P-256, P-384, P-521).".into(),
            vec![
                "RFC 5480, section 2.1.1 (Unrestricted Named Curve identifiers required)".into(),
                "NIST SP 800-57 / CA/B Forum Baseline Requirements section 6.1.5".into(),
            ],
        ),
        "name_constraint_violation" => (
            "Critical because a certificate's DNS, IP, URI, or RFC822 identity violates an issuing CA's permitted or excluded NameConstraints subtree.".into(),
            vec![
                "RFC 5280, sections 4.2.1.10 and 6.1.3(b)-(c) (Name Constraints enforcement)".into(),
            ],
        ),
        "unrecognized_critical_extension" => (
            "High because RFC 5280 requires rejecting certificates carrying unrecognized critical extensions whose semantics cannot be enforced.".into(),
            vec![
                "RFC 5280, section 4.2 (Certificate Extensions criticality semantics)".into(),
            ],
        ),
        "chain_eku_mismatch" => (
            "High because an issuing CA explicitly restricts Extended Key Usage (EKU) OIDs outside the child certificate's asserted EKU purposes.".into(),
            vec![
                "RFC 5280, section 4.2.1.12 / CA/B Forum Baseline Requirements EKU path scoping".into(),
            ],
        ),
        "revoked_certificate" => (
            "Critical because live OCSP responder or downloaded CRL status confirms this certificate serial number has been revoked.".into(),
            vec![
                "RFC 6960 (OCSP) / RFC 5280, section 6.3 (CRL processing)".into(),
            ],
        ),
        "stale_revocation_data" => (
            "Medium because the fetched OCSP response or CRL nextUpdate timestamp is in the past, creating stale revocation blind spots.".into(),
            vec![
                "RFC 5280, section 6.3.3 / RFC 6960 freshness check".into(),
            ],
        ),
        "non_public_san_namespace" => (
            "High because the certificate contains a private, reserved, internal (.local/.internal/.corp), single-label, or RFC 1918 IP SAN.".into(),
            vec![
                "CA/B Forum TLS Baseline Requirements, section 7.1.4.2.1 (Internal Names)".into(),
                "RFC 6762 / ICANN Reserved Domains".into(),
            ],
        ),
        "tls_lifetime_exceeds_100d" => (
            "Low readiness advisory because the leaf validity exceeds 100 days (ahead of the CA/B Forum Ballot SC-081v3 2027/2029 100d->47d lifecycle schedule).".into(),
            vec![
                "CA/B Forum Ballot SC-081v3 (Progressive reduction toward 47-day TLS validity)".into(),
            ],
        ),
        "firmware_code_signing_weak_key" => (
            "High because long-lived code-signing, UEFI, or hardware-attestation roots/leaves fall below 3072-bit RSA / 384-bit EC CNSA security targets.".into(),
            vec![
                "CNSA 2.0 / CA/B Forum Code Signing Baseline Requirements section 6.1.5".into(),
            ],
        ),
        "workload_identity_policy_violation" => (
            "High because a SPIFFE/mTLS workload certificate uses wildcard SANs or excessive lifetime contrary to zero-trust workload SVID hygiene.".into(),
            vec![
                "SPIFFE X509-SVID Specification (Strict URI SAN identity and short-lived TTL)".into(),
            ],
        ),
        "check_timed_out" => (
            "Medium because an exhaustive check reached its configured per-check timeout budget and yielded so subsequent checks could proceed cleanly.".into(),
            vec![
                "Per-check timeout isolation guard (--check-timeout-secs / Web UI Check Timeout)".into(),
            ],
        ),
        _ => (
            "User-defined policy classification; review the custom check and its governing policy.".into(),
            vec!["User-supplied Lua policy artifact executed by cert-check".into()],
        ),
    }
}
