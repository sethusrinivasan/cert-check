//! Integration tests for per-certificate and cross-inventory cryptographic audits
//! (CVE-2026-111943 small EC scalars, ROCA, Fermat close-primes, batch GCD, Ed25519).


mod common;

use cert_check::crypto_audit::{
    audit_certificate_key, audit_inventory_anomalies, scalar_mult_base_uncompressed,
};
use common::{
    build_signed_cert, der_alg_id, der_seq, der_to_pem, make_root_ca, make_weak_p256_signer,
    make_weak_p384_signer, spki_ec, spki_ed25519, spki_rsa, CertSpec, TestSigner,
};

#[test]
fn crypto_audit_catches_cve_2026_111943_small_ec_scalars_and_rsa_flaws() {
    // 1. Verify our P-384 and P-256 scalar multiplication matches `ring` for CVE-2026-111943 scalars (4, 56, 237).
    for d in [4u8, 56, 237] {
        let weak_p384 = make_weak_p384_signer(d);
        let cert_der = make_root_ca("Weak emSign-style P384", &weak_p384, u64::from(d), None);
        let (_, parsed) = x509_parser::parse_x509_certificate(&cert_der).unwrap();
        let findings = audit_certificate_key(&parsed);
        assert!(
            findings.iter().any(|f| f.code == "low_entropy_ec_key" && f.severity == "critical"),
            "expected low_entropy_ec_key for P-384 d={d}"
        );
    }
    let weak_p256 = make_weak_p256_signer(66);
    let cert_p256 = make_root_ca("Weak P256", &weak_p256, 66, None);
    let (_, parsed_p256) = x509_parser::parse_x509_certificate(&cert_p256).unwrap();
    assert!(audit_certificate_key(&parsed_p256)
        .iter()
        .any(|f| f.code == "low_entropy_ec_key"));

    // 2. Normal `ring`-generated P-384 key must NOT trigger low_entropy_ec_key or invalid_ec_public_key.
    let strong_p384 = make_root_ca("Strong P384", &TestSigner::new_p384(), 100, None);
    let (_, parsed_strong) = x509_parser::parse_x509_certificate(&strong_p384).unwrap();
    assert!(audit_certificate_key(&parsed_strong).is_empty());

    // 3. Invalid off-curve P-256 point.
    let mut bad_point = scalar_mult_base_uncompressed("1.2.840.10045.3.1.7", 1).unwrap();
    bad_point[64] ^= 0x01; // perturb Y coordinate off-curve
    let off_curve_cert = build_signed_cert(
        &CertSpec {
            serial: 101,
            subject_cn: "offcurve.example",
            issuer_cn: "offcurve.example",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: spki_ec(&[1, 2, 840, 10045, 3, 1, 7], &bad_point),
            extensions: vec![],
        },
        &TestSigner::new_p256(),
    );
    let (_, parsed_off) = x509_parser::parse_x509_certificate(&off_curve_cert).unwrap();
    assert!(audit_certificate_key(&parsed_off)
        .iter()
        .any(|f| f.code == "invalid_ec_public_key"));

    // 4. RSA divisible by small prime 17 and exponent e=3 (17 * (8 * 256^255 + 1)).
    let mut div_by_17 = vec![0u8; 256];
    div_by_17[0] = 0x88;
    div_by_17[255] = 0x11;
    let rsa_bad = build_signed_cert(
        &CertSpec {
            serial: 102,
            subject_cn: "badrsa.example",
            issuer_cn: "badrsa.example",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: spki_rsa(&div_by_17, 3),
            extensions: vec![],
        },
        &TestSigner::new_p256(),
    );
    let (_, parsed_rsa) = x509_parser::parse_x509_certificate(&rsa_bad).unwrap();
    let rsa_findings = audit_certificate_key(&parsed_rsa);
    assert!(rsa_findings.iter().any(|f| f.code == "weak_rsa_small_factor"));
    assert!(rsa_findings.iter().any(|f| f.code == "low_rsa_exponent"));

    // 5. Cross-inventory ECDSA nonce `r` reuse + shared SPKI across distinct subjects.
    let reused_spki = TestSigner::new_p256().spki();
    let fixed_r_sig = der_seq(&[
        vec![0x02, 0x04, 0x12, 0x34, 0x56, 0x78],
        vec![0x02, 0x04, 0x11, 0x22, 0x33, 0x44],
    ]);
    let fixed_r_sig2 = der_seq(&[
        vec![0x02, 0x04, 0x12, 0x34, 0x56, 0x78], // identical r!
        vec![0x02, 0x04, 0x55, 0x66, 0x77, 0x88],
    ]);
    let c1 = build_signed_cert(
        &CertSpec {
            serial: 201,
            subject_cn: "a.example",
            issuer_cn: "Shared CA",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: reused_spki.clone(),
            extensions: vec![],
        },
        &TestSigner::Synthetic {
            sig_alg: der_alg_id(&[1, 2, 840, 10045, 4, 3, 2], None),
            sig_bytes: fixed_r_sig,
        },
    );
    let c2 = build_signed_cert(
        &CertSpec {
            serial: 202,
            subject_cn: "b.example",
            issuer_cn: "Shared CA",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: reused_spki,
            extensions: vec![],
        },
        &TestSigner::Synthetic {
            sig_alg: der_alg_id(&[1, 2, 840, 10045, 4, 3, 2], None),
            sig_bytes: fixed_r_sig2,
        },
    );
    let anomalies = audit_inventory_anomalies(&[(1, c1), (2, c2)]);
    assert!(anomalies[&1]
        .iter()
        .any(|f| f.code == "duplicate_key_across_subjects"));
    assert!(anomalies[&1].iter().any(|f| f.code == "ecdsa_nonce_reuse"));
    assert!(anomalies[&2].iter().any(|f| f.code == "ecdsa_nonce_reuse"));
}


fn big_be_mul(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut acc = vec![0u16; a.len() + b.len()];
    for (i, &xa) in a.iter().rev().enumerate() {
        let mut carry = 0u32;
        for (j, &xb) in b.iter().rev().enumerate() {
            let idx = i + j;
            let v = u32::from(xa) * u32::from(xb) + u32::from(acc[idx]) + carry;
            acc[idx] = (v & 0xff) as u16;
            carry = v >> 8;
        }
        acc[i + b.len()] += carry as u16;
    }
    while matches!(acc.last(), Some(0)) {
        acc.pop();
    }
    acc.into_iter().rev().map(|x| x as u8).collect()
}

fn big_be_add_u64(a: &[u8], val: u64) -> Vec<u8> {
    let mut out = a.to_vec();
    out.reverse();
    let mut carry = val;
    for byte in &mut out {
        let sum = u64::from(*byte) + (carry & 0xff);
        *byte = (sum & 0xff) as u8;
        carry = (carry >> 8) + (sum >> 8);
    }
    while carry > 0 {
        out.push((carry & 0xff) as u8);
        carry >>= 8;
    }
    out.reverse();
    out
}

#[test]
fn exhaustive_crypto_audits_cover_roca_fermat_batch_gcd_ec_and_ed25519() {
    let root = TestSigner::new_p256();

    // 1. Construct a 512-bit ROCA-form modulus: N = 2*2^280*M_roca + 65537^2 (guarantees N mod p in <65537> for all ROCA primes <= 167).
    let roca_primes: [u64; 38] = [
        3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
        97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167,
    ];
    let mut primorial = vec![1u8];
    for p in roca_primes {
        primorial = big_be_mul(&primorial, &p.to_be_bytes()[6..]);
    }
    // Scale primorial by 2 * 2^320 so modulus is >= 512 bits (64+ bytes) and remains odd after adding odd 65537^2.
    let mut scaled = vec![2u8];
    scaled.extend_from_slice(&[0u8; 40]);
    let multiple = big_be_mul(&primorial, &scaled);
    let roca_n = big_be_add_u64(&multiple, 65537u64 * 65537u64);
    assert!(roca_n.len() >= 64);

    let roca_cert = build_signed_cert(
        &CertSpec {
            serial: 101,
            subject_cn: "roca-test.example",
            issuer_cn: "Test CA",
            not_before: "20250101000000Z",
            not_after: "20300101000000Z",
            spki: spki_rsa(&roca_n, 65537),
            extensions: vec![],
        },
        &root,
    );

    // 2. Construct a Fermat-close RSA modulus: p = 2^255 + 1, q = 2^255 + 3 -> N = p * q.
    let mut p_close = vec![0x80u8];
    p_close.extend_from_slice(&[0u8; 30]);
    p_close.push(1);
    let mut q_close = p_close.clone();
    *q_close.last_mut().unwrap() = 3;
    let fermat_n = big_be_mul(&p_close, &q_close);
    let fermat_cert = build_signed_cert(
        &CertSpec {
            serial: 102,
            subject_cn: "fermat-test.example",
            issuer_cn: "Test CA",
            not_before: "20250101000000Z",
            not_after: "20300101000000Z",
            spki: spki_rsa(&fermat_n, 65537),
            extensions: vec![],
        },
        &root,
    );

    // 3. Construct two distinct RSA keys sharing prime factor p_shared = 2^255 + 5.
    let mut p_shared = vec![0x80u8];
    p_shared.extend_from_slice(&[0u8; 30]);
    p_shared.push(5);
    let mut q1 = vec![0x80u8];
    q1.extend_from_slice(&[0u8; 30]);
    q1.push(17);
    let mut q2 = vec![0x80u8];
    q2.extend_from_slice(&[0u8; 30]);
    q2.push(29);
    let cert_gcd1 = build_signed_cert(
        &CertSpec {
            serial: 103,
            subject_cn: "gcd1.example",
            issuer_cn: "Test CA",
            not_before: "20250101000000Z",
            not_after: "20300101000000Z",
            spki: spki_rsa(&big_be_mul(&p_shared, &q1), 65537),
            extensions: vec![],
        },
        &root,
    );
    let cert_gcd2 = build_signed_cert(
        &CertSpec {
            serial: 104,
            subject_cn: "gcd2.example",
            issuer_cn: "Test CA",
            not_before: "20250101000000Z",
            not_after: "20300101000000Z",
            spki: spki_rsa(&big_be_mul(&p_shared, &q2), 65537),
            extensions: vec![],
        },
        &root,
    );

    // 4. Explicit/weak EC curve & low-order Ed25519 torsion point.
    let weak_curve_cert = build_signed_cert(
        &CertSpec {
            serial: 105,
            subject_cn: "p192-curve.example",
            issuer_cn: "Test CA",
            not_before: "20250101000000Z",
            not_after: "20300101000000Z",
            spki: spki_ec(&[1, 2, 840, 10045, 3, 1, 1], &[0x04, 1, 2, 3]), // P-192 OID
            extensions: vec![],
        },
        &root,
    );
    let bad_ed25519_cert = build_signed_cert(
        &CertSpec {
            serial: 106,
            subject_cn: "torsion-ed25519.example",
            issuer_cn: "Test CA",
            not_before: "20250101000000Z",
            not_after: "20300101000000Z",
            spki: spki_ed25519(&[0u8; 32]),
            extensions: vec![],
        },
        &root,
    );

    let (_, parsed_roca) = x509_parser::parse_x509_certificate(&roca_cert).unwrap();
    assert!(audit_certificate_key(&parsed_roca)
        .iter()
        .any(|f| f.code == "roca_vulnerable_rsa_key"));

    let (_, parsed_fermat) = x509_parser::parse_x509_certificate(&fermat_cert).unwrap();
    assert!(audit_certificate_key(&parsed_fermat)
        .iter()
        .any(|f| f.code == "fermat_factorizable_rsa_key"));

    let (_, parsed_weak_ec) = x509_parser::parse_x509_certificate(&weak_curve_cert).unwrap();
    assert!(audit_certificate_key(&parsed_weak_ec)
        .iter()
        .any(|f| f.code == "nonstandard_ec_curve"));

    let (_, parsed_ed) = x509_parser::parse_x509_certificate(&bad_ed25519_cert).unwrap();
    assert!(audit_certificate_key(&parsed_ed)
        .iter()
        .any(|f| f.code == "invalid_ec_public_key"));

    let anomalies = audit_inventory_anomalies(&[(1, cert_gcd1), (2, cert_gcd2)]);
    assert!(anomalies[&1].iter().any(|f| f.code == "shared_rsa_prime_factor"));
    assert!(anomalies[&2].iter().any(|f| f.code == "shared_rsa_prime_factor"));

    // 5. Exhaustive EC small-scalar sweep finds d = 600 (> 512 static cap) and respects 0 ms timeout.
    let weak_600_pub = cert_check::crypto_audit::scalar_mult_base_uncompressed("1.3.132.0.34", 600).unwrap();
    let weak_600_cert = build_signed_cert(
        &CertSpec {
            serial: 107,
            subject_cn: "scalar-600.example",
            issuer_cn: "Test CA",
            not_before: "20250101000000Z",
            not_after: "20300101000000Z",
            spki: spki_ec(&[1, 3, 132, 0, 34], &weak_600_pub),
            extensions: vec![],
        },
        &root,
    );
    let sweep_hit = cert_check::crypto_audit::sweep_ec_small_scalars_range(
        &[(9, weak_600_cert.clone())],
        513,
        700,
        Some(10_000),
    );
    assert!(!sweep_hit.timed_out);
    assert!(sweep_hit.matches[&9]
        .iter()
        .any(|f| f.code == "low_entropy_ec_key" && f.message.contains("600")));

    let sweep_timeout = cert_check::crypto_audit::sweep_ec_small_scalars_range(
        &[(9, weak_600_cert)],
        513,
        10_000,
        Some(0),
    );
    assert!(sweep_timeout.timed_out);

    // 6. Compact EC target extraction & chunked sweep at d = 2100 (inside 2049..2560 slice).
    let weak_2100_pub = cert_check::crypto_audit::scalar_mult_base_uncompressed("1.2.840.10045.3.1.7", 2100).unwrap();
    let weak_2100_cert = build_signed_cert(
        &CertSpec {
            serial: 108,
            subject_cn: "scalar-2100.example",
            issuer_cn: "Test CA",
            not_before: "20250101000000Z",
            not_after: "20300101000000Z",
            spki: spki_ec(&[1, 2, 840, 10045, 3, 1, 7], &weak_2100_pub),
            extensions: vec![],
        },
        &root,
    );
    let compact_targets =
        cert_check::engine::extract_compact_ec_targets(der_to_pem(&weak_2100_cert).as_bytes())
            .unwrap();
    assert_eq!(compact_targets.len(), 1);
    let slice_res =
        cert_check::engine::sweep_ec_scalar_targets(&compact_targets, 2049, 512, 60, false);
    assert_eq!(slice_res["last_checked_d"].as_u64(), Some(2560));
    let slice_matches = slice_res["matches"].as_array().unwrap();
    assert_eq!(slice_matches.len(), 1);
    assert!(slice_matches[0]["finding"]["message"]
        .as_str()
        .unwrap()
        .contains("2100"));
}

