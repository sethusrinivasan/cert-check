//! Integration tests for X.509 extraction, bundle ingestion, built-in posture rules,
//! and RFC 5280 trust-chain & NameConstraints validation.


mod common;

use cert_check::{
    bundle::{load_source, parse_bytes},
    chain::{Blocklist, ChainValidator},
    db::Database,
    model::CertificateInput,
    scanner::scan_pending,
    x509::{extract_certificate_facts, unsigned_int_bit_len},
};
use common::{
    build_signed_cert, default_scan_config, der_alg_id, der_seq, der_tlv, der_to_pem, ext_aki,
    ext_basic_constraints, ext_eku, ext_key_usage, ext_raw, ext_san_dns, ext_ski, make_leaf,
    make_root_ca, spki_rsa, CertSpec, TempDir, TestSigner,
};
use sha2::{Digest, Sha256};

#[test]
fn exact_rsa_bit_length_and_x509_extraction() {
    // 2048-bit RSA modulus has 256 bytes with MSB set (0x80..); DER adds leading 0x00 -> 257 bytes.
    let mut mod_2048 = vec![0x80];
    mod_2048.resize(256, 0xab);
    assert_eq!(unsigned_int_bit_len(&mod_2048), 2048);

    let mut der_padded_2048 = vec![0x00];
    der_padded_2048.extend_from_slice(&mod_2048);
    assert_eq!(unsigned_int_bit_len(&der_padded_2048), 2048);

    // 1024-bit RSA modulus with leading 0x00 DER byte.
    let mut mod_1024 = vec![0x80];
    mod_1024.resize(128, 0xcd);
    let cert_der = build_signed_cert(
        &CertSpec {
            serial: 1,
            subject_cn: "rsa1024.example",
            issuer_cn: "rsa1024.example",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: spki_rsa(&mod_1024, 65537),
            extensions: vec![
                ext_basic_constraints(false, None, true),
                // digitalSignature (0), keyEncipherment (2), decipherOnly (8)
                ext_key_usage((1 << 0) | (1 << 2) | (1 << 8), true),
                // serverAuth, codeSigning, emailProtection, ocspSigning
                ext_eku(&[
                    &[1, 3, 6, 1, 5, 5, 7, 3, 1],
                    &[1, 3, 6, 1, 5, 5, 7, 3, 3],
                    &[1, 3, 6, 1, 5, 5, 7, 3, 4],
                    &[1, 3, 6, 1, 5, 5, 7, 3, 9],
                ]),
                ext_san_dns(&["rsa1024.example"]),
            ],
        },
        &TestSigner::new_p256(),
    );

    let (_, parsed) = x509_parser::parse_x509_certificate(&cert_der).unwrap();
    let facts = extract_certificate_facts(&cert_der, &parsed);
    assert_eq!(facts.key_size_bits, 1024);
    assert_eq!(facts.rsa_exponent, Some(65537));
    assert!(facts.key_usage.contains(&"digital_signature".to_string()));
    assert!(facts.key_usage.contains(&"key_encipherment".to_string()));
    assert!(facts.key_usage.contains(&"decipher_only".to_string()));
    assert!(facts
        .extended_key_usage_oids
        .contains(&"1.3.6.1.5.5.7.3.1".to_string()));
    assert!(facts
        .extended_key_usage_oids
        .contains(&"1.3.6.1.5.5.7.3.3".to_string()));
    assert!(facts
        .extended_key_usage_oids
        .contains(&"1.3.6.1.5.5.7.3.4".to_string()));
    assert!(facts
        .extended_key_usage_oids
        .contains(&"1.3.6.1.5.5.7.3.9".to_string()));
}


#[test]
fn ingestion_supports_pem_der_json_and_mixed_directory() {
    let dir = TempDir::new("ingest");
    let signer = TestSigner::new_p256();
    let cert1 = make_root_ca("Root One", &signer, 1, None);
    let cert2 = make_root_ca("Root Two", &TestSigner::new_ed25519(), 2, None);

    // PEM + whitespace/CRLF tolerance
    let pem_text = der_to_pem(&cert1).replace('\n', "\r\n");
    let pem_path = dir.path("root1.pem");
    std::fs::write(&pem_path, &pem_text).unwrap();
    assert_eq!(load_source(pem_path.to_str().unwrap()).unwrap().len(), 1);

    // DER file
    let der_path = dir.path("root2.cer");
    std::fs::write(&der_path, &cert2).unwrap();
    assert_eq!(load_source(der_path.to_str().unwrap()).unwrap().len(), 1);

    // JSON object bundle with PEM + base64 DER
    use base64::Engine;
    let json_bundle = serde_json::json!({
        "certificates": [
            pem_text,
            { "certificate_der_base64": base64::engine::general_purpose::STANDARD.encode(&cert2) }
        ]
    });
    let json_path = dir.path("bundle.json");
    std::fs::write(&json_path, json_bundle.to_string()).unwrap();
    assert_eq!(load_source(json_path.to_str().unwrap()).unwrap().len(), 2);

    // Mixed directory containing non-cert manifest.json should skip auxiliary files
    std::fs::write(dir.path("manifest.json"), r#"{"name": "test"}"#).unwrap();
    std::fs::write(dir.path("README.txt"), "not a certificate").unwrap();
    let loaded_dir = load_source(dir.path("").to_str().unwrap()).unwrap();
    assert_eq!(loaded_dir.len(), 4);

    // Invalid single file must still fail closed
    assert!(parse_bytes("bad", b"not a cert").is_err());
}


#[test]
fn built_in_rules_detect_expiry_weak_crypto_trailing_bytes_and_blocklist() {
    let dir = TempDir::new("rules");
    let db = Database::open(&dir.path("test.sqlite")).unwrap();
    let signer = TestSigner::new_p256();

    // 1. Expired cert
    let expired = make_leaf(
        "expired.example",
        "Root",
        &TestSigner::new_p256(),
        &signer,
        10,
        "20200101000000Z",
        "20210101000000Z",
    );
    // 2. Future cert
    let future = make_leaf(
        "future.example",
        "Root",
        &TestSigner::new_p256(),
        &signer,
        11,
        "20400101000000Z",
        "20410101000000Z",
    );
    // 3. Weak RSA-1024 + SHA1 signature OID
    let mut mod_1024 = vec![0x80];
    mod_1024.resize(128, 0x11);
    let weak_sig_rsa = build_signed_cert(
        &CertSpec {
            serial: 12,
            subject_cn: "weak.example",
            issuer_cn: "Root",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: spki_rsa(&mod_1024, 65537),
            extensions: vec![ext_basic_constraints(false, None, true)],
        },
        &TestSigner::Synthetic {
            sig_alg: der_alg_id(&[1, 2, 840, 113549, 1, 1, 5], Some(vec![0x05, 0x00])), // sha1WithRSAEncryption
            sig_bytes: vec![0xde, 0xad, 0xbe, 0xef],
        },
    );
    // 4. Trailing garbage DER
    let mut trailing = expired.clone();
    trailing.extend_from_slice(b"GARBAGE");
    // 5. Blocked by SPKI
    let blocked_signer = TestSigner::new_p256();
    let blocked_cert = make_root_ca("Blocked Root", &blocked_signer, 13, None);
    let spki_fp = hex::encode(Sha256::digest(blocked_signer.spki()));
    let blocklist_path = dir.path("blocklist.txt");
    std::fs::write(&blocklist_path, format!("spki:{spki_fp} # test spki block\n")).unwrap();

    db.import_certificates(
        "test",
        "unit",
        &[
            CertificateInput { label: "expired".into(), der: expired },
            CertificateInput { label: "future".into(), der: future },
            CertificateInput { label: "weak".into(), der: weak_sig_rsa },
            CertificateInput { label: "trailing".into(), der: trailing },
            CertificateInput { label: "blocked".into(), der: blocked_cert },
        ],
    )
    .unwrap();

    let mut cfg = default_scan_config();
    cfg.blocklist = Some(blocklist_path);
    cfg.allow_revocation_unknown = false;
    let summary = scan_pending(&db, &cfg).unwrap();
    assert_eq!(summary.scanned, 5);
    assert_eq!(summary.errors, 1); // trailing parse_error

    let report = db.report().unwrap();
    let has_code = |idx: usize, code: &str| {
        report.certificates[idx]
            .findings
            .iter()
            .any(|f| f.code == code)
    };
    assert!(has_code(0, "expired"));
    assert!(has_code(1, "not_yet_valid"));
    assert!(has_code(2, "weak_rsa_key"));
    assert!(has_code(2, "weak_signature_algorithm"));
    assert!(has_code(3, "parse_error"));
    assert!(has_code(4, "blocked_certificate"));
    assert!(has_code(0, "revocation_not_verified"));
}


#[test]
fn trust_chain_validation_covers_valid_pathlen_forged_sig_and_blocked_intermediate() {
    let dir = TempDir::new("chain");
    let root_kp = TestSigner::new_p384();
    let inter_kp = TestSigner::new_p256();
    let leaf_kp = TestSigner::new_ed25519();

    let root_der = make_root_ca("Test Root CA", &root_kp, 1, Some(1));
    let inter_der = build_signed_cert(
        &CertSpec {
            serial: 2,
            subject_cn: "Test Intermediate CA",
            issuer_cn: "Test Root CA",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: inter_kp.spki(),
            extensions: vec![
                ext_basic_constraints(true, Some(0), true),
                ext_key_usage((1 << 5) | (1 << 6), true),
                ext_ski(&inter_kp.key_id()),
                ext_aki(&root_kp.key_id()),
            ],
        },
        &root_kp,
    );
    let leaf_der = make_leaf(
        "app.example",
        "Test Intermediate CA",
        &leaf_kp,
        &inter_kp,
        3,
        "20240101000000Z",
        "20350101000000Z",
    );

    // Violates pathLen=0 on Test Intermediate CA by adding Sub-Intermediate CA.
    let sub_inter_kp = TestSigner::new_p256();
    let sub_inter_der = build_signed_cert(
        &CertSpec {
            serial: 4,
            subject_cn: "Sub Intermediate CA",
            issuer_cn: "Test Intermediate CA",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: sub_inter_kp.spki(),
            extensions: vec![
                ext_basic_constraints(true, Some(0), true),
                ext_key_usage(1 << 5, true),
                ext_ski(&sub_inter_kp.key_id()),
                ext_aki(&inter_kp.key_id()),
            ],
        },
        &inter_kp,
    );
    let leaf_under_sub = make_leaf(
        "deep.example",
        "Sub Intermediate CA",
        &TestSigner::new_p256(),
        &sub_inter_kp,
        5,
        "20240101000000Z",
        "20350101000000Z",
    );

    // Forged leaf signature (wrong signer key).
    let forged_leaf = make_leaf(
        "forged.example",
        "Test Intermediate CA",
        &leaf_kp,
        &TestSigner::new_p256(), // wrong issuer key!
        6,
        "20240101000000Z",
        "20350101000000Z",
    );

    let roots_pem = dir.path("roots.pem");
    std::fs::write(&roots_pem, der_to_pem(&root_der)).unwrap();

    let validator = ChainValidator::build(
        Some(roots_pem.to_str().unwrap()),
        &[inter_der.clone(), sub_inter_der.clone()],
    )
    .unwrap();
    let now_ts = 1_760_000_000; // Oct 2025 (within 2024..2035)
    let empty_blocklist = Blocklist::default();

    // Valid chain reaches trust store cleanly.
    let ok_eval = validator.evaluate(&leaf_der, &empty_blocklist, now_ts);
    assert_eq!(ok_eval.chain_status, "chained_to_trust_store");
    assert_eq!(ok_eval.chain_depth, Some(2));
    assert!(ok_eval.findings.is_empty());

    // pathLenConstraint=0 violated by sub_inter_der!
    let sub_eval = validator.evaluate(&sub_inter_der, &empty_blocklist, now_ts);
    assert_eq!(sub_eval.chain_status, "broken_chain");
    assert!(sub_eval
        .findings
        .iter()
        .any(|f| f.code == "chain_constraint_violation"));
    let pathlen_eval = validator.evaluate(&leaf_under_sub, &empty_blocklist, now_ts);
    assert_eq!(pathlen_eval.chain_status, "broken_chain");
    assert!(pathlen_eval
        .findings
        .iter()
        .any(|f| f.code == "chain_constraint_violation"));

    // Forged signature caught!
    let forged_eval = validator.evaluate(&forged_leaf, &empty_blocklist, now_ts);
    assert_eq!(forged_eval.chain_status, "broken_chain");
    assert!(forged_eval
        .findings
        .iter()
        .any(|f| f.code == "invalid_chain_signature"));

    // Distrust precedence (CVE-2026-111943): blocking intermediate SPKI invalidates leaf despite trusted root.
    let mut blocked_inter = Blocklist::default();
    blocked_inter
        .spki_sha256
        .insert(hex::encode(Sha256::digest(inter_kp.spki())));
    let blocked_eval = validator.evaluate(&leaf_der, &blocked_inter, now_ts);
    assert_eq!(blocked_eval.chain_status, "broken_chain");
    assert!(blocked_eval
        .findings
        .iter()
        .any(|f| f.code == "blocked_chain_ancestor"));
}


#[test]
fn chain_enforcement_covers_name_constraints_eku_scoping_and_critical_extensions() {
    let root_kp = TestSigner::new_p384();
    let inter_kp = TestSigner::new_p256();
    let leaf_kp = TestSigner::new_p256();

    // Permitted DNS subtree = "corp.example" under [0] EXPLICIT GeneralSubtrees (each wrapped in SEQUENCE)
    let subtree = der_seq(&[der_tlv(0x82, b"corp.example")]);
    let permitted = der_tlv(0xa0, &subtree);
    let nc_ext = ext_raw(&[2, 5, 29, 30], true, &der_seq(&[permitted]));

    let root_der = make_root_ca("Permitted Root", &root_kp, 1, Some(1));
    // Intermediate CA with NameConstraints permitted=corp.example and EKU restricted to emailProtection (1.3.6.1.5.5.7.3.4)
    let inter_der = build_signed_cert(
        &CertSpec {
            serial: 2,
            subject_cn: "Constrained Inter",
            issuer_cn: "Permitted Root",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: inter_kp.spki(),
            extensions: vec![
                ext_basic_constraints(true, Some(0), true),
                ext_key_usage(1 << 5, true),
                ext_ski(&inter_kp.key_id()),
                ext_aki(&root_kp.key_id()),
                ext_eku(&[&[1, 3, 6, 1, 5, 5, 7, 3, 4]]), // emailProtection only
                nc_ext,
            ],
        },
        &root_kp,
    );

    // Violating leaf: DNS SAN = "evil.other.com" (violates permitted corp.example),
    // EKU = serverAuth (violates emailProtection intermediate), AND unknown critical OID 1.2.3.4.99.
    let bad_leaf_der = build_signed_cert(
        &CertSpec {
            serial: 3,
            subject_cn: "evil.other.com",
            issuer_cn: "Constrained Inter",
            not_before: "20240101000000Z",
            not_after: "20270101000000Z",
            spki: leaf_kp.spki(),
            extensions: vec![
                ext_basic_constraints(false, None, true),
                ext_key_usage(1 << 0, true),
                ext_san_dns(&["evil.other.com"]),
                ext_eku(&[&[1, 3, 6, 1, 5, 5, 7, 3, 1]]), // serverAuth
                ext_aki(&inter_kp.key_id()),
                ext_raw(&[1, 2, 3, 4, 99], true, &[0x05, 0x00]), // unknown critical extension
            ],
        },
        &inter_kp,
    );

    let bundle_pem = format!(
        "{}\n{}\n",
        der_to_pem(&inter_der),
        der_to_pem(&bad_leaf_der)
    );
    let trust_pem = der_to_pem(&root_der);
    let report = cert_check::engine::evaluate_in_memory_bundle(
        bundle_pem.as_bytes(),
        Some(trust_pem.as_bytes()),
        &Blocklist::default(),
        &cert_check::engine::InMemoryScanOptions {
            now_unix: 1_760_000_000, // 2025-10
            allow_revocation_unknown: true,
            policy_presets: vec!["tls-baseline-2026".into(), "firmware-workload".into()],
            ..Default::default()
        },
    )
    .unwrap();

    let codes: Vec<String> = report.finding_summary.into_iter().map(|f| f.code).collect();
    assert!(codes.contains(&"name_constraint_violation".to_string()), "got {codes:?}");
    assert!(codes.contains(&"chain_eku_mismatch".to_string()), "got {codes:?}");
    assert!(
        codes.contains(&"unrecognized_critical_extension".to_string()),
        "got {codes:?}"
    );
}

