//! Comprehensive unit and end-to-end integration tests for `cert-check`.

mod common;

use cert_check::{
    aws::{
        is_loopback_endpoint, parse_acm_certificate_arns, parse_acm_certificate_payload,
        parse_acmpca_arns, parse_acmpca_certificate_payload, parse_elbv2_bundle_location,
        parse_elbv2_trust_stores, parse_iam_server_certificate_names,
        parse_iam_server_certificate_payload, parse_rolesanywhere_anchors, setup_guide_text,
        validate_passwordless_auth, AwsScanOptions, AwsService,
    },
    bundle::{load_source, load_source_with_cache, parse_bytes, DownloadCacheConfig},
    chain::{Blocklist, ChainValidator},
    crypto_audit::{audit_certificate_key, audit_inventory_anomalies, scalar_mult_base_uncompressed},
    db::Database,
    model::CertificateInput,
    scanner::{render_report, scan_pending, validate_external_url, ScanConfig},
    x509::{extract_certificate_facts, unsigned_int_bit_len},
};
use common::{
    build_signed_cert, der_alg_id, der_int_u64, der_name_cn, der_null, der_octet_string, der_oid,
    der_seq, der_tlv, der_to_pem, ext_aki, ext_basic_constraints, ext_eku, ext_key_usage, ext_raw,
    ext_san_dns, ext_ski, make_weak_p256_signer, make_weak_p384_signer, spki_ec, spki_ed25519,
    spki_rsa, CertSpec, TestSigner,
};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cert-check-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn default_scan_config() -> ScanConfig {
    ScanConfig {
        trust_store: None,
        blocklist: None,
        allow_revocation_unknown: true,
        fetch_external: false,
        min_rsa_bits: 2048,
        lua_check: None,
        rescan: false,
        batch_size: 64,
        checkpoint_report: None,
        checkpoint_format: "json".into(),
        checkpoint_every: 0,
        quiet: true,
        ..Default::default()
    }
}

fn make_root_ca(cn: &str, signer: &TestSigner, serial: u64, path_len: Option<u32>) -> Vec<u8> {
    build_signed_cert(
        &CertSpec {
            serial,
            subject_cn: cn,
            issuer_cn: cn,
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: signer.spki(),
            extensions: vec![
                ext_basic_constraints(true, path_len, true),
                ext_key_usage((1 << 5) | (1 << 6), true), // keyCertSign | cRLSign
                ext_ski(&signer.key_id()),
            ],
        },
        signer,
    )
}

fn make_leaf(
    cn: &str,
    issuer_cn: &str,
    subject_signer: &TestSigner,
    issuer_signer: &TestSigner,
    serial: u64,
    not_before: &str,
    not_after: &str,
) -> Vec<u8> {
    build_signed_cert(
        &CertSpec {
            serial,
            subject_cn: cn,
            issuer_cn,
            not_before,
            not_after,
            spki: subject_signer.spki(),
            extensions: vec![
                ext_basic_constraints(false, None, true),
                ext_key_usage(1 << 0, true), // digitalSignature
                ext_eku(&[&[1, 3, 6, 1, 5, 5, 7, 3, 1], &[1, 3, 6, 1, 5, 5, 7, 3, 3]]),
                ext_san_dns(&[cn]),
                ext_ski(&subject_signer.key_id()),
                ext_aki(&issuer_signer.key_id()),
            ],
        },
        issuer_signer,
    )
}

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
fn lua_sandbox_blocks_escapes_bytecode_oom_infinite_loop_and_maps_none_to_nil() {
    let dir = TempDir::new("lua");
    let root_p384 = make_root_ca("RDS-style P384", &TestSigner::new_p384(), 1, None);
    let leaf_p256 = make_leaf(
        "leaf.example",
        "RDS-style P384",
        &TestSigner::new_p256(),
        &TestSigner::new_p384(),
        2,
        "20240101000000Z",
        "20350101000000Z",
    );

    // 1. Existing `checks/deep-posture.lua` must yield 0 findings on valid P-384 CA (no false positive on rsa_exponent=nil or 384<2048!).
    let db = Database::open(&dir.path("lua_ok.sqlite")).unwrap();
    db.import_certificates(
        "test",
        "unit",
        &[CertificateInput {
            label: "p384-root".into(),
            der: root_p384.clone(),
        }],
    )
    .unwrap();
    let mut cfg = default_scan_config();
    cfg.lua_check = Some(Path::new("checks/deep-posture.lua").to_path_buf());
    let summary = scan_pending(&db, &cfg).unwrap();
    assert_eq!(summary.findings, 0, "valid P-384 root must have 0 findings");

    // 2. Test sandbox escapes, infinite loop, memory bomb, and bytecode rejection.
    let hostile_scripts = [
        ("os_exec", "function check(cert) return {{severity='low', code='x', message=os.execute('id'), remediation='x'}} end"),
        ("io_open", "function check(cert) local f = io.open('/etc/passwd','r'); return {} end"),
        ("dofile", "function check(cert) dofile('/etc/passwd'); return {} end"),
        ("load", "function check(cert) local f = load('return 1'); return {{severity='low', code='x', message=tostring(f()), remediation='x'}} end"),
        ("infinite_loop", "function check(cert) while true do end end"),
        ("memory_bomb", "function check(cert) local s='aaaaaaaaaa'; for i=1,30 do s=s..s end; return {} end"),
        ("bad_severity", "function check(cert) return {{severity='bogus', code='x', message='m', remediation='r'}} end"),
    ];

    for (name, script) in hostile_scripts {
        let lua_path = dir.path(&format!("{name}.lua"));
        std::fs::write(&lua_path, script).unwrap();
        let test_db = Database::open(&dir.path(&format!("{name}.sqlite"))).unwrap();
        test_db
            .import_certificates(
                "test",
                "unit",
                &[CertificateInput {
                    label: "leaf".into(),
                    der: leaf_p256.clone(),
                }],
            )
            .unwrap();
        let mut hostile_cfg = default_scan_config();
        hostile_cfg.lua_check = Some(lua_path);
        let res = scan_pending(&test_db, &hostile_cfg).unwrap();
        assert!(res.errors >= 1, "expected error count >= 1 for {name}");
        let rep = test_db.report().unwrap();
        assert!(
            rep.certificates[0]
                .findings
                .iter()
                .any(|f| f.code == "custom_check_error"),
            "hostile script '{name}' must produce custom_check_error"
        );
    }

    // Bytecode injection (\x1bLua) rejected cleanly
    let bytecode_path = dir.path("bytecode.lua");
    std::fs::write(&bytecode_path, b"\x1bLua\x54\x00function check(cert) end").unwrap();
    let bc_db = Database::open(&dir.path("bc.sqlite")).unwrap();
    bc_db
        .import_certificates(
            "test",
            "unit",
            &[CertificateInput {
                label: "leaf".into(),
                der: leaf_p256,
            }],
        )
        .unwrap();
    let mut bc_cfg = default_scan_config();
    bc_cfg.lua_check = Some(bytecode_path);
    let bc_res = scan_pending(&bc_db, &bc_cfg).unwrap();
    assert_eq!(bc_res.errors, 1);
}

#[test]
fn ssrf_external_url_validator_blocks_http_localhost_and_private_ips() {
    for bad in [
        "http://crl.example.com/ca.crl",
        "https://localhost/ca.crl",
        "https://sub.localhost/ca.crl",
        "https://127.0.0.1/ca.crl",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/ca.crl",
        "https://172.16.5.4/ca.crl",
        "https://192.168.1.1/ca.crl",
        "https://[::1]/ca.crl",
        "https://[fe80::1]/ca.crl",
    ] {
        let u = reqwest::Url::parse(bad).unwrap();
        assert!(validate_external_url(&u).is_err(), "expected {bad} to be rejected");
    }
    let ok = reqwest::Url::parse("https://crl.example.com/ca.crl").unwrap();
    assert!(validate_external_url(&ok).is_ok());
}

#[test]
fn resumable_batches_rescan_metrics_html_xss_and_cli_fail_on() {
    let dir = TempDir::new("cli");
    let kp = TestSigner::new_p384();
    let root = make_root_ca("XSS <script>alert(1)</script> CA", &kp, 1, None);
    let expired = make_leaf(
        "expired.example",
        "Other",
        &TestSigner::new_p256(),
        &kp,
        2,
        "20200101000000Z",
        "20210101000000Z",
    );
    let cert3 = make_root_ca("Clean CA", &TestSigner::new_p256(), 3, None);

    let pem_path = dir.path("bundle.pem");
    std::fs::write(
        &pem_path,
        format!("{}{}{}", der_to_pem(&root), der_to_pem(&expired), der_to_pem(&cert3)),
    )
    .unwrap();

    let db_path = dir.path("cli.sqlite");
    let bin = env!("CARGO_BIN_EXE_cert-check");

    // Ingest via CLI
    let out = Command::new(bin)
        .args(["--db", db_path.to_str().unwrap(), "ingest", pem_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());

    // Scan with small batch_size=2 and --fail-on critical -> should exit non-zero because of expired cert
    let scan_out = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "scan",
            "--allow-revocation-unknown",
            "--batch-size",
            "2",
            "--fail-on",
            "critical",
        ])
        .output()
        .unwrap();
    assert!(!scan_out.status.success());

    // Status shows 3 scanned, 0 pending, 1 run with telemetry
    let status_out = Command::new(bin)
        .args(["--db", db_path.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["imported"], 3);
    assert_eq!(status_json["scanned"], 3);
    assert_eq!(status_json["pending"], 0);
    assert_eq!(status_json["total_runs"], 1);

    // Rescan with --lua-check checks/ca-owner.lua and --checkpoint-report re-evaluates cleanly
    let cp_path = dir.path("checkpoint.json");
    let rescan_out = Command::new(bin)
        .args([
            "--db",
            db_path.to_str().unwrap(),
            "scan",
            "--rescan",
            "--allow-revocation-unknown",
            "--batch-size",
            "1",
            "--checkpoint-report",
            cp_path.to_str().unwrap(),
            "--lua-check",
            "checks/ca-owner.lua",
        ])
        .output()
        .unwrap();
    assert!(rescan_out.status.success());
    assert!(cp_path.is_file(), "checkpoint report must be written during scan");
    let cp_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cp_path).unwrap()).unwrap();
    assert_eq!(cp_json["is_partial"], false);
    assert_eq!(cp_json["completion_percent"], 100.0);

    // Metrics report format succeeds and populates expiry/chain/key metrics
    let db = Database::open(&db_path).unwrap();
    let metrics_json: serde_json::Value =
        serde_json::from_str(&render_report(&db, "metrics").unwrap()).unwrap();
    assert_eq!(metrics_json["metrics"]["expiry"]["expired"], 1);
    assert_eq!(metrics_json["metrics"]["certificates"]["ca_count"], 2);
    assert_eq!(metrics_json["status"]["total_runs"], 2);

    // HTML output escapes `<script>` in Subject DN and includes Copy Markdown UI controls
    let html = render_report(&db, "html").unwrap();
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("Copy report as Markdown"));
    assert!(html.contains("copyMarkdownReport"));
    assert!(html.contains("id=\"report-markdown\""));
    assert!(html.contains("id=\"md-dialog-rendered\""));
    assert!(html.contains("renderMarkdownHtml"));
    assert!(html.contains("escapeHtmlStr"));
    assert!(html.contains("View Raw Markdown"));

    let md = render_report(&db, "markdown").unwrap();
    assert!(md.contains("# Certificate & Trust-Store Security Report"));
    assert!(md.contains("## 2. Executive Finding Summary"));
    assert!(md.contains("expired"));

    // CA with KeyUsage lacking keyCertSign produces `missing_constraints`
    let ca_no_sign_cert = build_signed_cert(
        &CertSpec {
            serial: 99,
            subject_cn: "ca-no-sign",
            issuer_cn: "ca-no-sign",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: TestSigner::new_p256().spki(),
            extensions: vec![
                ext_basic_constraints(true, None, true),
                ext_key_usage(1 << 0, true), // digitalSignature only (missing keyCertSign!)
            ],
        },
        &TestSigner::new_p256(),
    );
    let bc_db = Database::open(&dir.path("badbc.sqlite")).unwrap();
    bc_db
        .import_certificates(
            "t",
            "t",
            &[CertificateInput {
                label: "ca-no-sign".into(),
                der: ca_no_sign_cert,
            }],
        )
        .unwrap();
    scan_pending(&bc_db, &default_scan_config()).unwrap();
    assert!(bc_db
        .report()
        .unwrap()
        .finding_summary
        .iter()
        .any(|f| f.code == "missing_constraints"));

    // Malformed BasicConstraints extension is flagged as `missing_constraints`.
    let bad_bc_cert = build_signed_cert(
        &CertSpec {
            serial: 100,
            subject_cn: "badbc",
            issuer_cn: "badbc",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: TestSigner::new_p256().spki(),
            extensions: vec![ext_raw(&[2, 5, 29, 19], true, b"\xff\xff")],
        },
        &TestSigner::new_p256(),
    );
    let bc_db2 = Database::open(&dir.path("badbc2.sqlite")).unwrap();
    bc_db2
        .import_certificates(
            "t",
            "t",
            &[CertificateInput {
                label: "b".into(),
                der: bad_bc_cert,
            }],
        )
        .unwrap();
    scan_pending(&bc_db2, &default_scan_config()).unwrap();
    assert!(bc_db2
        .report()
        .unwrap()
        .finding_summary
        .iter()
        .any(|f| f.code == "missing_constraints"));
}

#[test]
fn url_download_cache_reuses_fresh_copy_and_redownloads_after_one_day() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    let dir = TempDir::new("url-cache");
    let cache_dir = dir.path("cache");
    let cert_v1 = der_to_pem(&make_root_ca("Cached Root V1", &TestSigner::new_p256(), 1, None));
    let cert_v2 = der_to_pem(&make_root_ca("Cached Root V2", &TestSigner::new_p256(), 2, None));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hit_count = Arc::new(AtomicU64::new(0));
    let hits_clone = Arc::clone(&hit_count);

    let handle = std::thread::spawn(move || {
        // Expect exactly 2 HTTP fetches: initial miss + stale (>= 1 day) re-download.
        for expected_idx in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf);
            hits_clone.fetch_add(1, Ordering::SeqCst);
            let body = if expected_idx == 0 { &cert_v1 } else { &cert_v2 };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let url = format!("http://{addr}/bundle.pem");
    let cfg = DownloadCacheConfig {
        cache_dir: Some(cache_dir.clone()),
        ttl: Duration::from_secs(24 * 60 * 60),
        force_refresh: false,
    };

    // 1. Initial fetch downloads v1 and populates the cache.
    let first = load_source_with_cache(&url, &cfg).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);

    // 2. Second fetch within 24h reuses cache (no HTTP request).
    let second = load_source_with_cache(&url, &cfg).unwrap();
    assert_eq!(second[0].der, first[0].der);
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);

    // 3. Age the cached file to 1 day + 1 second; next fetch must re-download v2.
    let cache_entry = std::fs::read_dir(&cache_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("bundle"))
        .unwrap();
    let stale_time = SystemTime::now() - Duration::from_secs(24 * 60 * 60 + 1);
    let file = std::fs::OpenOptions::new().write(true).open(&cache_entry).unwrap();
    file.set_modified(stale_time).unwrap();

    let third = load_source_with_cache(&url, &cfg).unwrap();
    assert_eq!(third.len(), 1);
    assert_ne!(third[0].der, first[0].der);
    assert_eq!(hit_count.load(Ordering::SeqCst), 2);

    handle.join().unwrap();
}

#[test]
fn new_lua_policies_detect_tls_baseline_2026_and_ca_hygiene_violations() {
    let dir = TempDir::new("lua-policies");
    let root_kp = TestSigner::new_p384();

    // 1. Leaf violating > 398d lifetime, short serial (1 byte), CA keyUsage, multi-wildcard SAN, anyEKU.
    let bad_leaf = build_signed_cert(
        &CertSpec {
            serial: 7, // < 8 octets -> low_serial_entropy
            subject_cn: "bad-leaf.example",
            issuer_cn: "Test Root",
            not_before: "20240101000000Z",
            not_after: "20270101000000Z", // ~1096 days > 398d
            spki: TestSigner::new_p256().spki(),
            extensions: vec![
                ext_basic_constraints(false, None, true),
                ext_key_usage(1 << 5, true), // keyCertSign on leaf -> leaf_with_ca_key_usage
                ext_eku(&[&[2, 5, 29, 37, 0]]), // anyExtendedKeyUsage -> leaf_any_eku
                ext_san_dns(&["*.*.bad-leaf.example"]), // multi-wildcard -> malformed_or_broad_wildcard_san
            ],
        },
        &root_kp,
    );

    let tls_db = Database::open(&dir.path("tls2026.sqlite")).unwrap();
    tls_db
        .import_certificates(
            "t",
            "t",
            &[CertificateInput {
                label: "bad-leaf".into(),
                der: bad_leaf,
            }],
        )
        .unwrap();
    let mut cfg = default_scan_config();
    cfg.lua_check = Some(Path::new("checks/tls-baseline-2026.lua").to_path_buf());
    scan_pending(&tls_db, &cfg).unwrap();
    let tls_codes: Vec<String> = tls_db
        .report()
        .unwrap()
        .finding_summary
        .into_iter()
        .map(|f| f.code)
        .collect();
    for expected in [
        "tls_lifetime_exceeds_398d",
        "low_serial_entropy",
        "leaf_with_ca_key_usage",
        "malformed_or_broad_wildcard_san",
        "leaf_any_eku",
    ] {
        assert!(
            tls_codes.iter().any(|c| c == expected),
            "expected {expected} from checks/tls-baseline-2026.lua, got {tls_codes:?}"
        );
    }

    // 2. Intermediate CA with non-critical BasicConstraints, no pathLen/NameConstraints, and dual EKU.
    let bad_inter = build_signed_cert(
        &CertSpec {
            serial: 0x0102030405060708,
            subject_cn: "Unconstrained Multi-EKU Inter",
            issuer_cn: "Test Root",
            not_before: "20240101000000Z",
            not_after: "20300101000000Z",
            spki: TestSigner::new_p256().spki(),
            extensions: vec![
                ext_basic_constraints(true, None, false), // critical=false!
                ext_key_usage(1 << 5, true),
                ext_eku(&[&[1, 3, 6, 1, 5, 5, 7, 3, 1], &[1, 3, 6, 1, 5, 5, 7, 3, 3]]),
            ],
        },
        &root_kp,
    );
    let ca_db = Database::open(&dir.path("cahyg.sqlite")).unwrap();
    ca_db
        .import_certificates(
            "t",
            "t",
            &[CertificateInput {
                label: "bad-inter".into(),
                der: bad_inter,
            }],
        )
        .unwrap();
    cfg.lua_check = Some(Path::new("checks/ca-hygiene.lua").to_path_buf());
    scan_pending(&ca_db, &cfg).unwrap();
    let ca_codes: Vec<String> = ca_db
        .report()
        .unwrap()
        .finding_summary
        .into_iter()
        .map(|f| f.code)
        .collect();
    for expected in [
        "ca_basic_constraints_not_critical",
        "unconstrained_intermediate_ca",
        "ca_multipurpose_eku",
    ] {
        assert!(
            ca_codes.iter().any(|c| c == expected),
            "expected {expected} from checks/ca-hygiene.lua, got {ca_codes:?}"
        );
    }

    // checks/pqc-nsa-advisory.lua marks classical RSA/ECDSA certs as HIGH and accepts ML-DSA-87 OIDs.
    let pqc_db = Database::open(&dir.path("pqc.sqlite")).unwrap();
    let pqc_classical_kp = TestSigner::new_p256();
    let pqc_classical_ca = make_root_ca("Classical P256 CA", &pqc_classical_kp, 351, None);
    let mldsa87_alg = der_alg_id(&[2, 16, 840, 1, 101, 3, 4, 3, 19], None);
    let mldsa87_spki = der_seq(&[mldsa87_alg.clone(), common::der_bit_string(&[0x01; 64])]);
    let validity = der_seq(&[
        common::der_generalized_time("20260101000000Z"),
        common::der_generalized_time("20350101000000Z"),
    ]);
    let mldsa_tbs = der_seq(&[
        common::der_tlv(0xa0, &[0x02, 0x01, 0x02]),
        common::der_int_u64(352),
        mldsa87_alg.clone(),
        common::der_name_cn("CNSA2 ML-DSA-87 CA"),
        validity,
        common::der_name_cn("CNSA2 ML-DSA-87 CA"),
        mldsa87_spki,
    ]);
    let mldsa87_cert = der_seq(&[mldsa_tbs, mldsa87_alg, common::der_bit_string(&[0x02; 64])]);
    pqc_db
        .import_certificates(
            "pqc-test",
            "test",
            &[
                CertificateInput {
                    label: "classical-p256".into(),
                    der: pqc_classical_ca,
                },
                CertificateInput {
                    label: "cnsa2-mldsa87".into(),
                    der: mldsa87_cert,
                },
            ],
        )
        .unwrap();
    cfg.lua_check = Some(Path::new("checks/pqc-nsa-advisory.lua").to_path_buf());
    scan_pending(&pqc_db, &cfg).unwrap();
    let pqc_rep = pqc_db.report().unwrap();
    let pqc_finding = pqc_rep
        .finding_summary
        .iter()
        .find(|f| f.code == "non_pqc_classical_cryptography")
        .expect("expected non_pqc_classical_cryptography finding");
    assert_eq!(pqc_finding.severity, "high");
    assert_eq!(pqc_finding.affected_certificate_count, 1);
    let mldsa_report_entry = pqc_rep
        .certificates
        .iter()
        .find(|c| c.subject == "CN=CNSA2 ML-DSA-87 CA")
        .unwrap();
    assert!(
        !mldsa_report_entry
            .findings
            .iter()
            .any(|f| f.code == "non_pqc_classical_cryptography"),
        "pure ML-DSA-87 certificate must pass PQC check cleanly"
    );

    // Incremental cross-inventory anomaly: cert2 shares SPKI with already-scanned cert1 -> both get flagged.
    let shared_kp = TestSigner::new_p256();
    let inc_c1 = make_root_ca("Inc CA One", &shared_kp, 301, None);
    let inc_c2 = make_root_ca("Inc CA Two", &shared_kp, 302, None);
    let inc_db = Database::open(&dir.path("inc.sqlite")).unwrap();
    inc_db
        .import_certificates("i1", "test", &[CertificateInput { label: "c1".into(), der: inc_c1 }])
        .unwrap();
    scan_pending(&inc_db, &default_scan_config()).unwrap();
    assert_eq!(inc_db.status().unwrap().findings, 0);
    inc_db
        .import_certificates("i2", "test", &[CertificateInput { label: "c2".into(), der: inc_c2 }])
        .unwrap();
    scan_pending(&inc_db, &default_scan_config()).unwrap();
    let inc_rep = inc_db.report().unwrap();
    assert_eq!(inc_rep.certificates.len(), 2);
    assert!(inc_rep.certificates[0]
        .findings
        .iter()
        .any(|f| f.code == "duplicate_key_across_subjects"));
    assert!(inc_rep.certificates[1]
        .findings
        .iter()
        .any(|f| f.code == "duplicate_key_across_subjects"));

    // Invalid checkpoint format fails fast before scanning.
    let mut bad_cp_cfg = default_scan_config();
    bad_cp_cfg.checkpoint_report = Some(dir.path("bad.out"));
    bad_cp_cfg.checkpoint_format = "yaml".into();
    assert!(scan_pending(&inc_db, &bad_cp_cfg).is_err());
}

#[cfg(unix)]
fn write_executable_script(path: &Path, script: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, script).unwrap();
    let mut perms = std::fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(path, perms).unwrap();
}

#[test]
fn aws_parsers_and_validation_work_without_static_keys() {
    let guide = setup_guide_text();
    assert!(guide.contains("OIDC Web Identity Federation"));
    assert!(guide.contains("--role-arn"));
    assert!(guide.contains("--web-identity-token-file"));
    assert!(guide.contains("aws login"));
    assert!(guide.contains("policies/aws-trust-scan-iam-policy.json"));
    assert!(!guide.contains("--access-key"));
    assert!(!guide.contains("--secret-key"));

    let kp = TestSigner::new_p256();
    let ca_der = make_root_ca("AWS Mock Trust Root", &kp, 401, None);
    let ca_pem = der_to_pem(&ca_der);
    let leaf_der = make_leaf(
        "api.aws.example.com",
        "AWS Mock Trust Root",
        &kp,
        &kp,
        402,
        "20240101000000Z",
        "20350101000000Z",
    );
    let leaf_pem = der_to_pem(&leaf_der);

    let stores = parse_elbv2_trust_stores(
        r#"{"TrustStores":[{"Name":"prod-mtls","TrustStoreArn":"arn:aws:elasticloadbalancing:us-east-1:111122223333:truststore/prod-mtls/abc"}]}"#,
    )
    .unwrap();
    assert_eq!(stores.len(), 1);
    assert_eq!(stores[0].name, "prod-mtls");

    let bundle_loc =
        parse_elbv2_bundle_location(r#"{"Location":"https://example.s3.amazonaws.com/bundle.pem"}"#)
            .unwrap();
    assert_eq!(bundle_loc, "https://example.s3.amazonaws.com/bundle.pem");

    let ra_json = serde_json::json!({
        "trustAnchors": [
            {
                "trustAnchorArn": "arn:aws:rolesanywhere:us-east-1:111122223333:trust-anchor/ta-1",
                "name": "corp-bundle",
                "source": {
                    "sourceType": "CERTIFICATE_BUNDLE",
                    "sourceData": { "x509CertificateData": ca_pem }
                }
            },
            {
                "trustAnchorArn": "arn:aws:rolesanywhere:us-east-1:111122223333:trust-anchor/ta-2",
                "name": "pca-ref-only",
                "source": {
                    "sourceType": "AWS_ACM_PCA",
                    "sourceData": { "acmPcaArn": "arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/123" }
                }
            }
        ]
    });
    let (anchor_count, ra_certs) =
        parse_rolesanywhere_anchors(&ra_json.to_string(), "111122223333", "us-east-1").unwrap();
    assert_eq!(anchor_count, 2);
    assert_eq!(ra_certs.len(), 1);
    assert_eq!(ra_certs[0].der, ca_der);

    let acm_arns = parse_acm_certificate_arns(
        r#"{"CertificateSummaryList":[{"CertificateArn":"arn:aws:acm:us-east-1:111122223333:certificate/c1"}]}"#,
    )
    .unwrap();
    assert_eq!(acm_arns.len(), 1);
    let acm_payload = serde_json::json!({
        "Certificate": leaf_pem,
        "CertificateChain": ca_pem
    });
    let acm_certs = parse_acm_certificate_payload(
        &acm_payload.to_string(),
        &acm_arns[0],
        "111122223333",
        "us-east-1",
    )
    .unwrap();
    assert_eq!(acm_certs.len(), 2);

    let pca_arns = parse_acmpca_arns(
        r#"{"CertificateAuthorities":[{"Arn":"arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/ca1"}]}"#,
    )
    .unwrap();
    assert_eq!(pca_arns.len(), 1);
    let pca_certs = parse_acmpca_certificate_payload(
        &serde_json::json!({"Certificate": ca_pem}).to_string(),
        &pca_arns[0],
        "111122223333",
        "us-east-1",
    )
    .unwrap();
    assert_eq!(pca_certs.len(), 1);

    let iam_names = parse_iam_server_certificate_names(
        r#"{"ServerCertificateMetadataList":[{"ServerCertificateName":"edge-cert"}]}"#,
    )
    .unwrap();
    assert_eq!(iam_names, vec!["edge-cert"]);
    let iam_certs = parse_iam_server_certificate_payload(
        &serde_json::json!({"ServerCertificate":{"CertificateBody": leaf_pem}}).to_string(),
        "edge-cert",
        "111122223333",
    )
    .unwrap();
    assert_eq!(iam_certs.len(), 1);

    // Negative OIDC validation checks
    let dir = TempDir::new("aws-oidc-val");
    let token_path = dir.path("oidc.jwt");
    std::fs::write(&token_path, "header.payload.sig").unwrap();

    let bad_missing_token = AwsScanOptions {
        profile: None,
        region: Some("us-east-1".into()),
        role_arn: Some("arn:aws:iam::111122223333:role/CertCheckTrustAuditRole".into()),
        web_identity_token_file: None,
        services: AwsService::defaults(),
        ..Default::default()
    };
    assert!(validate_passwordless_auth(&bad_missing_token).is_err());

    let bad_missing_role = AwsScanOptions {
        profile: None,
        region: Some("us-east-1".into()),
        role_arn: None,
        web_identity_token_file: Some(token_path.clone()),
        services: AwsService::defaults(),
        ..Default::default()
    };
    assert!(validate_passwordless_auth(&bad_missing_role).is_err());

    let bad_role_arn = AwsScanOptions {
        profile: None,
        region: Some("us-east-1".into()),
        role_arn: Some("not-an-arn".into()),
        web_identity_token_file: Some(token_path.clone()),
        services: AwsService::defaults(),
        ..Default::default()
    };
    assert!(validate_passwordless_auth(&bad_role_arn).is_err());

    let valid_oidc = AwsScanOptions {
        profile: None,
        region: Some("us-east-1".into()),
        role_arn: Some("arn:aws:iam::111122223333:role/CertCheckTrustAuditRole".into()),
        web_identity_token_file: Some(token_path),
        services: AwsService::defaults(),
        ..Default::default()
    };
    assert!(validate_passwordless_auth(&valid_oidc).is_ok());

    // Emulator loopback validation & non-loopback refusal
    assert!(is_loopback_endpoint("https://127.0.0.1:9297"));
    assert!(is_loopback_endpoint("http://localhost:4566"));
    assert!(is_loopback_endpoint("https://[::1]:9297"));
    assert!(!is_loopback_endpoint("https://127.0.0.1.attacker.example:9297"));
    assert!(!is_loopback_endpoint("https://sts.us-east-1.amazonaws.com"));

    let valid_emulator = AwsScanOptions {
        emulator: true,
        region: Some("us-east-1".into()),
        ..Default::default()
    };
    assert!(validate_passwordless_auth(&valid_emulator).is_ok());

    let bad_remote_emulator = AwsScanOptions {
        emulator: true,
        endpoint_url: Some("https://169.254.169.254:9297".into()),
        ..Default::default()
    };
    assert!(validate_passwordless_auth(&bad_remote_emulator).is_err());
}

#[cfg(unix)]
#[test]
fn aws_scan_cli_e2e_positive_isolation_and_negative_cases() {
    let dir = TempDir::new("aws-cli-e2e");
    let bin = env!("CARGO_BIN_EXE_cert-check");
    let mock_bin_dir = dir.path("bin");
    std::fs::create_dir_all(&mock_bin_dir).unwrap();

    // Generate deterministic AWS test certificates (1 trusted RolesAnywhere root CA + 1 weak RSA-1024 ACM leaf).
    let root_kp = TestSigner::new_p256();
    let root_der = make_root_ca("AWS RolesAnywhere Root CA", &root_kp, 501, None);
    let root_pem = der_to_pem(&root_der);

    let mut weak_rsa_mod = vec![0x33u8; 128];
    weak_rsa_mod[0] = 0x80;
    weak_rsa_mod[127] = 0x01;
    let weak_rsa_der = build_signed_cert(
        &CertSpec {
            subject_cn: "legacy-aws.example.com",
            issuer_cn: "AWS RolesAnywhere Root CA",
            serial: 502,
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: spki_rsa(&weak_rsa_mod, 65537),
            extensions: vec![
                ext_basic_constraints(false, None, true),
                ext_san_dns(&["legacy-aws.example.com"]),
            ],
        },
        &root_kp,
    );
    let weak_rsa_pem = der_to_pem(&weak_rsa_der);

    let ra_json_path = dir.path("rolesanywhere.json");
    std::fs::write(
        &ra_json_path,
        serde_json::json!({
            "trustAnchors": [{
                "trustAnchorArn": "arn:aws:rolesanywhere:us-east-1:111122223333:trust-anchor/ta-e2e",
                "name": "e2e-anchor",
                "source": {
                    "sourceType": "CERTIFICATE_BUNDLE",
                    "sourceData": { "x509CertificateData": root_pem }
                }
            }]
        })
        .to_string(),
    )
    .unwrap();

    let acm_json_path = dir.path("acm-get.json");
    std::fs::write(
        &acm_json_path,
        serde_json::json!({
            "Certificate": weak_rsa_pem,
            "CertificateChain": root_pem
        })
        .to_string(),
    )
    .unwrap();

    let token_path = dir.path("oidc-token.jwt");
    std::fs::write(&token_path, "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvIn0.sig").unwrap();

    let marker_file = dir.path("aws-was-called");
    let aws_script = dir.path("bin/aws");
    let script_body = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
touch "{marker}"
if [[ -n "${{MOCK_FAIL_ALL:-}}" ]]; then
  echo "error: mock aws must not be invoked in standard mode" >&2
  exit 99
fi
svc="${{1:-}}"
op="${{2:-}}"
if [[ -n "${{REQUIRE_OIDC_ONLY:-}}" ]]; then
  if [[ -n "${{AWS_ACCESS_KEY_ID:-}}" || -n "${{AWS_SECRET_ACCESS_KEY:-}}" || -n "${{AWS_SESSION_TOKEN:-}}" ]]; then
    echo "error: ambient static AWS keys leaked into OIDC child process" >&2
    exit 98
  fi
  if [[ -z "${{AWS_ROLE_ARN:-}}" || -z "${{AWS_WEB_IDENTITY_TOKEN_FILE:-}}" ]]; then
    echo "error: OIDC env vars missing in child process" >&2
    exit 97
  fi
fi
case "$svc/$op" in
  "sts/get-caller-identity")
    echo '{{"UserId":"AROAEXAMPLE:oidc-session","Account":"111122223333","Arn":"arn:aws:sts::111122223333:assumed-role/CertCheckTrustAuditRole/oidc-session"}}'
    ;;
  "rolesanywhere/list-trust-anchors")
    if [[ "${{MOCK_DENY_ALL:-}}" == "1" ]]; then
      echo "An error occurred (AccessDeniedException) when calling the ListTrustAnchors operation: User is not authorized" >&2
      exit 254
    fi
    cat "{ra_json}"
    ;;
  "acm/list-certificates")
    if [[ "${{MOCK_DENY_ALL:-}}" == "1" || "${{MOCK_DENY_ACM:-}}" == "1" ]]; then
      echo "An error occurred (AccessDeniedException) when calling the ListCertificates operation: User is not authorized to perform: acm:ListCertificates" >&2
      exit 254
    fi
    echo '{{"CertificateSummaryList":[{{"CertificateArn":"arn:aws:acm:us-east-1:111122223333:certificate/e2e-weak"}}]}}'
    ;;
  "acm/get-certificate")
    cat "{acm_json}"
    ;;
  "elbv2/describe-trust-stores")
    if [[ "${{MOCK_DENY_ALL:-}}" == "1" ]]; then
      echo "An error occurred (AccessDeniedException) when calling DescribeTrustStores: not authorized" >&2
      exit 254
    fi
    echo '{{"TrustStores":[]}}'
    ;;
  "acm-pca/list-certificate-authorities")
    if [[ "${{MOCK_DENY_ALL:-}}" == "1" ]]; then
      echo "An error occurred (AccessDeniedException) when calling ListCertificateAuthorities: AccessDenied" >&2
      exit 254
    fi
    echo '{{"CertificateAuthorities":[]}}'
    ;;
  "iam/list-server-certificates")
    if [[ "${{MOCK_DENY_ALL:-}}" == "1" ]]; then
      echo "An error occurred (AccessDenied) when calling ListServerCertificates: AccessDenied" >&2
      exit 254
    fi
    echo '{{"ServerCertificateMetadataList":[]}}'
    ;;
  *)
    echo "unexpected aws CLI call: $*" >&2
    exit 2
    ;;
esac
"#,
        marker = marker_file.display(),
        ra_json = ra_json_path.display(),
        acm_json = acm_json_path.display()
    );
    write_executable_script(&aws_script, &script_body);

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", mock_bin_dir.display());

    // 1. Setup guide exits 0 cleanly without calling AWS CLI or creating DB files.
    let no_db = dir.path("should-not-exist.sqlite");
    let setup_out = Command::new(bin)
        .env("PATH", &test_path)
        .env("MOCK_FAIL_ALL", "1")
        .args([
            "--db",
            no_db.to_str().unwrap(),
            "aws-scan",
            "--setup-guide",
        ])
        .output()
        .unwrap();
    assert!(setup_out.status.success(), "setup-guide should succeed");
    assert!(!no_db.exists(), "setup-guide must not create DB files");
    assert!(!marker_file.exists(), "setup-guide must not invoke aws CLI");
    let guide_stdout = String::from_utf8_lossy(&setup_out.stdout);
    assert!(guide_stdout.contains("OIDC Web Identity Federation"));

    // 2. Normal `ingest` + `scan` NEVER invokes AWS CLI even if MOCK_FAIL_ALL=1 is set.
    let local_pem = dir.path("local.pem");
    std::fs::write(&local_pem, &root_pem).unwrap();
    let local_db = dir.path("local.sqlite");
    let ingest_out = Command::new(bin)
        .env("PATH", &test_path)
        .env("MOCK_FAIL_ALL", "1")
        .args([
            "--db",
            local_db.to_str().unwrap(),
            "ingest",
            local_pem.to_str().unwrap(),
            "--source-kind",
            "local-file",
        ])
        .output()
        .unwrap();
    assert!(ingest_out.status.success());
    let scan_out = Command::new(bin)
        .env("PATH", &test_path)
        .env("MOCK_FAIL_ALL", "1")
        .args(["--db", local_db.to_str().unwrap(), "scan"])
        .output()
        .unwrap();
    assert!(scan_out.status.success());
    assert!(
        !marker_file.exists(),
        "standard `ingest`/`scan` must never invoke aws CLI"
    );

    // 3. Negative: static AKIA access key is rejected before calling `aws` CLI.
    let static_key_out = Command::new(bin)
        .env("PATH", &test_path)
        .env("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
        .env("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
        .args(["--db", dir.path("rejected.sqlite").to_str().unwrap(), "aws-scan"])
        .output()
        .unwrap();
    assert!(!static_key_out.status.success());
    let static_stderr = String::from_utf8_lossy(&static_key_out.stderr);
    assert!(static_stderr.contains("refuses static access keys"));
    assert!(static_stderr.contains("OIDC"));
    assert!(
        !marker_file.exists(),
        "static AKIA key must fail closed before invoking aws CLI"
    );

    // 4. Negative: `aws-scan` refuses to mix into an existing DB containing non-AWS certificates.
    let mixed_out = Command::new(bin)
        .env("PATH", &test_path)
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .args(["--db", local_db.to_str().unwrap(), "aws-scan"])
        .output()
        .unwrap();
    assert!(!mixed_out.status.success());
    let mixed_stderr = String::from_utf8_lossy(&mixed_out.stderr);
    assert!(mixed_stderr.contains("refusing to mix AWS account scan with existing non-AWS certificates"));

    // 5. Positive E2E OIDC `aws-scan`: strips ambient static env vars, collects RolesAnywhere + ACM,
    // detects weak RSA-1024 cert in ACM, isolates report strictly to AWS certs, and honors --fail-on high.
    let aws_db = dir.path("aws-e2e.sqlite");
    let aws_report = dir.path("aws-report.json");
    let e2e_out = Command::new(bin)
        .env("PATH", &test_path)
        .env("REQUIRE_OIDC_ONLY", "1")
        .env("AWS_ACCESS_KEY_ID", "AKIA_MUST_BE_STRIPPED")
        .env("AWS_SECRET_ACCESS_KEY", "SECRET_MUST_BE_STRIPPED")
        .args([
            "--db",
            aws_db.to_str().unwrap(),
            "aws-scan",
            "--role-arn",
            "arn:aws:iam::111122223333:role/CertCheckTrustAuditRole",
            "--web-identity-token-file",
            token_path.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--allow-revocation-unknown",
            "--format",
            "json",
            "--output",
            aws_report.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        e2e_out.status.success(),
        "OIDC aws-scan failed: {}",
        String::from_utf8_lossy(&e2e_out.stderr)
    );
    assert!(marker_file.exists(), "aws-scan must invoke aws CLI");

    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&aws_report).unwrap()).unwrap();
    let certs = parsed["certificates"].as_array().unwrap();
    assert_eq!(certs.len(), 2, "expected deduplicated root CA + weak leaf");
    let sources = parsed["sources"].as_array().unwrap();
    assert!(!sources.is_empty());
    let mut seen_kinds = Vec::new();
    for src in sources {
        let sk = src["source_kind"].as_str().unwrap();
        assert!(
            sk.starts_with("aws-"),
            "aws-scan report must contain only AWS sources, got {sk}"
        );
        seen_kinds.push(sk);
    }
    assert!(seen_kinds.contains(&"aws-rolesanywhere"));
    assert!(seen_kinds.contains(&"aws-acm"));
    let summary_codes: Vec<&str> = parsed["finding_summary"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["code"].as_str().unwrap())
        .collect();
    assert!(
        summary_codes.contains(&"weak_rsa_key"),
        "expected weak_rsa_key finding on AWS ACM cert, got {summary_codes:?}"
    );

    // 6. Negative: when ALL AWS services return AccessDeniedException, flag missing IAM permissions and fail closed.
    let denied_out = Command::new(bin)
        .env("PATH", &test_path)
        .env("MOCK_DENY_ALL", "1")
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .args([
            "--db",
            dir.path("denied.sqlite").to_str().unwrap(),
            "aws-scan",
            "--role-arn",
            "arn:aws:iam::111122223333:role/EmptyRole",
            "--web-identity-token-file",
            token_path.to_str().unwrap(),
            "--region",
            "us-east-1",
        ])
        .output()
        .unwrap();
    assert!(!denied_out.status.success());
    let denied_stderr = String::from_utf8_lossy(&denied_out.stderr);
    assert!(denied_stderr.contains("MISSING AWS PERMISSIONS DETECTED"));
    assert!(denied_stderr.contains("elasticloadbalancing:DescribeTrustStores"));
    assert!(denied_stderr.contains("rolesanywhere:ListTrustAnchors"));
    assert!(denied_stderr.contains("policies/aws-trust-scan-iam-policy.json"));

    // 7. Partial permission gap: `rolesanywhere` succeeds while `acm` is denied -> succeeds cleanly
    // without --strict-permissions (flagging missing ACM actions), and fails with --strict-permissions.
    let partial_out = Command::new(bin)
        .env("PATH", &test_path)
        .env("MOCK_DENY_ACM", "1")
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .args([
            "--db",
            dir.path("partial.sqlite").to_str().unwrap(),
            "aws-scan",
            "--role-arn",
            "arn:aws:iam::111122223333:role/PartialRole",
            "--web-identity-token-file",
            token_path.to_str().unwrap(),
            "--services",
            "rolesanywhere,acm",
            "--allow-revocation-unknown",
        ])
        .output()
        .unwrap();
    assert!(
        partial_out.status.success(),
        "partial aws-scan should finish accessible services: {}",
        String::from_utf8_lossy(&partial_out.stderr)
    );
    let partial_stderr = String::from_utf8_lossy(&partial_out.stderr);
    assert!(partial_stderr.contains("MISSING AWS PERMISSIONS DETECTED"));
    assert!(partial_stderr.contains("acm:ListCertificates"));

    let strict_out = Command::new(bin)
        .env("PATH", &test_path)
        .env("MOCK_DENY_ACM", "1")
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .args([
            "--db",
            dir.path("partial-strict.sqlite").to_str().unwrap(),
            "aws-scan",
            "--role-arn",
            "arn:aws:iam::111122223333:role/PartialRole",
            "--web-identity-token-file",
            token_path.to_str().unwrap(),
            "--services",
            "rolesanywhere,acm",
            "--strict-permissions",
        ])
        .output()
        .unwrap();
    assert!(!strict_out.status.success());
}

#[cfg(unix)]
#[test]
fn aws_scan_emulator_discovery_and_loopback_enforcement() {
    let dir = TempDir::new("aws-emulator-e2e");
    let bin = env!("CARGO_BIN_EXE_cert-check");
    let mock_bin_dir = dir.path("bin");
    std::fs::create_dir_all(&mock_bin_dir).unwrap();

    let emulator_dir = dir.path("emulator");
    let port_dir = emulator_dir.join("9297");
    std::fs::create_dir_all(&port_dir).unwrap();
    let root_kp = TestSigner::new_p256();
    let root_der = make_root_ca("Emulator Test Root CA", &root_kp, 601, None);
    let root_pem = der_to_pem(&root_der);
    let ca_pem_path = port_dir.join("ca.pem");
    let creds_path = port_dir.join("emulator_credentials");
    let cfg_path = port_dir.join("config");
    std::fs::write(&ca_pem_path, &root_pem).unwrap();
    std::fs::write(
        &creds_path,
        "[default]\naws_access_key_id = AKIAEMULATORLOCAL\naws_secret_access_key = emulator-secret-key-32-chars-minimum\n",
    )
    .unwrap();
    std::fs::write(
        &cfg_path,
        "[default]\nregion = us-east-1\nendpoint_url = https://127.0.0.1:9297\n",
    )
    .unwrap();

    let args_log = dir.path("aws-args.log");
    let aws_script = dir.path("bin/aws");
    let script_body = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
echo "$*|CREDS=${{AWS_SHARED_CREDENTIALS_FILE:-}}|CFG=${{AWS_CONFIG_FILE:-}}" >> "{args_log}"
svc="${{1:-}}"
op="${{2:-}}"
case "$svc/$op" in
  "sts/get-caller-identity")
    echo '{{"UserId":"EMULATOR","Account":"000000000000","Arn":"arn:aws:iam::000000000000:root"}}'
    ;;
  "iam/list-server-certificates")
    echo '{{"ServerCertificateMetadataList":[]}}'
    ;;
  *)
    echo "unexpected aws call: $*" >&2
    exit 2
    ;;
esac
"#,
        args_log = args_log.display(),
    );
    write_executable_script(&aws_script, &script_body);

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let test_path = format!("{}:{orig_path}", mock_bin_dir.display());

    // 1. `--emulator` auto-discovers ~/.aws/emulator/<port>/ files and passes endpoint/CA flags.
    let emu_out = Command::new(bin)
        .env("PATH", &test_path)
        .env("AWS_EMULATOR_DIR", &emulator_dir)
        .env_remove("AWS_ENDPOINT_URL")
        .env_remove("AWS_CA_BUNDLE")
        .env_remove("AWS_SHARED_CREDENTIALS_FILE")
        .env_remove("AWS_CONFIG_FILE")
        .args([
            "--db",
            dir.path("emu.sqlite").to_str().unwrap(),
            "aws-scan",
            "--emulator",
            "--region",
            "us-east-1",
            "--services",
            "iam",
            "--allow-revocation-unknown",
        ])
        .output()
        .unwrap();
    assert!(
        emu_out.status.success(),
        "emulator aws-scan failed: {}",
        String::from_utf8_lossy(&emu_out.stderr)
    );
    let logged = std::fs::read_to_string(&args_log).unwrap();
    assert!(logged.contains("--endpoint-url https://127.0.0.1:9297"));
    assert!(logged.contains(&format!("--ca-bundle {}", ca_pem_path.display())));
    assert!(logged.contains(&format!("CREDS={}", creds_path.display())));
    assert!(logged.contains(&format!("CFG={}", cfg_path.display())));

    // 2. `--emulator` fails closed if combined with a non-loopback `--endpoint-url`.
    let remote_out = Command::new(bin)
        .env("PATH", &test_path)
        .args([
            "--db",
            dir.path("emu-remote.sqlite").to_str().unwrap(),
            "aws-scan",
            "--emulator",
            "--endpoint-url",
            "https://sts.us-east-1.amazonaws.com",
        ])
        .output()
        .unwrap();
    assert!(!remote_out.status.success());
    let remote_stderr = String::from_utf8_lossy(&remote_out.stderr);
    assert!(remote_stderr.contains("loopback"));
}

#[test]
fn mcp_stdio_and_http_mode_work_end_to_end() {
    use cert_check::mcp::handle_jsonrpc_message;
    use std::io::Write;
    use std::process::Stdio;

    let bin = env!("CARGO_BIN_EXE_cert-check");
    let kp = TestSigner::new_p256();
    let root_der = make_root_ca("MCP Test Root CA", &kp, 701, None);
    let root_pem = der_to_pem(&root_der);

    let mut weak_mod = vec![0x44u8; 128];
    weak_mod[0] = 0x80;
    weak_mod[127] = 0x01;
    let weak_leaf_der = build_signed_cert(
        &CertSpec {
            subject_cn: "mcp-weak.example.com",
            issuer_cn: "MCP Test Root CA",
            serial: 702,
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: spki_rsa(&weak_mod, 65537),
            extensions: vec![
                ext_basic_constraints(false, None, true),
                ext_san_dns(&["mcp-weak.example.com"]),
            ],
        },
        &kp,
    );
    let bundle_pem = format!("{root_pem}\n{}", der_to_pem(&weak_leaf_der));

    // 1. Test `cert-check mcp` stdio subprocess end-to-end.
    let mut child = Command::new(bin)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        let reqs = [
            serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            serde_json::json!({
                "jsonrpc":"2.0",
                "id":3,
                "method":"tools/call",
                "params":{
                    "name":"scan_certificates",
                    "arguments":{
                        "bundle": bundle_pem,
                        "policies":["deep-posture","pqc-nsa-advisory"]
                    }
                }
            }),
        ];
        for r in reqs {
            writeln!(stdin, "{r}").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "mcp stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC line on stdout"))
        .collect();
    assert_eq!(lines.len(), 3, "notifications must not emit responses");
    assert_eq!(lines[0]["result"]["serverInfo"]["name"], "cert-check");
    let stdio_tools = lines[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect::<Vec<_>>();
    assert!(stdio_tools.contains(&"scan_local_source"));
    let scan_payload = &lines[2]["result"]["structuredContent"];
    assert_eq!(scan_payload["metrics"]["certificates"]["total"], 2);
    let codes: Vec<&str> = scan_payload["finding_summary"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["code"].as_str())
        .collect();
    assert!(codes.contains(&"weak_rsa_key"));
    assert!(codes.contains(&"non_pqc_classical_cryptography"));

    // 2. Test HTTP-safe mode (`allow_local_fs = false`) hides and rejects `scan_local_source`.
    let http_list = handle_jsonrpc_message(
        &serde_json::json!({"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}),
        false,
    )
    .unwrap();
    let http_tools = http_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect::<Vec<_>>();
    assert!(!http_tools.contains(&"scan_local_source"));

    let denied = handle_jsonrpc_message(
        &serde_json::json!({
            "jsonrpc":"2.0",
            "id":11,
            "method":"tools/call",
            "params":{"name":"scan_local_source","arguments":{"source":"Cargo.toml"}}
        }),
        false,
    )
    .unwrap();
    assert_eq!(denied["result"]["isError"], true);
}

#[test]
fn web_server_serves_ui_well_known_bundles_enforces_1mb_limit_and_mcp() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let _ = cert_check::web::serve_listener(listener);
    });

    let base = format!("http://{addr}");
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();

    let home = client.get(format!("{base}/")).send().unwrap();
    assert_eq!(home.status(), 200);
    assert!(home.headers().contains_key("content-security-policy"));
    assert_eq!(
        home.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        home.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let html = home.text().unwrap();
    assert!(html.contains("bundle-preset"));
    assert!(html.contains("share-url-input"));
    assert!(html.contains("copyShareUrl"));
    assert!(html.contains("https://github.com/sethusrinivasan/cert-check"));
    assert!(html.contains("https://sethusrinivasan.github.io/cert-check/"));

    let catalog_raw = client
        .get(format!("{base}/bundles/index.json"))
        .send()
        .unwrap()
        .text()
        .unwrap();
    let catalog: serde_json::Value = serde_json::from_str(&catalog_raw).unwrap();
    let ids: Vec<&str> = catalog["bundles"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|b| b["id"].as_str())
        .collect();
    assert!(ids.contains(&"badssl"));
    assert!(ids.contains(&"rds-global"));
    assert!(ids.contains(&"mozilla"));

    let pem_resp = client.get(format!("{base}/bundles/badssl.pem")).send().unwrap();
    assert_eq!(pem_resp.status(), 200);
    let badssl_pem = pem_resp.text().unwrap();
    assert!(badssl_pem.contains("BEGIN CERTIFICATE"));

    let traversal_resp = client
        .get(format!("{base}/bundles/..%2F..%2Fetc%2Fpasswd.pem"))
        .send()
        .unwrap();
    assert_eq!(traversal_resp.status(), 404);

    let scan_raw = client
        .post(format!("{base}/api/scan"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::to_string(&serde_json::json!({
                "bundle": badssl_pem,
                "use_default_blocklist": true,
                "allow_revocation_unknown": true,
                "policies": ["deep-posture"]
            }))
            .unwrap(),
        )
        .send()
        .unwrap()
        .text()
        .unwrap();
    let scan_resp: serde_json::Value = serde_json::from_str(&scan_raw).unwrap();
    assert_eq!(scan_resp["metrics"]["certificates"]["total"], 15);

    let oversized = vec![b'A'; 1_048_577];
    let too_large = client
        .post(format!("{base}/api/scan"))
        .body(oversized)
        .send()
        .unwrap();
    assert_eq!(too_large.status(), 413);

    let mcp_raw = client
        .post(format!("{base}/mcp"))
        .header("Content-Type", "application/json")
        .body(
            serde_json::to_string(&serde_json::json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {"name": "scan_local_source", "arguments": {"source": "Cargo.toml"}}
            }))
            .unwrap(),
        )
        .send()
        .unwrap()
        .text()
        .unwrap();
    let mcp_resp: serde_json::Value = serde_json::from_str(&mcp_raw).unwrap();
    assert_eq!(mcp_resp["result"]["isError"], true);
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

#[test]
fn online_revocation_ocsp_der_crl_matching_and_expanded_policy_presets() {
    // 1. Verify FIPS 180-4 SHA-1 helper + OCSP DER request/response handling.
    assert_eq!(
        hex::encode(cert_check::scanner::sha1_digest(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    let root_kp = TestSigner::new_p256();
    let leaf_kp = TestSigner::new_p256();
    let root_der = make_root_ca("OCSP Root", &root_kp, 1, Some(0));
    let leaf_der = make_leaf(
        "ocsp.example",
        "OCSP Root",
        &leaf_kp,
        &root_kp,
        42,
        "20240101000000Z",
        "20300101000000Z",
    );
    let (_, parsed_root) = x509_parser::parse_x509_certificate(&root_der).unwrap();
    let (_, parsed_leaf) = x509_parser::parse_x509_certificate(&leaf_der).unwrap();
    let ocsp_req = cert_check::scanner::build_ocsp_request_der(&parsed_leaf, &parsed_root);
    assert!(!ocsp_req.is_empty() && ocsp_req[0] == 0x30);

    // Build minimal OCSPResponse with successful(0) -> ResponseBytes(1.3.6.1.5.5.7.48.1.1) -> SingleResponse revoked [1]
    let single_resp = der_seq(&[
        der_seq(&[der_null()]),           // certID placeholder
        der_tlv(0x81, &[0x00]),           // certStatus = [1] IMPLICIT revoked
        der_tlv(0x18, b"20260101000000Z"),
    ]);
    let tbs_resp_data = der_seq(&[
        der_tlv(0xa1, &der_seq(&[])), // responderID
        der_tlv(0x18, b"20260101000000Z"),
        der_seq(&[single_resp]),
    ]);
    let basic_ocsp = der_seq(&[
        tbs_resp_data,
        der_alg_id(&[1, 2, 840, 10045, 4, 3, 2], None),
        der_tlv(0x03, &[0x00]),
    ]);
    let resp_bytes = der_seq(&[
        der_oid(&[1, 3, 6, 1, 5, 5, 7, 48, 1, 1]),
        der_octet_string(&basic_ocsp),
    ]);
    let ocsp_resp = der_seq(&[der_tlv(0x0a, &[0x00]), der_tlv(0xa0, &resp_bytes)]);
    assert_eq!(
        cert_check::scanner::parse_ocsp_response_status(&ocsp_resp).unwrap(),
        "revoked"
    );

    // 2. Build a minimal DER CertificateList containing serial 42 and confirm check_crl_bytes_for_cert catches it.
    let revoked_entry = der_seq(&[der_int_u64(42), der_tlv(0x17, b"250101000000Z")]);
    let tbs_cert_list = der_seq(&[
        der_alg_id(&[1, 2, 840, 10045, 4, 3, 2], None),
        der_name_cn("OCSP Root"),
        der_tlv(0x17, b"250101000000Z"), // thisUpdate
        der_tlv(0x17, b"350101000000Z"), // nextUpdate
        der_seq(&[revoked_entry]),
    ]);
    let crl_der = der_seq(&[
        tbs_cert_list,
        der_alg_id(&[1, 2, 840, 10045, 4, 3, 2], None),
        der_tlv(0x03, &[0x00]),
    ]);
    let (revoked, stale) = cert_check::scanner::check_crl_bytes_for_cert(
        &crl_der,
        &42u64.to_be_bytes(),
        1_760_000_000,
    );
    assert!(revoked);
    assert!(!stale);

    // 3. Verify `tls-baseline-2026` non_public_san_namespace + 100d milestone and `firmware-workload` SPIFFE/codeSigning checks.
    let san_multi = der_seq(&[
        der_tlv(0x82, b"service.internal"),
        der_tlv(0x82, b"*.mesh.example"),
        der_tlv(0x86, b"spiffe://prod.cluster.local/ns/default/sa/web"),
    ]);
    let svid_leaf = build_signed_cert(
        &CertSpec {
            serial: 0x0102030405060708,
            subject_cn: "service.internal",
            issuer_cn: "Test CA",
            not_before: "20260101000000Z",
            not_after: "20260515000000Z", // ~134 days (> 100d & > 30d SVID)
            spki: spki_rsa(&vec![0x81; 256], 65537), // 2048-bit RSA with codeSigning -> <3072
            extensions: vec![
                ext_basic_constraints(false, None, true),
                ext_eku(&[&[1, 3, 6, 1, 5, 5, 7, 3, 3]]), // codeSigning
                ext_raw(&[2, 5, 29, 17], false, &san_multi),
            ],
        },
        &root_kp,
    );
    let report = cert_check::engine::evaluate_in_memory_bundle(
        der_to_pem(&svid_leaf).as_bytes(),
        None,
        &Blocklist::default(),
        &cert_check::engine::InMemoryScanOptions {
            now_unix: 1_768_000_000,
            allow_revocation_unknown: true,
            policy_presets: vec!["tls-baseline-2026".into(), "firmware-workload".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let svid_codes: Vec<String> = report.finding_summary.into_iter().map(|f| f.code).collect();
    for expected in [
        "non_public_san_namespace",
        "tls_lifetime_exceeds_100d",
        "firmware_code_signing_weak_key",
        "workload_identity_policy_violation",
    ] {
        assert!(
            svid_codes.iter().any(|c| c == expected),
            "expected {expected}, got {svid_codes:?}"
        );
    }
}
