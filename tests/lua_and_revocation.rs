//! Integration tests for the Lua 5.4 sandbox, policy scripts/presets, URL download cache,
//! SSRF URL validation, and online OCSP/CRL revocation verification.


mod common;

use cert_check::{
    bundle::{load_source_with_cache, DownloadCacheConfig},
    chain::Blocklist,
    db::Database,
    model::CertificateInput,
    scanner::{scan_pending, validate_external_url},
};
use common::{
    build_signed_cert, default_scan_config, der_alg_id, der_int_u64, der_name_cn, der_null,
    der_octet_string, der_oid, der_seq, der_tlv, der_to_pem, ext_basic_constraints, ext_eku,
    ext_key_usage, ext_raw, ext_san_dns, make_leaf, make_root_ca, spki_rsa, CertSpec, TempDir,
    TestSigner,
};
use std::{
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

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
