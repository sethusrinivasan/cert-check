//! Exhaustive property/invariant tests validating the formal TLA+ models
//! (`specs/CertCheckResumableScan.tla` and `specs/TrustChainValidation.tla`)
//! directly against the live Rust `Database`, `scan_pending`, and `ChainValidator`.

mod common;

use cert_check::{
    chain::{Blocklist, ChainValidator},
    db::Database,
    model::CertificateInput,
    scanner::{scan_pending, ScanConfig},
};
use common::{
    build_signed_cert, der_to_pem, ext_aki, ext_basic_constraints, ext_key_usage, ext_ski,
    CertSpec, TestSigner,
};
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cert-check-formal-{prefix}-{}-{id}",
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

/// Validates `PartitionInvariant`, `NoPartialFindingsForPending`, `FailureNeverCompliant`,
/// and `Rescan` state transitions from `specs/CertCheckResumableScan.tla`.
#[test]
fn tla_resumable_scan_invariants_hold_across_ingest_batch_rescan_sequences() {
    let dir = TempDir::new("tla-scan");
    let db = Database::open(&dir.path("state.sqlite")).unwrap();

    let kp = TestSigner::new_p256();
    let c_valid = build_signed_cert(
        &CertSpec {
            serial: 1,
            subject_cn: "c_valid",
            issuer_cn: "c_valid",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: kp.spki(),
            extensions: vec![
                ext_basic_constraints(true, None, true),
                ext_key_usage(1 << 5, true),
            ],
        },
        &kp,
    );
    let c_expired = build_signed_cert(
        &CertSpec {
            serial: 2,
            subject_cn: "c_expired",
            issuer_cn: "c_expired",
            not_before: "20200101000000Z",
            not_after: "20210101000000Z",
            spki: kp.spki(),
            extensions: vec![ext_basic_constraints(true, None, true)],
        },
        &kp,
    );
    let c_malformed = b"\x30\x03\x02\x01\x00".to_vec();

    let assert_db_invariants = |db: &Database| {
        let st = db.status().unwrap();
        // PartitionInvariant: imported == scanned + pending
        assert_eq!(st.imported, st.scanned + st.pending);

        let rep = db.report().unwrap();
        // NoPartialFindingsForPending: pending certs have zero persisted findings
        for cert in &rep.certificates {
            if cert.chain_status == "pending" {
                assert!(
                    cert.findings.is_empty(),
                    "pending cert {} exposed stale findings",
                    cert.id
                );
            } else if cert.subject == "unparseable" {
                // FailureNeverCompliant: malformed cert is never compliant once scanned
                assert!(
                    !cert.findings.is_empty(),
                    "unparseable scanned cert {} had zero findings",
                    cert.id
                );
            }
        }
    };

    // Ingest initial set + duplicate
    let ins1 = db
        .import_certificates(
            "s1",
            "test",
            &[
                CertificateInput { label: "valid".into(), der: c_valid.clone() },
                CertificateInput { label: "expired".into(), der: c_expired.clone() },
            ],
        )
        .unwrap();
    assert_eq!(ins1, 2);
    let ins_dup = db
        .import_certificates(
            "s1",
            "test",
            &[CertificateInput { label: "valid-dup".into(), der: c_valid.clone() }],
        )
        .unwrap();
    assert_eq!(ins_dup, 0);
    assert_db_invariants(&db);

    // Scan batch_size=1
    let cfg = ScanConfig {
        trust_store: None,
        blocklist: None,
        allow_revocation_unknown: true,
        fetch_external: false,
        min_rsa_bits: 2048,
        lua_check: None,
        rescan: false,
        batch_size: 1,
        checkpoint_report: None,
        checkpoint_format: "json".into(),
        checkpoint_every: 0,
        quiet: true,
        ..Default::default()
    };
    scan_pending(&db, &cfg).unwrap();
    assert_db_invariants(&db);
    assert_eq!(db.status().unwrap().pending, 0);

    // Ingest malformed cert incrementally; previously scanned certs remain scanned
    db.import_certificates(
        "s2",
        "test",
        &[CertificateInput { label: "bad".into(), der: c_malformed }],
    )
    .unwrap();
    assert_eq!(db.status().unwrap().pending, 1);
    assert_eq!(db.status().unwrap().scanned, 2);
    assert_db_invariants(&db);

    scan_pending(&db, &cfg).unwrap();
    assert_db_invariants(&db);
    assert_eq!(db.status().unwrap().pending, 0);

    // Rescan atomically clears and re-evaluates all certificates
    let reset = db.reset_for_rescan().unwrap();
    assert_eq!(reset, 3);
    assert_eq!(db.status().unwrap().findings, 0);
    assert_db_invariants(&db);

    scan_pending(&db, &cfg).unwrap();
    assert_db_invariants(&db);

    // Mid-scan incremental reporting & checkpoint state check:
    // Simulate a partial run where cert 1 is committed via save_scan_batch while certs 2..=3 stay pending.
    let reset2 = db.reset_for_rescan().unwrap();
    assert_eq!(reset2, 3);
    let pending_rows = db.pending().unwrap();
    assert_eq!(pending_rows.len(), 3);
    let run_id = db.start_run(3, "partial-test").unwrap();
    db.save_scan_batch(&[cert_check::db::ScanOutcome {
        certificate_id: pending_rows[0].0,
        chain_status: "self_signed_unanchored".into(),
        issuer_fingerprint_sha256: None,
        chain_depth: Some(0),
        findings: Vec::new(),
    }])
    .unwrap();
    db.checkpoint_run(
        run_id,
        cert_check::db::RunProgress {
            duration_ms: 10,
            scanned: 1,
            findings: 0,
            errors: 0,
            last_certificate_id: Some(pending_rows[0].0),
        },
    )
    .unwrap();
    let mid_report = db.report().unwrap();
    assert!(mid_report.is_partial);
    assert_eq!(mid_report.status.scanned, 1);
    assert_eq!(mid_report.status.pending, 2);
    assert_eq!(
        mid_report.status.last_run.as_ref().unwrap().status,
        "running"
    );
    assert_db_invariants(&db);

    // Resuming scan_pending scans only the remaining 2 pending certificates and completes cleanly.
    let resumed = scan_pending(&db, &cfg).unwrap();
    assert_eq!(resumed.scanned, 2);
    let final_report = db.report().unwrap();
    assert!(!final_report.is_partial);
    assert_eq!(final_report.status.pending, 0);
    assert_db_invariants(&db);
}

/// Validates `DistrustPrecedence`, `BlockedParentNeverTrusted`, `TrustedRootInvariant`,
/// and cycle termination from `specs/TrustChainValidation.tla` across adversarial graphs.
#[test]
fn tla_trust_chain_invariants_hold_over_cycles_and_distrust_precedence() {
    let dir = TempDir::new("tla-chain");
    let root_kp = TestSigner::new_p384();
    let inter_kp = TestSigner::new_p256();
    let leaf_kp = TestSigner::new_p256();

    let root = build_signed_cert(
        &CertSpec {
            serial: 1,
            subject_cn: "Root",
            issuer_cn: "Root",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: root_kp.spki(),
            extensions: vec![
                ext_basic_constraints(true, Some(2), true),
                ext_key_usage(1 << 5, true),
                ext_ski(&root_kp.key_id()),
            ],
        },
        &root_kp,
    );
    let inter = build_signed_cert(
        &CertSpec {
            serial: 2,
            subject_cn: "Inter",
            issuer_cn: "Root",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: inter_kp.spki(),
            extensions: vec![
                ext_basic_constraints(true, Some(1), true),
                ext_key_usage(1 << 5, true),
                ext_ski(&inter_kp.key_id()),
                ext_aki(&root_kp.key_id()),
            ],
        },
        &root_kp,
    );
    let leaf = build_signed_cert(
        &CertSpec {
            serial: 3,
            subject_cn: "Leaf",
            issuer_cn: "Inter",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: leaf_kp.spki(),
            extensions: vec![
                ext_basic_constraints(false, None, true),
                ext_key_usage(1 << 0, true),
                ext_aki(&inter_kp.key_id()),
            ],
        },
        &inter_kp,
    );

    // 2-node mutual issuer cycle: CycleA -> CycleB -> CycleA
    let cyc_a_kp = TestSigner::new_p256();
    let cyc_b_kp = TestSigner::new_p256();
    let cyc_a = build_signed_cert(
        &CertSpec {
            serial: 4,
            subject_cn: "CycleA",
            issuer_cn: "CycleB",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: cyc_a_kp.spki(),
            extensions: vec![ext_basic_constraints(true, None, true), ext_key_usage(1 << 5, true)],
        },
        &cyc_b_kp,
    );
    let cyc_b = build_signed_cert(
        &CertSpec {
            serial: 5,
            subject_cn: "CycleB",
            issuer_cn: "CycleA",
            not_before: "20240101000000Z",
            not_after: "20350101000000Z",
            spki: cyc_b_kp.spki(),
            extensions: vec![ext_basic_constraints(true, None, true), ext_key_usage(1 << 5, true)],
        },
        &cyc_a_kp,
    );

    let root_pem = dir.path("root.pem");
    std::fs::write(&root_pem, der_to_pem(&root)).unwrap();
    let validator = ChainValidator::build(
        Some(root_pem.to_str().unwrap()),
        &[inter.clone(), cyc_a.clone(), cyc_b.clone()],
    )
    .unwrap();
    let now_ts = 1_760_000_000;

    // Cycle terminates cleanly as broken_chain
    let cyc_eval = validator.evaluate(&cyc_a, &Blocklist::default(), now_ts);
    assert_eq!(cyc_eval.chain_status, "broken_chain");

    // Exhaustively test every subset of {root, inter, leaf} being blocked (cert hash OR SPKI hash):
    let root_fp = hex::encode(Sha256::digest(&root));
    let inter_spki = hex::encode(Sha256::digest(inter_kp.spki()));
    let leaf_fp = hex::encode(Sha256::digest(&leaf));

    for mask in 0u8..8 {
        let mut bl = Blocklist::default();
        if (mask & 1) != 0 {
            bl.cert_sha256.insert(root_fp.clone());
        }
        if (mask & 2) != 0 {
            bl.spki_sha256.insert(inter_spki.clone());
        }
        if (mask & 4) != 0 {
            bl.cert_sha256.insert(leaf_fp.clone());
        }

        let r_eval = validator.evaluate(&root, &bl, now_ts);
        let l_eval = validator.evaluate(&leaf, &bl, now_ts);

        // DistrustPrecedence: blocked root is NEVER trusted_root
        if (mask & 1) != 0 {
            assert_eq!(r_eval.chain_status, "broken_chain");
        } else {
            assert_eq!(r_eval.chain_status, "trusted_root");
        }

        // BlockedParentNeverTrusted / DistrustPrecedence: any blocked node in chain => broken_chain
        if mask != 0 {
            assert_ne!(l_eval.chain_status, "chained_to_trust_store");
            assert_eq!(l_eval.chain_status, "broken_chain");
        } else {
            assert_eq!(l_eval.chain_status, "chained_to_trust_store");
        }
    }
}
