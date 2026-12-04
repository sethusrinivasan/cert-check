//! Integration tests for resumable SQLite batch checkpoints, `--rescan`,
//! report metrics, HTML XSS escaping, and CLI `--fail-on` thresholds.


mod common;

use cert_check::{
    db::Database,
    model::CertificateInput,
    scanner::{render_report, scan_pending},
};
use common::{
    build_signed_cert, default_scan_config, der_to_pem, ext_basic_constraints, ext_key_usage,
    ext_raw, make_leaf, make_root_ca, CertSpec, TempDir, TestSigner,
};
use std::process::Command;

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

