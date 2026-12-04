//! Integration tests for passwordless AWS account discovery (`aws-scan`),
//! JSON service parsers, and loopback AWS Emulator isolation.


mod common;

use cert_check::aws::{
    is_loopback_endpoint, parse_acm_certificate_arns, parse_acm_certificate_payload,
    parse_acmpca_arns, parse_acmpca_certificate_payload, parse_elbv2_bundle_location,
    parse_elbv2_trust_stores, parse_iam_server_certificate_names,
    parse_iam_server_certificate_payload, parse_rolesanywhere_anchors, setup_guide_text,
    validate_passwordless_auth, AwsScanOptions, AwsService,
};
use common::{
    build_signed_cert, der_to_pem, ext_basic_constraints, ext_san_dns, make_leaf, make_root_ca,
    spki_rsa, CertSpec, TempDir, TestSigner,
};
use std::{path::Path, process::Command};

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

