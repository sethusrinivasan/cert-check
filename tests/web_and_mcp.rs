//! Integration tests for the stdio/HTTP MCP server and the local Web UI HTTP server.


mod common;

use common::{
    build_signed_cert, der_to_pem, ext_basic_constraints, ext_san_dns, make_root_ca, spki_rsa,
    CertSpec, TestSigner,
};
use std::process::Command;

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

