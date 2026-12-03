#!/usr/bin/env bash
set -euo pipefail

# Run all cert-check scans, policy packs, exhaustive EC scalar sweeps, report
# formats, MCP stdio checks, and WASM smoke tests — excluding only scans that
# require a live AWS account.
#
# Usage:
#   ./run-local-checks.sh [--quick] [--all-samples] [--emulator] [--skip-wasm]
#
# Options:
#   --quick         Run only the core subset of sample corpora instead of all 21
#   --all-samples   Scan all 21 normalized sample corpora into OUT_DIR (default)
#   --emulator      Also run `aws-scan --emulator` against a local aws/aws-emulator
#   --skip-wasm     Skip Cloudflare WASM build and Node.js smoke tests
#
# Environment overrides:
#   CERT_CHECK_BIN  Path to prebuilt cert-check binary
#   OUT_DIR         Directory for SQLite DBs and reports (default: /tmp/cert-check-local-run)
#   EMULATOR_PORT   Local aws-emulator port (default: 9297)

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$repo_root"

run_all_samples=true
run_emulator=false
run_wasm=true
for arg in "$@"; do
  case "$arg" in
    --quick)
      run_all_samples=false
      ;;
    --all-samples)
      run_all_samples=true
      ;;
    --emulator)
      run_emulator=true
      ;;
    --skip-wasm)
      run_wasm=false
      ;;
    -h|--help)
      sed -n '4,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      exit 2
      ;;
  esac
done

out_dir="${OUT_DIR:-/tmp/cert-check-local-run}"
mkdir -p "$out_dir"

if [[ -n "${CERT_CHECK_BIN:-}" ]]; then
  bin="$CERT_CHECK_BIN"
else
  echo "== Building cert-check (release) =="
  cargo build --release --quiet
  if [[ -x "$repo_root/target/release/cert-check" ]]; then
    bin="$repo_root/target/release/cert-check"
  else
    bin="$repo_root/target/debug/cert-check"
  fi
fi

echo "Binary: $bin"
echo "Output: $out_dir"
echo "Note:   Scans requiring a live AWS account (aws-scan against AWS APIs) are excluded."
echo

echo "== 1. Offline AWS OIDC/IAM setup guide =="
"$bin" aws-scan --setup-guide >/dev/null
echo "aws-scan --setup-guide: ok"
echo

echo "== 2. RDS bundle + all Lua policies, checkpoints, rescan, EC sweep, and all report formats =="
rds_db="$out_dir/rds-global.sqlite"
rm -f "$rds_db"
"$bin" --db "$rds_db" ingest samples/rds-global-bundle.pem \
  --source-kind aws-rds \
  --source-reference https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
"$bin" --db "$rds_db" scan \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua \
  --exhaustive-ec-sweep \
  --exhaustive-ec-max-scalar 65535 \
  --check-timeout-secs 60 \
  --checkpoint-report "$out_dir/rds-checkpoint.json" \
  --checkpoint-format json \
  --checkpoint-every 32
"$bin" --db "$rds_db" report --format json --output "$out_dir/rds-deep-posture.json"
"$bin" --db "$rds_db" report --format html --output "$out_dir/rds-deep-posture.html"
"$bin" --db "$rds_db" report --format markdown --output "$out_dir/rds-deep-posture.md"
"$bin" --db "$rds_db" report --format metrics --output "$out_dir/rds-deep-posture.metrics.json"

for policy in pqc-nsa-advisory ca-hygiene ca-owner firmware-workload; do
  echo "-- Rescanning RDS bundle with checks/${policy}.lua --"
  "$bin" --db "$rds_db" scan \
    --rescan \
    --allow-revocation-unknown \
    --blocklist policies/distrusted-cas.txt \
    --lua-check "checks/${policy}.lua"
  "$bin" --db "$rds_db" report --format json --output "$out_dir/rds-${policy}.json"
done
"$bin" --db "$rds_db" status >"$out_dir/rds-status.json"
echo "RDS checks complete."
echo

echo "== 3. Trust-chain validation & TLS baseline (us-top100-tls + ubuntu trust store) =="
tls_db="$out_dir/us-top100-tls.sqlite"
rm -f "$tls_db"
"$bin" --db "$tls_db" ingest samples/us-top100-tls/normalized.pem \
  --source-kind sample-us-top100-tls
"$bin" --db "$tls_db" scan \
  --trust-store samples/ubuntu-ca-certificates/normalized.pem \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/tls-baseline-2026.lua
"$bin" --db "$tls_db" report --format json --output "$out_dir/us-top100-tls.json"
"$bin" --db "$tls_db" report --format html --output "$out_dir/us-top100-tls.html"
echo "US Top-100 TLS checks complete."
echo

echo "== 4. Negative corpus & firmware/hardware roots (badssl, uefi-secure-boot, hardware-attestation) =="
for corpus in badssl uefi-secure-boot hardware-attestation; do
  corpus_db="$out_dir/$corpus.sqlite"
  rm -f "$corpus_db"
  "$bin" --db "$corpus_db" ingest "samples/$corpus/normalized.pem" \
    --source-kind "sample-$corpus"
  lua_policy="checks/deep-posture.lua"
  if [[ "$corpus" != "badssl" ]]; then
    lua_policy="checks/firmware-workload.lua"
  fi
  "$bin" --db "$corpus_db" scan \
    --allow-revocation-unknown \
    --blocklist policies/distrusted-cas.txt \
    --lua-check "$lua_policy" \
    --exhaustive-ec-sweep \
    --exhaustive-ec-max-scalar 65535 \
    --check-timeout-secs 60
  "$bin" --db "$corpus_db" report --format json --output "$out_dir/$corpus.json"
  "$bin" --db "$corpus_db" report --format html --output "$out_dir/$corpus.html"
done
echo "BadSSL, UEFI Secure Boot, and Hardware Attestation checks complete."
echo

if [[ "$run_all_samples" == true ]]; then
  echo "== 5. Scanning all remaining local sample corpora into $out_dir/samples =="
  mkdir -p "$out_dir/samples"
  extra_manifests=()
  for manifest in samples/*/manifest.json; do
    name="$(basename "$(dirname "$manifest")")"
    if [[ "$name" == "us-top100-tls" || "$name" == "badssl" || "$name" == "uefi-secure-boot" || "$name" == "hardware-attestation" ]]; then
      continue
    fi
    extra_manifests+=("$manifest")
  done
  scanned_count=0
  total_extra="${#extra_manifests[@]}"
  for manifest in "${extra_manifests[@]}"; do
    sample_dir="$(dirname "$manifest")"
    name="$(basename "$sample_dir")"
    scanned_count=$((scanned_count + 1))
    echo "-- [$scanned_count/$total_extra] Scanning sample corpus: $name --"
    input="$sample_dir/normalized.pem"
    sample_db="$out_dir/samples/$name.sqlite"
    rm -f "$sample_db"
    "$bin" --db "$sample_db" ingest "$input" --source-kind "sample-$name"
    "$bin" --db "$sample_db" scan \
      --allow-revocation-unknown \
      --blocklist policies/distrusted-cas.txt \
      --lua-check checks/deep-posture.lua
    "$bin" --db "$sample_db" report --format json --output "$out_dir/samples/$name.json"
    "$bin" --db "$sample_db" report --format html --output "$out_dir/samples/$name.html"
  done
  echo "Scanned $scanned_count additional sample corpora (+ 5 core corpora = all 21 bundles)."
  echo
fi

echo "== 6. MCP stdio server smoke check =="
mcp_out="$("$bin" mcp <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_policies","arguments":{}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_rule_metadata","arguments":{"code":"low_entropy_ec_key"}}}
EOF
)"
echo "$mcp_out" | python3 -c '
import json, sys
lines = [json.loads(l) for l in sys.stdin if l.strip()]
assert len(lines) == 4, f"expected 4 JSON-RPC responses, got {len(lines)}"
tools = [t["name"] for t in lines[1]["result"]["tools"]]
assert "scan_certificates" in tools and "scalar_sweep" in tools, tools
assert lines[2]["result"]["structuredContent"]["presets"], "expected policy presets"
assert "CVE-2026-111943" in " ".join(lines[3]["result"]["structuredContent"]["evidence"])
print("MCP stdio smoke check passed (" + ", ".join(tools) + ").")
'
echo

if [[ "$run_wasm" == true ]]; then
  if command -v node >/dev/null 2>&1 && rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
    echo "== 7. Cloudflare WASM build & smoke tests =="
    "$repo_root/cloudflare/build.sh"
    node "$repo_root/cloudflare/test-wasm.mjs"
    echo
  else
    echo "== 7. Skipping Cloudflare WASM checks (node or wasm32-unknown-unknown target not installed) =="
    echo
  fi
fi

if [[ "$run_emulator" == true ]]; then
  echo "== 8. Running AWS checks via local aws/aws-emulator =="
  "$repo_root/run-aws-emulator-tests.sh"
  echo
fi

echo "== Summary =="
echo "All non-live-AWS cert-check scans and checks completed."
echo "Artifacts written under: $out_dir"
