#!/usr/bin/env sh
set -eu

# Run all cert-check scans, policy packs, exhaustive EC scalar sweeps, report
# formats, MCP stdio checks, and WASM smoke tests — excluding only scans that
# require a live AWS account.
#
# Usage:
#   sh run-local-checks.sh [--quick] [--all-samples] [--emulator] [--skip-wasm]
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

repo_root="$(cd -- "$(dirname -- "$0")" && pwd)"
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
      sed -n '4,19p' "$0" | sed 's/^# \{0,1\}//'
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

if [ -n "${CERT_CHECK_BIN:-}" ]; then
  bin="$CERT_CHECK_BIN"
else
  echo "== Building cert-check (release) =="
  cargo build --release --quiet
  if [ -x "$repo_root/target/release/cert-check" ]; then
    bin="$repo_root/target/release/cert-check"
  else
    bin="$repo_root/target/debug/cert-check"
  fi
fi

print_cli() {
  printf '$ %s' "$bin"
  for _arg in "$@"; do
    printf ' %s' "$_arg"
  done
  printf '\n'
}

run_cli() {
  print_cli "$@"
  "$bin" "$@"
}

write_json_html() {
  _db="$1"
  _prefix="$2"
  run_cli --db "$_db" report --quiet --format json --output "${_prefix}.json"
  run_cli --db "$_db" report --quiet --format html --output "${_prefix}.html"
  echo "reports: ${_prefix}.{json,html}"
}

echo "Binary: $bin"
echo "Output: $out_dir"
echo "Note:   Scans requiring a live AWS account (aws-scan against AWS APIs) are excluded."
echo

echo "== 1. Offline AWS OIDC/IAM setup guide =="
print_cli aws-scan --setup-guide
"$bin" aws-scan --setup-guide >/dev/null
echo "aws-scan --setup-guide: ok"
echo

echo "== 2. RDS bundle + all Lua policies, checkpoints, rescan, EC sweep, and all report formats =="
rds_db="$out_dir/rds-global.sqlite"
rm -f "$rds_db"
echo "-- rds-global --"
run_cli --db "$rds_db" ingest samples/rds-global-bundle.pem \
  --source-kind aws-rds \
  --source-reference https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
run_cli --db "$rds_db" scan \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua \
  --exhaustive-ec-sweep \
  --exhaustive-ec-max-scalar 65535 \
  --check-timeout-secs 60 \
  --checkpoint-report "$out_dir/rds-checkpoint.json" \
  --checkpoint-format json \
  --checkpoint-every 32
run_cli --db "$rds_db" report --quiet --format json --output "$out_dir/rds-deep-posture.json"
run_cli --db "$rds_db" report --quiet --format html --output "$out_dir/rds-deep-posture.html"
run_cli --db "$rds_db" report --quiet --format markdown --output "$out_dir/rds-deep-posture.md"
run_cli --db "$rds_db" report --quiet --format metrics --output "$out_dir/rds-deep-posture.metrics.json"
echo "reports: $out_dir/rds-deep-posture.{json,html,md,metrics.json}"

for policy in pqc-nsa-advisory ca-hygiene ca-owner firmware-workload; do
  echo "-- Rescanning RDS bundle with checks/${policy}.lua --"
  run_cli --db "$rds_db" scan \
    --rescan \
    --allow-revocation-unknown \
    --blocklist policies/distrusted-cas.txt \
    --lua-check "checks/${policy}.lua"
  run_cli --db "$rds_db" report --quiet --format json --output "$out_dir/rds-${policy}.json"
  echo "report: $out_dir/rds-${policy}.json"
  echo
done
print_cli --db "$rds_db" status
"$bin" --db "$rds_db" status >"$out_dir/rds-status.json"
echo "RDS checks complete."
echo

echo "== 3. Trust-chain validation & TLS baseline (us-top100-tls + ubuntu trust store) =="
tls_db="$out_dir/us-top100-tls.sqlite"
rm -f "$tls_db"
echo "-- us-top100-tls --"
run_cli --db "$tls_db" ingest samples/us-top100-tls/normalized.pem \
  --source-kind sample-us-top100-tls
run_cli --db "$tls_db" scan \
  --trust-store samples/ubuntu-ca-certificates/normalized.pem \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/tls-baseline-2026.lua
write_json_html "$tls_db" "$out_dir/us-top100-tls"
echo "US Top-100 TLS checks complete."
echo

echo "== 4. Negative corpus & firmware/hardware roots (badssl, uefi-secure-boot, hardware-attestation) =="
core_idx=0
for corpus in badssl uefi-secure-boot hardware-attestation; do
  core_idx=$((core_idx + 1))
  corpus_db="$out_dir/$corpus.sqlite"
  rm -f "$corpus_db"
  echo "-- [$core_idx/3] $corpus --"
  run_cli --db "$corpus_db" ingest "samples/$corpus/normalized.pem" \
    --source-kind "sample-$corpus"
  lua_policy="checks/deep-posture.lua"
  if [ "$corpus" != "badssl" ]; then
    lua_policy="checks/firmware-workload.lua"
  fi
  run_cli --db "$corpus_db" scan \
    --allow-revocation-unknown \
    --blocklist policies/distrusted-cas.txt \
    --lua-check "$lua_policy" \
    --exhaustive-ec-sweep \
    --exhaustive-ec-max-scalar 65535 \
    --check-timeout-secs 60
  write_json_html "$corpus_db" "$out_dir/$corpus"
  echo
done
echo "BadSSL, UEFI Secure Boot, and Hardware Attestation checks complete."
echo

if [ "$run_all_samples" = "true" ]; then
  echo "== 5. Scanning all remaining local sample corpora into $out_dir/samples =="
  mkdir -p "$out_dir/samples"
  total_extra=0
  for manifest in samples/*/manifest.json; do
    name="$(basename "$(dirname "$manifest")")"
    case "$name" in
      us-top100-tls|badssl|uefi-secure-boot|hardware-attestation) continue ;;
    esac
    total_extra=$((total_extra + 1))
  done

  scanned_count=0
  for manifest in samples/*/manifest.json; do
    sample_dir="$(dirname "$manifest")"
    name="$(basename "$sample_dir")"
    case "$name" in
      us-top100-tls|badssl|uefi-secure-boot|hardware-attestation) continue ;;
    esac
    scanned_count=$((scanned_count + 1))
    input="$sample_dir/normalized.pem"
    sample_db="$out_dir/samples/$name.sqlite"
    rm -f "$sample_db"
    echo "-- [$scanned_count/$total_extra] $name --"
    run_cli --db "$sample_db" ingest "$input" --source-kind "sample-$name"
    run_cli --db "$sample_db" scan \
      --allow-revocation-unknown \
      --blocklist policies/distrusted-cas.txt \
      --lua-check checks/deep-posture.lua
    write_json_html "$sample_db" "$out_dir/samples/$name"
    echo
  done
  echo "Scanned $scanned_count additional sample corpora (+ 5 core corpora = all 21 bundles)."
  echo
fi

echo "== 6. MCP stdio server smoke check =="
print_cli mcp
mcp_out="$("$bin" mcp <<'EOF'
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_policies","arguments":{}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_rule_metadata","arguments":{"code":"low_entropy_ec_key"}}}
EOF
)"
printf '%s\n' "$mcp_out" | python3 -c '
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

if [ "$run_wasm" = "true" ]; then
  if command -v node >/dev/null 2>&1 && rustup target list --installed 2>/dev/null | grep -q '^wasm32-unknown-unknown$'; then
    echo "== 7. Cloudflare WASM build & smoke tests =="
    echo "$ $repo_root/cloudflare/build.sh"
    "$repo_root/cloudflare/build.sh"
    echo "$ node $repo_root/cloudflare/test-wasm.mjs"
    node "$repo_root/cloudflare/test-wasm.mjs"
    echo
  else
    echo "== 7. Skipping Cloudflare WASM checks (node or wasm32-unknown-unknown target not installed) =="
    echo
  fi
fi

if [ "$run_emulator" = "true" ]; then
  echo "== 8. Running AWS checks via local aws/aws-emulator =="
  echo "$ $repo_root/run-aws-emulator-tests.sh"
  "$repo_root/run-aws-emulator-tests.sh"
  echo
fi

echo "== Summary Report (All Runs) =="
python3 - "$out_dir" <<'PY'
import glob, json, os, sys

out_dir = sys.argv[1]
paths = []
for name in [
    "rds-deep-posture.json",
    "rds-pqc-nsa-advisory.json",
    "rds-ca-hygiene.json",
    "rds-ca-owner.json",
    "rds-firmware-workload.json",
    "us-top100-tls.json",
    "badssl.json",
    "uefi-secure-boot.json",
    "hardware-attestation.json",
]:
    p = os.path.join(out_dir, name)
    if os.path.isfile(p):
        paths.append((name[:-5], p))

for p in sorted(glob.glob(os.path.join(out_dir, "samples", "*.json"))):
    paths.append(("sample/" + os.path.basename(p)[:-5], p))

hdr = f"{'Run':<32} {'Certs':>5} {'Pass':>5} {'Crit':>5} {'High':>5} {'Med':>5} {'Low':>5}  Top Findings"
print(hdr)
print("-" * len(hdr))
tot_c = tot_ok = tot_cr = tot_hi = tot_me = tot_lo = 0
for label, path in paths:
    data = json.load(open(path, encoding="utf-8"))
    m = data.get("metrics", {})
    certs = m.get("certificates", {})
    sev = m.get("severity_occurrences", {})
    n_c = int(certs.get("total", 0))
    n_ok = int(certs.get("compliant_count", 0))
    n_cr = int(sev.get("critical", 0))
    n_hi = int(sev.get("high", 0))
    n_me = int(sev.get("medium", 0))
    n_lo = int(sev.get("low", 0))
    tot_c += n_c
    tot_ok += n_ok
    tot_cr += n_cr
    tot_hi += n_hi
    tot_me += n_me
    tot_lo += n_lo
    top = ", ".join(f"{f['code']}({f['affected_certificate_count']})" for f in data.get("finding_summary", [])[:3]) or "-"
    print(f"{label:<32} {n_c:>5} {n_ok:>5} {n_cr:>5} {n_hi:>5} {n_me:>5} {n_lo:>5}  {top}")

print("-" * len(hdr))
print(f"{'TOTAL (' + str(len(paths)) + ' runs)':<32} {tot_c:>5} {tot_ok:>5} {tot_cr:>5} {tot_hi:>5} {tot_me:>5} {tot_lo:>5}")
print()
print("All non-live-AWS cert-check scans and checks completed.")
print(f"Artifacts written under: {out_dir}")
PY
