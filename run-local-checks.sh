#!/usr/bin/env bash
set -euo pipefail

# Run cert-check across local/offline sample corpora, trust-chain validation,
# blocklists, Lua policies, and report formats, excluding any checks that
# require live AWS account credentials.
#
# Usage:
#   ./run-local-checks.sh [--all-samples] [--emulator]
#
# Options:
#   --all-samples    Scan all 21 normalized sample corpora into OUT_DIR
#   --emulator       Also run `aws-scan --emulator` against a local aws/aws-emulator
#
# Environment overrides:
#   CERT_CHECK_BIN   Path to prebuilt cert-check binary
#   OUT_DIR          Directory for SQLite DBs and reports (default: /tmp/cert-check-local-run)
#   EMULATOR_PORT    Local aws-emulator port (default: 9297)

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$repo_root"

run_all_samples=false
run_emulator=false
for arg in "$@"; do
  case "$arg" in
    --all-samples)
      run_all_samples=true
      ;;
    --emulator)
      run_emulator=true
      ;;
    -h|--help)
      sed -n '4,18p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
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
  echo "== Building cert-check =="
  cargo build --quiet
  if [[ -x "$repo_root/target/debug/cert-check" ]]; then
    bin="$repo_root/target/debug/cert-check"
  else
    bin="$repo_root/target/release/cert-check"
  fi
fi

echo "Binary: $bin"
echo "Output: $out_dir"
echo "Note:   Live AWS account checks (aws-scan against AWS APIs) are skipped."
echo

echo "== 1. Offline AWS OIDC/IAM setup guide =="
"$bin" aws-scan --setup-guide >/dev/null
echo "aws-scan --setup-guide: ok"
echo

echo "== 2. RDS bundle + deep posture, checkpoints, rescan, and all report formats =="
rds_db="$out_dir/rds-global.sqlite"
rm -f "$rds_db"
"$bin" --db "$rds_db" ingest samples/rds-global-bundle.pem \
  --source-kind aws-rds \
  --source-reference https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
"$bin" --db "$rds_db" scan \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua \
  --checkpoint-report "$out_dir/rds-checkpoint.json" \
  --checkpoint-format json \
  --checkpoint-every 32 \
  --quiet
"$bin" --db "$rds_db" report --format json --output "$out_dir/rds-deep-posture.json"
"$bin" --db "$rds_db" report --format html --output "$out_dir/rds-deep-posture.html"
"$bin" --db "$rds_db" report --format markdown --output "$out_dir/rds-deep-posture.md"
"$bin" --db "$rds_db" report --format metrics --output "$out_dir/rds-deep-posture.metrics.json"

echo "-- Rescanning RDS bundle with NSA PQC advisory policy (checks/pqc-nsa-advisory.lua) --"
"$bin" --db "$rds_db" scan \
  --rescan \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/pqc-nsa-advisory.lua \
  --quiet
"$bin" --db "$rds_db" report --format json --output "$out_dir/rds-pqc.json"

echo "-- Rescanning RDS bundle with CA hygiene & CA owner policies --"
"$bin" --db "$rds_db" scan \
  --rescan \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/ca-hygiene.lua \
  --quiet
"$bin" --db "$rds_db" scan \
  --rescan \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/ca-owner.lua \
  --quiet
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
  --lua-check checks/tls-baseline-2026.lua \
  --quiet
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
  "$bin" --db "$corpus_db" scan \
    --allow-revocation-unknown \
    --blocklist policies/distrusted-cas.txt \
    --lua-check checks/deep-posture.lua \
    --quiet
  "$bin" --db "$corpus_db" report --format json --output "$out_dir/$corpus.json"
  "$bin" --db "$corpus_db" report --format html --output "$out_dir/$corpus.html"
done
echo "BadSSL, UEFI Secure Boot, and Hardware Attestation checks complete."
echo

if [[ "$run_all_samples" == true ]]; then
  echo "== 5. Scanning all remaining local sample corpora into $out_dir/samples =="
  mkdir -p "$out_dir/samples"
  for manifest in samples/*/manifest.json; do
    sample_dir="$(dirname "$manifest")"
    name="$(basename "$sample_dir")"
    if [[ "$name" == "us-top100-tls" || "$name" == "badssl" || "$name" == "uefi-secure-boot" || "$name" == "hardware-attestation" ]]; then
      continue
    fi
    input="$sample_dir/normalized.pem"
    sample_db="$out_dir/samples/$name.sqlite"
    rm -f "$sample_db"
    "$bin" --db "$sample_db" ingest "$input" --source-kind "sample-$name"
    "$bin" --db "$sample_db" scan \
      --allow-revocation-unknown \
      --blocklist policies/distrusted-cas.txt \
      --lua-check checks/deep-posture.lua \
      --quiet
    "$bin" --db "$sample_db" report --format json --output "$out_dir/samples/$name.json"
  done
  echo "All sample corpora scanned."
  echo
fi

if [[ "$run_emulator" == true ]]; then
  echo "== 6. Running aws-scan against local aws/aws-emulator =="
  emu_db="$out_dir/aws-emulator.sqlite"
  rm -f "$emu_db"
  "$bin" --db "$emu_db" aws-scan \
    --emulator \
    --region "${AWS_REGION:-us-east-1}" \
    --allow-revocation-unknown \
    --blocklist policies/distrusted-cas.txt \
    --lua-check checks/deep-posture.lua \
    --format json \
    --output "$out_dir/aws-emulator.json"
  "$bin" --db "$emu_db" report --format html --output "$out_dir/aws-emulator.html"
  "$bin" --db "$emu_db" report --format markdown --output "$out_dir/aws-emulator.md"
  echo "AWS Emulator checks complete."
  echo
fi

echo "== Summary =="
echo "All non-live-AWS cert-check runs completed."
echo "Artifacts written under: $out_dir"
