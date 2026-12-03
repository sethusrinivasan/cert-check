#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

db="${DEMO_DB:-/tmp/cert-check-demo.sqlite}"
report="${DEMO_REPORT:-samples/rds-global-report.json}"
bundle="samples/rds-global-bundle.pem"

rm -f "$db"

echo "== cert-check RDS bundle demo =="
echo "Input:  $bundle"
echo "SQLite: $db"
echo "Report: $report"
echo

cargo run --quiet -- --db "$db" ingest "$bundle" --source-kind aws-rds \
  --source-reference https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
cargo run --quiet -- --db "$db" scan \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua
cargo run --quiet -- --db "$db" report --format json --output "$report"
cargo run --quiet -- --db "$db" report --format html --output "${report%.json}.html"
cargo run --quiet -- --db "$db" status

echo
echo "Report written to $report"
