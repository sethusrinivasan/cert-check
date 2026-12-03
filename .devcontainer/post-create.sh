#!/usr/bin/env bash
set -euo pipefail

# Run initial build, tests, and local certificate scans once inside GitHub Codespaces.

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}"
mkdir -p "$cache_dir"
marker_file="$cache_dir/cert-check-codespaces-ran"
lock_file="$cache_dir/cert-check-codespaces.lock"
out_dir="${OUT_DIR:-/tmp/cert-check-local-run}"
summary_file="$out_dir/codespaces-summary.txt"

force=false
if [[ "${1:-}" == "--force" ]]; then
  force=true
fi

if [[ "$force" != true && -f "$marker_file" ]]; then
  exit 0
fi

exec 9>"$lock_file"
flock 9

if [[ "$force" != true && -f "$marker_file" ]]; then
  exit 0
fi

mkdir -p "$out_dir"

echo "== Codespaces setup: building cert-check =="
cargo build

echo "== Codespaces setup: running test suite =="
"$repo_root/run-tests.sh"

echo "== Codespaces setup: running local certificate scans =="
OUT_DIR="$out_dir" "$repo_root/run-local-checks.sh"

emu_status="skipped (no local aws-emulator or Docker daemon in container)"
if command -v aws-emulator >/dev/null 2>&1 || (command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1); then
  echo "== Codespaces setup: running AWS emulator tests =="
  if "$repo_root/run-aws-emulator-tests.sh"; then
    emu_status="passed (reports under /tmp/cert-check-aws-emulator-tests)"
  else
    emu_status="failed (re-run ./run-aws-emulator-tests.sh to inspect)"
  fi
fi

cat >"$summary_file" <<EOF
cert-check Codespaces initial verification complete:
- Build: cargo build (ok)
- Tests: ./run-tests.sh (ok)
- Scans: ./run-local-checks.sh (ok, reports in $out_dir)
- AWS emulator tests: $emu_status
EOF

date -u +"%Y-%m-%dT%H:%M:%SZ" >"$marker_file"
cat "$summary_file"
