#!/usr/bin/env bash
set -euo pipefail

# Ensure the once-only Codespaces test and scan run completed, then display its summary.

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}"
marker_file="$cache_dir/cert-check-codespaces-ran"
out_dir="${OUT_DIR:-/tmp/cert-check-local-run}"
summary_file="$out_dir/codespaces-summary.txt"

if [[ ! -f "$marker_file" ]]; then
  bash "$repo_root/.devcontainer/post-create.sh"
fi

if [[ -f "$summary_file" ]]; then
  echo
  cat "$summary_file"
fi
