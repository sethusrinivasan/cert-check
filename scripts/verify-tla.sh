#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if ! command -v java >/dev/null 2>&1; then
  echo "java is required to run TLC (tla2tools.jar)." >&2
  exit 1
fi

tla_jar="${TLA2TOOLS_JAR:-}"
if [[ -z "$tla_jar" ]]; then
  for candidate in /opt/tla/tla2tools.jar /usr/local/share/java/tla2tools.jar "$HOME/.local/share/tla/tla2tools.jar"; do
    if [[ -f "$candidate" ]]; then
      tla_jar="$candidate"
      break
    fi
  done
fi

if [[ -z "$tla_jar" || ! -f "$tla_jar" ]]; then
  echo "tla2tools.jar not found. Set TLA2TOOLS_JAR=/path/to/tla2tools.jar." >&2
  exit 1
fi

echo "== Checking TrustChainValidation.tla =="
java -XX:+UseParallelGC -cp "$tla_jar" tlc2.TLC -workers auto -config specs/TrustChainValidation.cfg specs/TrustChainValidation.tla

echo "== Checking CertCheckResumableScan.tla =="
java -XX:+UseParallelGC -cp "$tla_jar" tlc2.TLC -workers auto -config specs/CertCheckResumableScan.cfg specs/CertCheckResumableScan.tla
