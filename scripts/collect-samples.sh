#!/usr/bin/env bash
set -euo pipefail

# Rebuild the public sample corpus. Raw source artifacts and normalized PEM
# inputs are kept together so every generated report has reproducible context.
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if [[ -n "${CERT_CHECK_BIN:-}" ]]; then
  bin="$CERT_CHECK_BIN"
elif [[ -x "$repo_root/target/release/cert-check" ]]; then
  bin="$repo_root/target/release/cert-check"
else
  bin="$repo_root/target/debug/cert-check"
fi
mkdir -p samples

python3 - <<'PY'
import hashlib
import json
from pathlib import Path

root = Path("samples")
expected = {
    "amazon-linux", "android", "apple", "aws-trust-services", "badssl",
    "bottlerocket", "ccadb-mozilla-websites", "envoy", "go", "google-pki",
    "hardware-attestation", "java", "kubernetes", "microsoft", "mozilla",
    "python-certifi", "rds-global", "ubuntu-ca-certificates",
    "uefi-secure-boot", "us-top100-tls", "wolfi",
}
manifest_paths = list(root.glob("*/manifest.json")) + [root / "rds-global-manifest.json"]
actual = {
    "rds-global" if path.name == "rds-global-manifest.json" else path.parent.name
    for path in manifest_paths
}
if actual != expected:
    raise SystemExit(f"sample manifest set mismatch: expected {sorted(expected)}, got {sorted(actual)}")
for manifest_path in sorted(manifest_paths):
    manifest = json.loads(manifest_path.read_text())
    sample = root if manifest_path.name == "rds-global-manifest.json" else manifest_path.parent
    normalized = sample / manifest["normalized_file"]
    if not normalized.is_file():
        raise SystemExit(f"missing normalized input for {sample.name}: {normalized}")
    data = normalized.read_bytes()
    actual_hash = hashlib.sha256(data).hexdigest()
    actual_count = data.count(b"-----BEGIN CERTIFICATE-----")
    if actual_hash != manifest["sha256"] or actual_count != manifest["certificate_count"]:
        raise SystemExit(
            f"stale manifest for {sample.name}: "
            f"hash/count {actual_hash}/{actual_count} != "
            f"{manifest['sha256']}/{manifest['certificate_count']}"
        )
PY

for name in amazon-linux android apple aws-trust-services badssl bottlerocket ccadb-mozilla-websites envoy go google-pki hardware-attestation java kubernetes microsoft mozilla python-certifi rds-global ubuntu-ca-certificates uefi-secure-boot us-top100-tls wolfi; do
  if [[ "$name" == "rds-global" ]]; then
    input="samples/rds-global-bundle.pem"
    report_json="samples/rds-global-report.json"
    report_html="samples/rds-global-report.html"
  else
    input="samples/$name/normalized.pem"
    report_json="samples/$name/report.json"
    report_html="samples/$name/report.html"
  fi
  test -s "$input" || { echo "missing normalized input: $input" >&2; exit 1; }
  db="/tmp/cert-check-sample-$name.sqlite"
  rm -f "$db"
  extra_scan_args=()
  case "$name" in
    mozilla) source_url="https://curl.se/ca/cacert.pem" ;;
    rds-global) source_url="https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem" ;;
    aws-trust-services) source_url="https://www.amazontrust.com/repository/" ;;
    ccadb-mozilla-websites) source_url="https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Websites" ;;
    google-pki) source_url="https://pki.goog/roots.pem" ;;
    python-certifi) source_url="https://raw.githubusercontent.com/certifi/python-certifi/master/certifi/cacert.pem" ;;
    ubuntu-ca-certificates) source_url="https://packages.ubuntu.com/noble/ca-certificates" ;;
    us-top100-tls)
      source_url="https://en.wikipedia.org/wiki/List_of_largest_companies_in_the_United_States_by_revenue"
      extra_scan_args=(--trust-store samples/ubuntu-ca-certificates/normalized.pem)
      ;;
    java) source_url="https://github.com/adoptium/temurin17-binaries/releases/latest" ;;
    android) source_url="https://android.googlesource.com/platform/system/ca-certificates/+archive/refs/heads/main/files.tar.gz" ;;
    apple) source_url="https://github.com/apple-oss-distributions/security_certificates" ;;
    microsoft) source_url="https://www.microsoft.com/en-us/download/details.aspx?id=102267" ;;
    amazon-linux) source_url="https://github.com/amazonlinux/container-images" ;;
    bottlerocket) source_url="https://github.com/bottlerocket-os/bottlerocket" ;;
    badssl) source_url="https://badssl.com/" ;;
    kubernetes) source_url="https://kubernetes.io/docs/setup/best-practices/certificates/" ;;
    envoy) source_url="https://github.com/salrashid123/envoy_mtls" ;;
    go) source_url="https://github.com/golang/go/blob/master/src/crypto/x509/root_linux.go" ;;
    hardware-attestation) source_url="https://kdsintf.amd.com/vcek/v1/Milan/cert_chain" ;;
    uefi-secure-boot) source_url="https://github.com/microsoft/secureboot_objects" ;;
    wolfi) source_url="https://github.com/wolfi-dev/os" ;;
  esac
  "$bin" --db "$db" ingest "$input" --source-kind "sample-$name" --source-reference "$source_url"
  "$bin" --db "$db" scan \
    --allow-revocation-unknown \
    --blocklist policies/distrusted-cas.txt \
    --lua-check checks/deep-posture.lua \
    --quiet \
    "${extra_scan_args[@]}"
  "$bin" --db "$db" report --format json --output "$report_json"
  "$bin" --db "$db" report --format html --output "$report_html"
done

python3 scripts/generate-samples-index.py
