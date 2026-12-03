#!/usr/bin/env bash
set -euo pipefail

# Force all AWS-specific tests and CLI checks to run strictly against a local
# aws/aws-emulator instance (never against a live AWS account).
#
# Usage:
#   ./run-aws-emulator-tests.sh [--build-docker] [--no-build-docker] [--no-seed]
#
# Options:
#   --build-docker      Build the local aws-emulator Docker image if missing (default)
#   --no-build-docker   Do not auto-build the Docker image when missing
#   --no-seed           Skip seeding test certs (only valid against an already-running emulator)
#
# Environment overrides:
#   EMULATOR_PORT          Loopback port for aws-emulator (default: 9297)
#   EMULATOR_DOCKER_IMAGE  Docker image name (default: aws-emulator-local)
#   OUT_DIR                Output directory for DBs and reports (default: /tmp/cert-check-aws-emulator-tests)

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$repo_root"

build_docker=true
seed_resources=true
for arg in "$@"; do
  case "$arg" in
    --build-docker)
      build_docker=true
      ;;
    --no-build-docker)
      build_docker=false
      ;;
    --no-seed)
      seed_resources=false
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

# Fail-closed guard: scrub all live AWS auth variables so tests can never hit real AWS.
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
unset AWS_ROLE_ARN AWS_WEB_IDENTITY_TOKEN_FILE AWS_PROFILE AWS_DEFAULT_PROFILE
unset AWS_SHARED_CREDENTIALS_FILE AWS_CONFIG_FILE AWS_CA_BUNDLE AWS_ENDPOINT_URL

out_dir="${OUT_DIR:-/tmp/cert-check-aws-emulator-tests}"
mkdir -p "$out_dir"
emulator_image="${EMULATOR_DOCKER_IMAGE:-aws-emulator-local}"
requested_port="${EMULATOR_PORT:-}"
emulator_port="${requested_port:-9297}"
export EMULATOR_TELEMETRY=off
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"

container_id=""
emulator_pid=""
temp_home=""
cleanup() {
  if [[ -n "$container_id" ]]; then
    docker rm -f "$container_id" >/dev/null 2>&1 || true
    container_id=""
  fi
  if [[ -n "$emulator_pid" ]]; then
    kill "$emulator_pid" >/dev/null 2>&1 || true
    wait "$emulator_pid" 2>/dev/null || true
    emulator_pid=""
  fi
  if [[ -n "$temp_home" && -d "$temp_home" ]]; then
    rm -rf "$temp_home"
    temp_home=""
  fi
}
trap cleanup EXIT

port_is_listening() {
  python3 - "$1" <<'PY'
import socket, sys
port = int(sys.argv[1])
try:
    with socket.create_connection(("127.0.0.1", port), timeout=1.0):
        sys.exit(0)
except OSError:
    sys.exit(1)
PY
}

pick_free_port() {
  python3 - "$1" <<'PY'
import socket, sys
preferred = int(sys.argv[1])
with socket.socket() as s:
    try:
        s.bind(("127.0.0.1", preferred))
        print(preferred)
        sys.exit(0)
    except OSError:
        pass
with socket.socket() as s2:
    s2.bind(("127.0.0.1", 0))
    print(s2.getsockname()[1])
PY
}

retry_cmd() {
  local max_attempts="$1"
  shift
  local attempt=1
  local delay=1
  while true; do
    if "$@"; then
      return 0
    fi
    if (( attempt >= max_attempts )); then
      return 1
    fi
    echo "Command failed (attempt $attempt/$max_attempts), retrying in ${delay}s: $*" >&2
    sleep "$delay"
    attempt=$((attempt + 1))
    delay=$((delay * 2))
    if (( delay > 8 )); then
      delay=8
    fi
  done
}

ensure_docker_image() {
  if docker image inspect "$emulator_image" >/dev/null 2>&1; then
    return 0
  fi
  if [[ "$build_docker" != true ]]; then
    echo "Docker image '$emulator_image' is missing and --no-build-docker was set." >&2
    return 1
  fi
  local arch
  arch="$(uname -m)"
  case "$arch" in
    x86_64|aarch64) ;;
    *)
      echo "Unsupported architecture for aws-emulator RPM: $arch" >&2
      return 1
      ;;
  esac
  local docker_ctx="$temp_home/docker-ctx"
  mkdir -p "$docker_ctx"
  cat >"$docker_ctx/Dockerfile" <<EOF
FROM public.ecr.aws/amazonlinux/amazonlinux:2023-minimal
ADD https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-${arch}.rpm /tmp/aws-emulator.rpm
RUN rpm -i /tmp/aws-emulator.rpm && rm /tmp/aws-emulator.rpm \\
    && mkdir -p /home/emulator && chown 1000 /home/emulator
USER 1000
ENV HOME=/home/emulator
ENV EMULATOR_BIND_ADDRESS=0.0.0.0
ENV EMULATOR_TELEMETRY=off
ENTRYPOINT ["aws-emulator"]
EOF
  echo "Building Docker image $emulator_image from official aws-emulator RPM..."
  retry_cmd 3 docker build -t "$emulator_image" "$docker_ctx"
}

echo "== 1. Running Rust AWS-specific tests (cargo test aws_) =="
"$repo_root/run-tests.sh" aws_
echo

echo "== 2. Building cert-check binary =="
cargo build --quiet
bin="$repo_root/target/debug/cert-check"
echo

echo "== 3. Starting or connecting to local aws-emulator =="
existing_dir="${AWS_EMULATOR_DIR:-$HOME/.aws/emulator}/$emulator_port"
if [[ -f "$existing_dir/ca.pem" && -f "$existing_dir/emulator_credentials" ]] && port_is_listening "$emulator_port"; then
  emu_home_dir="$existing_dir"
  endpoint_url="https://127.0.0.1:${emulator_port}"
  echo "Using running emulator at $endpoint_url ($emu_home_dir)"
else
  emulator_started=false
  for start_attempt in 1 2 3; do
    cleanup
    if [[ -z "$requested_port" ]]; then
      emulator_port="$(pick_free_port 9297)"
    fi
    endpoint_url="https://127.0.0.1:${emulator_port}"
    temp_home="$(mktemp -d /tmp/cert-check-emu-home.XXXXXX)"
    export AWS_EMULATOR_DIR="$temp_home/.aws/emulator"
    emu_home_dir="$AWS_EMULATOR_DIR/$emulator_port"

    if command -v aws-emulator >/dev/null 2>&1; then
      echo "Launching local aws-emulator binary on $endpoint_url (attempt $start_attempt/3)..."
      HOME="$temp_home" aws-emulator --telemetry off -p "$emulator_port" >"$out_dir/emulator.log" 2>&1 &
      emulator_pid="$!"
    elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
      ensure_docker_image
      echo "Launching Docker $emulator_image on $endpoint_url (attempt $start_attempt/3)..."
      if ! container_id="$(docker run -d --rm -u "$(id -u):$(id -g)" \
        -p "127.0.0.1:${emulator_port}:${emulator_port}" \
        -e "HOME=$temp_home" \
        -e "EMULATOR_TELEMETRY=off" \
        -v "$temp_home:$temp_home" \
        "$emulator_image" -p "$emulator_port")"; then
        container_id=""
        sleep 1
        continue
      fi
    else
      echo "Neither a running aws-emulator, aws-emulator binary, nor reachable Docker daemon was found." >&2
      exit 1
    fi

    ready=false
    for _ in $(seq 1 120); do
      if [[ -n "$emulator_pid" ]] && ! kill -0 "$emulator_pid" >/dev/null 2>&1; then
        break
      fi
      if [[ -n "$container_id" ]] && ! docker inspect -f '{{.State.Running}}' "$container_id" 2>/dev/null | grep -q true; then
        break
      fi
      if [[ -f "$emu_home_dir/ca.pem" && -f "$emu_home_dir/emulator_credentials" ]] && port_is_listening "$emulator_port"; then
        ready=true
        break
      fi
      sleep 0.5
    done

    if [[ "$ready" == true ]]; then
      emulator_started=true
      break
    fi
    echo "Emulator did not become ready on $endpoint_url (attempt $start_attempt/3), retrying..." >&2
    sleep 1
  done

  if [[ "$emulator_started" != true ]]; then
    echo "Failed to start local aws-emulator after 3 attempts." >&2
    if [[ -f "$out_dir/emulator.log" ]]; then
      tail -n 30 "$out_dir/emulator.log" >&2 || true
    fi
    exit 1
  fi
fi

export EMULATOR_PORT="$emulator_port"
export AWS_ENDPOINT_URL="$endpoint_url"
export AWS_CA_BUNDLE="$emu_home_dir/ca.pem"
export AWS_SHARED_CREDENTIALS_FILE="$emu_home_dir/emulator_credentials"
if [[ -f "$emu_home_dir/config" ]]; then
  export AWS_CONFIG_FILE="$emu_home_dir/config"
elif [[ -f "$emu_home_dir/emulator_config" ]]; then
  export AWS_CONFIG_FILE="$emu_home_dir/emulator_config"
fi
export AWS_DEFAULT_REGION="${AWS_REGION:-us-east-1}"

echo "== 4. Verifying STS identity on emulator =="
retry_cmd 4 aws sts get-caller-identity

if [[ "$seed_resources" == true ]]; then
  echo
  echo "== 5. Seeding test certificates across elbv2, rolesanywhere, acm, acm-pca, iam =="
  command -v aws >/dev/null 2>&1 || { echo "aws CLI v2 is required" >&2; exit 1; }
  command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }

  seed_dir="$out_dir/fixtures"
  mkdir -p "$seed_dir"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$seed_dir/ca-elbv2.key" -out "$seed_dir/ca-elbv2.pem" \
    -days 365 -subj "/CN=Emulator ELBv2 Test Root CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl ecparam -name prime256v1 -genkey -noout -out "$seed_dir/ca-ra.key"
  openssl req -x509 -new -key "$seed_dir/ca-ra.key" -out "$seed_dir/ca-ra.pem" \
    -days 365 -subj "/CN=Emulator RolesAnywhere Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl req -new -newkey rsa:1024 -nodes \
    -keyout "$seed_dir/leaf-acm.key" -out "$seed_dir/leaf-acm.csr" \
    -subj "/CN=weak-acm.emulator.example" 2>/dev/null
  openssl x509 -req -in "$seed_dir/leaf-acm.csr" \
    -CA "$seed_dir/ca-elbv2.pem" -CAkey "$seed_dir/ca-elbv2.key" -CAcreateserial \
    -out "$seed_dir/leaf-acm.pem" -days 365 \
    -extfile <(printf "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:weak-acm.emulator.example\n") 2>/dev/null
  openssl req -new -newkey rsa:2048 -nodes \
    -keyout "$seed_dir/leaf-iam.key" -out "$seed_dir/leaf-iam.csr" \
    -subj "/CN=iam-server.emulator.example" 2>/dev/null
  openssl x509 -req -in "$seed_dir/leaf-iam.csr" \
    -CA "$seed_dir/ca-ra.pem" -CAkey "$seed_dir/ca-ra.key" -CAcreateserial \
    -out "$seed_dir/leaf-iam.pem" -days 365 \
    -extfile <(printf "basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:iam-server.emulator.example\n") 2>/dev/null

  bucket="cert-check-emu-$(date +%s)-$$"
  retry_cmd 3 aws s3 mb "s3://$bucket" >/dev/null
  retry_cmd 3 aws s3 cp "$seed_dir/ca-elbv2.pem" "s3://$bucket/ca-bundle.pem" >/dev/null
  retry_cmd 3 aws elbv2 create-trust-store \
    --name "cert-check-ts-$$" \
    --ca-certificates-bundle-s3-bucket "$bucket" \
    --ca-certificates-bundle-s3-key ca-bundle.pem >/dev/null

  python3 -c '
import json, pathlib, sys
pem = pathlib.Path(sys.argv[1]).read_text()
print(json.dumps({"sourceType": "CERTIFICATE_BUNDLE", "sourceData": {"x509CertificateData": pem}}))
' "$seed_dir/ca-ra.pem" >"$seed_dir/ra-source.json"
  retry_cmd 3 aws rolesanywhere create-trust-anchor \
    --name "cert-check-ta-$$" \
    --source "file://$seed_dir/ra-source.json" \
    --enabled >/dev/null

  retry_cmd 3 aws acm import-certificate \
    --certificate "fileb://$seed_dir/leaf-acm.pem" \
    --private-key "fileb://$seed_dir/leaf-acm.key" \
    --certificate-chain "fileb://$seed_dir/ca-elbv2.pem" >/dev/null

  ca_arn="$(retry_cmd 3 aws acm-pca create-certificate-authority \
    --certificate-authority-type ROOT \
    --certificate-authority-configuration '{"KeyAlgorithm":"RSA_2048","SigningAlgorithm":"SHA256WITHRSA","Subject":{"CommonName":"Emulator Private CA"}}' \
    --query CertificateAuthorityArn --output text)"
  retry_cmd 3 aws acm-pca get-certificate-authority-csr \
    --certificate-authority-arn "$ca_arn" \
    --query Csr --output text >"$seed_dir/pca.csr"
  pca_cert_arn="$(retry_cmd 3 aws acm-pca issue-certificate \
    --certificate-authority-arn "$ca_arn" \
    --csr "fileb://$seed_dir/pca.csr" \
    --signing-algorithm SHA256WITHRSA \
    --template-arn arn:aws:acm-pca:::template/RootCACertificate/V1 \
    --validity Value=365,Type=DAYS \
    --query CertificateArn --output text)"
  retry_cmd 3 aws acm-pca get-certificate \
    --certificate-authority-arn "$ca_arn" \
    --certificate-arn "$pca_cert_arn" \
    --output json | python3 -c '
import json, pathlib, sys
pathlib.Path(sys.argv[1]).write_text(json.load(sys.stdin)["Certificate"])
' "$seed_dir/pca-ca.pem"
  retry_cmd 3 aws acm-pca import-certificate-authority-certificate \
    --certificate-authority-arn "$ca_arn" \
    --certificate "fileb://$seed_dir/pca-ca.pem"
  retry_cmd 3 aws iam upload-server-certificate \
    --server-certificate-name "cert-check-iam-$$" \
    --certificate-body "file://$seed_dir/leaf-iam.pem" \
    --private-key "file://$seed_dir/leaf-iam.key" \
    --certificate-chain "file://$seed_dir/ca-ra.pem" >/dev/null
  echo "Seeded 5 distinct certificate sets across elbv2, rolesanywhere, acm, acm-pca, and iam."
fi

echo
echo "== 6. Running cert-check aws-scan --emulator across all services =="
emu_db="$out_dir/aws-emulator.sqlite"
rm -f "$emu_db"

scan_log="$out_dir/aws-scan.stderr.log"
retry_cmd 3 "$bin" --db "$emu_db" aws-scan \
  --emulator \
  --endpoint-url "$endpoint_url" \
  --ca-bundle "$AWS_CA_BUNDLE" \
  --region "$AWS_DEFAULT_REGION" \
  --services elbv2,rolesanywhere,acm,acm-pca,iam \
  --strict-permissions \
  --allow-revocation-unknown \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua \
  --format json \
  --output "$out_dir/aws-emulator-report.json" 2>"$scan_log"
cat "$scan_log"

"$bin" --db "$emu_db" report --format html --output "$out_dir/aws-emulator-report.html"
"$bin" --db "$emu_db" report --format markdown --output "$out_dir/aws-emulator-report.md"

if [[ "$seed_resources" == true ]]; then
  echo "-- Verifying --fail-on high triggers non-zero exit on seeded weak RSA-1024 cert --"
  if "$bin" --db "$emu_db" report --format json --fail-on high >/dev/null 2>&1; then
    echo "Expected --fail-on high to exit non-zero on weak RSA-1024 ACM certificate!" >&2
    exit 1
  fi
fi

python3 -c '
import json, pathlib, sys
report = json.loads(pathlib.Path(sys.argv[1]).read_text())
scan_log = pathlib.Path(sys.argv[2]).read_text()
html_text = pathlib.Path(sys.argv[3]).read_text()
md_text = pathlib.Path(sys.argv[4]).read_text()
seeded = sys.argv[5] == "true"

total = report["metrics"]["certificates"]["total"]
unparseable = report["metrics"]["certificates"]["unparseable_count"]
last_run_errors = (report.get("status", {}).get("last_run") or {}).get("errors", 0)
sources = {s["source_kind"] for s in report.get("sources", [])}
finding_codes = {f["code"] for f in report.get("finding_summary", [])}
print(f"Verified emulator report: total_certificates={total}, sources={sorted(sources)}, findings={sorted(finding_codes)}")

if unparseable != 0 or last_run_errors != 0:
    raise SystemExit(f"unexpected scan/parse errors: unparseable={unparseable}, last_run_errors={last_run_errors}")
if "parse error" in scan_log or "bundle download error" in scan_log or "failed (" in scan_log:
    raise SystemExit(f"service error detected in aws-scan log:\n{scan_log}")
if not html_text.strip() or not md_text.strip():
    raise SystemExit("HTML or Markdown emulator report was empty")

if seeded:
    expected_sources = {
        "aws-elbv2-trust-store",
        "aws-rolesanywhere",
        "aws-acm",
        "aws-acm-pca",
        "aws-iam-server-cert",
    }
    missing_sources = expected_sources - sources
    if missing_sources:
        raise SystemExit(f"missing expected AWS source kinds in report: {sorted(missing_sources)}")
    if total < 5:
        raise SystemExit(f"expected >= 5 unique certificates across all 5 AWS services, got {total}")
    if "weak_rsa_key" not in finding_codes:
        raise SystemExit(f"expected weak_rsa_key finding on seeded RSA-1024 ACM cert, got {sorted(finding_codes)}")
' "$out_dir/aws-emulator-report.json" "$scan_log" "$out_dir/aws-emulator-report.html" "$out_dir/aws-emulator-report.md" "$seed_resources"

echo
echo "== Summary =="
echo "All AWS-specific tests ran strictly via local aws-emulator ($endpoint_url)."
echo "Artifacts written under: $out_dir"
