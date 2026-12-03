#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cf_dir="$repo_root/cloudflare"
build_dir="$cf_dir/build"
assets_dir="$build_dir/assets/bundles"
mkdir -p "$build_dir" "$assets_dir"

cargo build \
  --manifest-path "$cf_dir/wasm/Cargo.toml" \
  --target wasm32-unknown-unknown \
  --release

cp "$cf_dir/wasm/target/wasm32-unknown-unknown/release/cert_check_wasm.wasm" \
  "$build_dir/cert_check_wasm.wasm"
cp "$repo_root/src/web_ui.html" "$build_dir/ui.html"

python3 - "$repo_root/samples" "$assets_dir" <<'PY'
import json
import shutil
import sys
from pathlib import Path

samples_dir = Path(sys.argv[1])
out_dir = Path(sys.argv[2])

manifests = []
rds_manifest = samples_dir / "rds-global-manifest.json"
if rds_manifest.is_file():
    manifests.append((rds_manifest, samples_dir / "rds-global-bundle.pem"))

for p in sorted(samples_dir.glob("*/manifest.json")):
    manifests.append((p, p.parent / "normalized.pem"))

bundles = []
for manifest_path, pem_path in manifests:
    if not pem_path.is_file():
        continue
    meta = json.loads(manifest_path.read_text(encoding="utf-8"))
    bundle_id = str(meta.get("name") or manifest_path.parent.name)
    shutil.copyfile(pem_path, out_dir / f"{bundle_id}.pem")
    bundles.append({
        "id": bundle_id,
        "certificate_count": meta.get("certificate_count", 0),
        "source_url": meta.get("source_url", ""),
        "sha256": meta.get("sha256", ""),
        "generated_at_utc": meta.get("generated_at_utc", ""),
        "normalization": meta.get("normalization", ""),
        "pem_path": f"/bundles/{bundle_id}.pem",
    })

(out_dir / "index.json").write_text(json.dumps({"bundles": bundles}, indent=2), encoding="utf-8")
PY

echo "Built Cloudflare assets in $build_dir:"
ls -lh "$build_dir"
echo "Bundled $(ls -1 "$assets_dir"/*.pem | wc -l) sample PEM files in $assets_dir"
