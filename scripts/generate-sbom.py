#!/usr/bin/env python3
"""Convert Cargo metadata JSON or Cargo.lock into a CycloneDX 1.5 component inventory."""

import json
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path


def load_packages(path: Path) -> list[dict]:
    if path.name == "Cargo.lock" or path.suffix == ".lock":
        lock = tomllib.loads(path.read_text())
        return lock.get("package", [])
    metadata = json.loads(path.read_text())
    return metadata["packages"]


def main() -> None:
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("Cargo.lock")
    packages = load_packages(src) if src.as_posix() != "-" else json.load(sys.stdin)["packages"]
    components = []
    for package in packages:
        is_app = package["name"] == "cert-check" and package.get("source") is None
        component = {
            "type": "application" if is_app else "library",
            "bom-ref": f"pkg:cargo/{package['name']}@{package['version']}",
            "group": "local" if package.get("source") is None else "crates.io",
            "name": package["name"],
            "version": package["version"],
            "purl": f"pkg:cargo/{package['name']}@{package['version']}",
        }
        checksum = package.get("checksum")
        if checksum:
            component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
        components.append(component)

    print(json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:cert-check-cargo-lock",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "cert-check", "name": "generate-sbom.py"}],
            "component": {
                "type": "application",
                "bom-ref": "pkg:cargo/cert-check@0.1.0",
                "name": "cert-check",
                "version": "0.1.0",
            },
        },
        "components": components,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
