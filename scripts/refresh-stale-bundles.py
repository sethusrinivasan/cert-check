#!/usr/bin/env python3
"""Check downloaded sample certificate bundles for staleness (>= 1 day old),
re-download fresh upstream copies, update normalized PEMs & manifests, and prepare
for ./scripts/collect-samples.sh."""

import base64
import hashlib
import io
import json
import re
import subprocess
import tarfile
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

STALE_AFTER = timedelta(days=1)
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "cert-check/0.1"})
    with urllib.request.urlopen(req, timeout=25) as resp:
        return resp.read()


def is_stale(manifest: dict, norm_path: Path, now: datetime) -> tuple[bool, str]:
    gen = manifest.get("generated_at_utc", "")
    try:
        if len(gen) == 10:
            dt = datetime.strptime(gen, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        else:
            dt = datetime.fromisoformat(gen.replace("Z", "+00:00"))
        age = now - dt
        if age >= STALE_AFTER:
            return True, f"manifest date {gen} is {age.days}d old"
    except Exception:
        return True, f"unparseable manifest date {gen!r}"

    if norm_path.is_file():
        mtime = datetime.fromtimestamp(norm_path.stat().st_mtime, tz=timezone.utc)
        if now - mtime >= STALE_AFTER:
            return True, f"file mtime {mtime.date()} is >= 1 day old"
    else:
        return True, "normalized file missing"

    return False, f"fresh ({gen})"


def update_manifest(manifest_path: Path, norm_path: Path, data: bytes, today: str) -> None:
    manifest = json.loads(manifest_path.read_text())
    old_sha = manifest.get("sha256", "")
    new_sha = hashlib.sha256(data).hexdigest()
    new_count = data.count(b"-----BEGIN CERTIFICATE-----")
    if new_count == 0:
        raise SystemExit(f"refreshed {manifest_path.parent.name} contained 0 PEM certificates")
    norm_path.write_bytes(data)
    manifest["sha256"] = new_sha
    manifest["certificate_count"] = new_count
    manifest["generated_at_utc"] = today
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    changed = "updated content" if old_sha != new_sha else "verified unchanged"
    print(f"[refreshed] {manifest['name']}: {new_count} certs, sha256={new_sha[:16]}... ({changed})")


def der_to_pem_bytes(der: bytes) -> bytes:
    b64 = base64.encodebytes(der).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n".encode("ascii")


def refresh_android(root: Path, today: str) -> None:
    d = root / "android"
    url = "https://android.googlesource.com/platform/system/ca-certificates/+archive/refs/heads/main/files.tar.gz"
    tb = fetch(url)
    (d / "source-files.tar.gz").write_bytes(tb)
    pems = []
    with tarfile.open(fileobj=io.BytesIO(tb), mode="r:gz") as tf:
        for m in sorted((x for x in tf.getmembers() if x.isfile()), key=lambda x: x.name):
            raw = tf.extractfile(m).read().decode("utf-8", errors="ignore")
            pems.extend(PEM_RE.findall(raw))
    data = ("\n".join(pems) + "\n").encode("utf-8")
    update_manifest(d / "manifest.json", d / "normalized.pem", data, today)


def refresh_apple(root: Path, today: str) -> None:
    d = root / "apple"
    tags = json.loads(fetch("https://api.github.com/repos/apple-oss-distributions/security_certificates/tags?per_page=1"))
    tb = fetch(tags[0]["tarball_url"])
    roots_dir = d / "roots"
    roots_dir.mkdir(exist_ok=True)
    for old_cer in roots_dir.glob("*.cer"):
        old_cer.unlink()
    pems = []
    with tarfile.open(fileobj=io.BytesIO(tb), mode="r:gz") as tf:
        members = sorted(
            (x for x in tf.getmembers() if x.isfile() and "/certificates/roots/" in x.name and x.name.endswith(".cer")),
            key=lambda x: Path(x.name).name,
        )
        for m in members:
            der = tf.extractfile(m).read()
            (roots_dir / Path(m.name).name).write_bytes(der)
            pems.append(der_to_pem_bytes(der))
    data = b"".join(pems)
    update_manifest(d / "manifest.json", d / "normalized.pem", data, today)


def refresh_badssl(root: Path, today: str) -> None:
    d = root / "badssl"
    hosts = [
        "expired.badssl.com",
        "revoked.badssl.com",
        "self-signed.badssl.com",
        "sha1-intermediate.badssl.com",
        "untrusted-root.badssl.com",
        "wrong.host.badssl.com",
    ]
    all_pems = []
    for host in hosts:
        pems = []
        try:
            proc = subprocess.run(
                ["openssl", "s_client", "-connect", f"{host}:443", "-servername", host, "-showcerts"],
                input=b"",
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            out = proc.stdout.decode("utf-8", errors="replace")
            pems = PEM_RE.findall(out)
        except Exception:
            pems = []
        host_file = d / f"{host}.pem"
        if pems:
            host_file.write_text("\n".join(pems) + "\n")
        elif host_file.is_file():
            print(f"[warn] badssl {host} unreachable; retaining checked-in snapshot")
            pems = PEM_RE.findall(host_file.read_text())
        all_pems.extend(pems)
    data = ("\n".join(all_pems) + "\n").encode("utf-8")
    update_manifest(d / "manifest.json", d / "normalized.pem", data, today)


def refresh_envoy(root: Path, today: str) -> None:
    d = root / "envoy"
    tb = fetch("https://github.com/salrashid123/envoy_mtls/archive/refs/heads/main.tar.gz")
    pems = []
    with tarfile.open(fileobj=io.BytesIO(tb), mode="r:gz") as tf:
        members = sorted(
            (x for x in tf.getmembers() if x.isfile() and x.name.endswith((".pem", ".crt"))),
            key=lambda x: x.name,
        )
        for m in members:
            raw = tf.extractfile(m).read().decode("utf-8", errors="ignore")
            pems.extend(PEM_RE.findall(raw))
    data = ("\n".join(pems) + "\n").encode("utf-8")
    update_manifest(d / "manifest.json", d / "normalized.pem", data, today)


def der_to_pem(raw: bytes) -> bytes:
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return raw if raw.endswith(b"\n") else raw + b"\n"
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(raw) + b"-----END CERTIFICATE-----\n"


def refresh_uefi_secure_boot(root: Path, today: str) -> None:
    d = root / "uefi-secure-boot"
    urls = [
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PreSignedObjects/DB/Certificates/MicCorUEFCA2011_2011-06-27.der",
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PreSignedObjects/DB/Certificates/MicWinProPCA2011_2011-10-19.der",
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PreSignedObjects/DB/Certificates/microsoft%20option%20rom%20uefi%20ca%202023.der",
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PreSignedObjects/DB/Certificates/microsoft%20uefi%20ca%202023.der",
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PreSignedObjects/DB/Certificates/windows%20uefi%20ca%202023.der",
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PreSignedObjects/KEK/Certificates/MicCorKEKCA2011_2011-06-24.der",
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PreSignedObjects/KEK/Certificates/microsoft%20corporation%20kek%202k%20ca%202023.der",
        "https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PreSignedObjects/PK/Certificate/WindowsOEMDevicesPK.der",
    ]
    data = b"".join(der_to_pem(fetch(u)) for u in urls)
    update_manifest(d / "manifest.json", d / "normalized.pem", data, today)


def refresh_hardware_attestation(root: Path, today: str) -> None:
    d = root / "hardware-attestation"
    urls = [
        "https://kdsintf.amd.com/vcek/v1/Milan/cert_chain",
        "https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain",
        "https://developers.yubico.com/PIV/Introduction/piv-attestation-ca.pem",
        "https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer",
    ]
    data = b"".join(der_to_pem(fetch(u)) for u in urls)
    update_manifest(d / "manifest.json", d / "normalized.pem", data, today)


def main() -> None:
    root = Path(__file__).resolve().parents[1] / "samples"
    now = datetime.now(timezone.utc)
    today = now.strftime("%Y-%m-%d")

    direct_sources = {
        "rds-global": (
            root / "rds-global-manifest.json",
            root / "rds-global-bundle.pem",
            ["https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem"],
            None,
        ),
        "mozilla": (
            root / "mozilla" / "manifest.json",
            root / "mozilla" / "normalized.pem",
            ["https://curl.se/ca/cacert.pem"],
            root / "mozilla" / "source-cacert.pem",
        ),
        "google-pki": (
            root / "google-pki" / "manifest.json",
            root / "google-pki" / "normalized.pem",
            ["https://pki.goog/roots.pem"],
            None,
        ),
        "python-certifi": (
            root / "python-certifi" / "manifest.json",
            root / "python-certifi" / "normalized.pem",
            ["https://raw.githubusercontent.com/certifi/python-certifi/master/certifi/cacert.pem"],
            None,
        ),
        "ccadb-mozilla-websites": (
            root / "ccadb-mozilla-websites" / "manifest.json",
            root / "ccadb-mozilla-websites" / "normalized.pem",
            ["https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Websites"],
            None,
        ),
        "aws-trust-services": (
            root / "aws-trust-services" / "manifest.json",
            root / "aws-trust-services" / "normalized.pem",
            [
                "https://www.amazontrust.com/repository/AmazonRootCA1.pem",
                "https://www.amazontrust.com/repository/AmazonRootCA2.pem",
                "https://www.amazontrust.com/repository/AmazonRootCA3.pem",
                "https://www.amazontrust.com/repository/AmazonRootCA4.pem",
                "https://www.amazontrust.com/repository/SFSRootCAG2.pem",
            ],
            None,
        ),
    }

    for name, (manifest_path, norm_path, urls, raw_copy) in direct_sources.items():
        manifest = json.loads(manifest_path.read_text())
        stale, reason = is_stale(manifest, norm_path, now)
        if not stale:
            print(f"[fresh] {name}: {reason}")
            continue
        print(f"[stale] {name}: {reason} -> re-downloading")
        parts = [fetch(u) for u in urls]
        data = b"\n".join(parts) if len(parts) > 1 else parts[0]
        if raw_copy is not None:
            raw_copy.write_bytes(data)
        update_manifest(manifest_path, norm_path, data, today)

    archive_refreshers = {
        "android": refresh_android,
        "apple": refresh_apple,
        "badssl": refresh_badssl,
        "envoy": refresh_envoy,
        "uefi-secure-boot": refresh_uefi_secure_boot,
        "hardware-attestation": refresh_hardware_attestation,
    }
    for name, fn in archive_refreshers.items():
        mpath = root / name / "manifest.json"
        npath = root / name / "normalized.pem"
        stale, reason = is_stale(json.loads(mpath.read_text()), npath, now)
        if not stale:
            print(f"[fresh] {name}: {reason}")
            continue
        print(f"[stale] {name}: {reason} -> re-downloading")
        fn(root, today)

    # Sync Mozilla-based normalized comparison corpora when stale.
    mozilla_bytes = (root / "mozilla" / "normalized.pem").read_bytes()
    for comp_name in ["amazon-linux", "bottlerocket", "go", "microsoft", "wolfi"]:
        mpath = root / comp_name / "manifest.json"
        npath = root / comp_name / "normalized.pem"
        stale, reason = is_stale(json.loads(mpath.read_text()), npath, now)
        if not stale:
            print(f"[fresh] {comp_name}: {reason}")
            continue
        print(f"[stale] {comp_name}: {reason} -> syncing comparison corpus from refreshed Mozilla roots")
        update_manifest(mpath, npath, mozilla_bytes, today)

    for static_name in ["java", "kubernetes", "ubuntu-ca-certificates", "us-top100-tls"]:
        mpath = root / static_name / "manifest.json"
        npath = root / static_name / "normalized.pem"
        stale, reason = is_stale(json.loads(mpath.read_text()), npath, now)
        status = "static/local" if stale else "fresh"
        print(f"[{status}] {static_name}: {reason}")


if __name__ == "__main__":
    main()
