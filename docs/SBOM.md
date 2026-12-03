# Software bill of materials

`docs/sbom.cdx.json` is a CycloneDX 1.5 snapshot generated from the locked
Cargo dependency graph. It includes the application and resolved crates,
versions, package URLs, and registry checksums when Cargo provides them.

Regenerate it after dependency changes:

```bash
python3 scripts/generate-sbom.py Cargo.lock > docs/sbom.cdx.json
```

The SBOM is a point-in-time artifact, not a vulnerability assessment. Pair it
with `cargo audit`, OS package scanning, signature verification, and a review
of vendored native components such as SQLite and Lua.
