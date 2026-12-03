# Sample Corpus

Each subdirectory under `samples/` holds a public trust-store or test-chain
artifact (when publicly available), a normalized PEM input (`normalized.pem`),
`manifest.json` provenance metadata, and generated `report.json` / `report.html`
outputs. The AWS RDS global bundle is stored at the `samples/` root because it
is also the input for [`scripts/demo.sh`](../scripts/demo.sh).

The corpus exercises diverse trust stores and failure classes: OS root stores,
Java's JKS `cacerts` export, Android hashed PEMs, Apple DER roots, `badssl`
regression chains, and container/application PKI bundles. Amazon Linux,
Bottlerocket, Microsoft, Go, and Wolfi do not publish one universal PEM bundle,
so their manifests explicitly document their comparison corpus and source notes,
while Kubernetes uses a clearly labeled local test CA.

## Regenerating All Sample Reports

Build the scanner (release recommended for speed) and run the regeneration
pipeline:

```bash
cargo build --release
./scripts/collect-samples.sh
```

This validates every manifest's SHA-256 and certificate count, scans each
bundle with built-in X.509/chain/cryptographic checks,
[`policies/distrusted-cas.txt`](../policies/distrusted-cas.txt), and
[`checks/deep-posture.lua`](../checks/deep-posture.lua), writes per-source JSON
and HTML reports, and updates [`report.html`](report.html).
