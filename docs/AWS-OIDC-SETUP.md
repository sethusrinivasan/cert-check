# Passwordless AWS Account Trust Store Scanning (`cert-check aws-scan`)

`cert-check aws-scan` is an **optional, strictly read-only** CLI mode for auditing certificate trust stores and X.509 inventories inside a single AWS account.

- **AWS-only scope:** Only invoked when you explicitly run `cert-check aws-scan`. Standard `ingest` / `scan` / `report` commands never touch AWS APIs or credentials, and `aws-scan` isolates its inventory into `aws-cert-check.sqlite` (refusing to mix with non-AWS certificates).
- **Zero created resources:** Executes only read-only `sts`, `elbv2`, `rolesanywhere`, `acm`, `acm-pca`, and `iam` list/describe calls—no S3 buckets, IAM roles, or temporary AWS resources are created.
- **No static access keys or tokens:** Never asks for `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`, and fails closed if static `AKIA...` IAM user keys are present in your environment.

Print built-in instructions anytime without touching AWS:

```bash
cert-check aws-scan --setup-guide
```

---

## Covered AWS Trust Stores & Certificate Inventories

| `--services` Value | AWS Service & APIs (Read-Only) | Provenance `source_kind` |
|---|---|---|
| `elbv2` | ALB / ELBv2 Trust Stores (`DescribeTrustStores`, `GetTrustStoreCaCertificatesBundle` S3 presigned bundle) | `aws-elbv2-trust-store` |
| `rolesanywhere` | IAM Roles Anywhere Trust Anchors (`ListTrustAnchors` `CERTIFICATE_BUNDLE`) | `aws-rolesanywhere` |
| `acm` | AWS Certificate Manager (`ListCertificates`, `GetCertificate`) | `aws-acm` |
| `acm-pca` | AWS Private CA (`ListCertificateAuthorities`, `GetCertificateAuthorityCertificate`) | `aws-acm-pca` |
| `iam` | IAM Server Certificates (`ListServerCertificates`, `GetServerCertificate`) | `aws-iam-server-cert` |

---

## Step 1: Create a Least-Privilege Read-Only IAM Policy

Attach [`policies/aws-trust-scan-iam-policy.json`](../policies/aws-trust-scan-iam-policy.json) to a dedicated IAM Role (for example `CertCheckTrustAuditRole`):

```bash
aws iam create-policy \
  --policy-name CertCheckTrustScanReadOnly \
  --policy-document file://policies/aws-trust-scan-iam-policy.json
```

All actions in the policy are strictly read-only (`sts:GetCallerIdentity`, `elasticloadbalancing:DescribeTrustStores`, `elasticloadbalancing:GetTrustStoreCaCertificatesBundle`, `elasticloadbalancing:DescribeTrustStoreRevocations`, `rolesanywhere:ListTrustAnchors`, `rolesanywhere:GetTrustAnchor`, `acm:ListCertificates`, `acm:GetCertificate`, `acm-pca:ListCertificateAuthorities`, `acm-pca:GetCertificateAuthorityCertificate`, `iam:ListServerCertificates`, `iam:GetServerCertificate`, `cloudfront:ListTrustStores`, `cloudfront:GetTrustStore`).

---

## Step 2: Configure Passwordless Authentication

### Option A: OIDC Web Identity Federation (CI/CD, GitHub Actions, GitLab CI, EKS IRSA)

1. Register your OIDC issuer under **IAM → Identity providers** in your AWS account (AWS automatically handles trust verification for major providers such as GitHub Actions).
2. Create an IAM Role trusting that OIDC provider using [`policies/aws-oidc-trust-policy.example.json`](../policies/aws-oidc-trust-policy.example.json), locking both `aud = sts.amazonaws.com` and a scoped `sub` condition (such as `repo:<ORG>/<REPO>:ref:refs/heads/main`).
3. Attach `CertCheckTrustScanReadOnly` to the role.
4. Run `cert-check aws-scan` passing the Role ARN and short-lived OIDC token file:

```bash
cert-check aws-scan \
  --role-arn arn:aws:iam::<ACCOUNT_ID>:role/CertCheckTrustAuditRole \
  --web-identity-token-file "$AWS_WEB_IDENTITY_TOKEN_FILE" \
  --region us-east-1 \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua \
  --format html \
  --output aws-trust-report.html \
  --fail-on critical
```

When `--role-arn` and `--web-identity-token-file` are passed, `cert-check` strips any ambient `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` variables from child `aws` CLI calls so STS `AssumeRoleWithWebIdentity` runs in complete isolation.

### Option B: Interactive Local Developer Session (`aws login` or `aws sso login`)

Requires AWS CLI v2 (`>= 2.32.0` for `aws login`), which exchanges browser authentication for short-lived 15-minute rotating STS credentials:

```bash
aws login --profile cert-audit
# or, with IAM Identity Center:
aws sso login --profile cert-audit

cert-check aws-scan \
  --profile cert-audit \
  --region us-east-1 \
  --blocklist policies/distrusted-cas.txt \
  --lua-check checks/deep-posture.lua \
  --output aws-trust-report.json
```

### Option C: Attached Compute IAM Role (EC2 IMDSv2 / ECS Task Role / EKS Pod Identity)

Attach `CertCheckTrustScanReadOnly` to the compute role and invoke directly:

```bash
cert-check aws-scan --region us-east-1 --output aws-trust-report.json
```

---

## Permission Diagnostics & Strict Mode

- If some services are readable and others return `AccessDenied`, `cert-check aws-scan` scans every accessible service and prints a `MISSING AWS PERMISSIONS DETECTED` notice listing the exact blocked IAM actions.
- Pass `--strict-permissions` to fail closed (exit non-zero) if any requested service returns an access error, or `--services elbv2,acm` to scope scans to services you intentionally use.

## Detecting Trust-Store Risk

ELBv2's `ACTIVE` status describes resource lifecycle, not whether the CA bundle
meets cryptographic or RFC 5280 policy. The scan report keeps each certificate's
Trust Store ARN and reported AWS status in its provenance, so findings can be
traced back to the affected resource. An absent status is recorded as `unknown`,
not assumed to be active.

For continuous detection, schedule `aws-scan` in a controlled CI job or AWS
scheduled workflow with `--fail-on high` (or `--fail-on critical`) and publish
the JSON/HTML report to the team's existing alerting channel. For faster
response to bundle changes, enable CloudTrail management events and route
ELBv2 `CreateTrustStore` / `ModifyTrustStore` events through EventBridge to
trigger that same read-only scan job. Event notifications identify changes;
the certificate scan is still needed to evaluate the bundle's cryptographic
properties. AWS-native Security Hub ingestion can be added by translating
high/critical scan results to ASFF findings; this scanner currently does not
create Security Hub findings or modify AWS resources.
