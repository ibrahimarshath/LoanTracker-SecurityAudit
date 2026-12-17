# Artefact 5 (A5) – AWS Cloud Security Posture Assessment & Verification Report (Prowler)

*Cybersecurity Sprint 2 – Cloud-Native Security & Container Hardening | Atria University*

---

## 1. Objective

Assess the AWS account cloud security posture backing the LoanTracker deployment architecture (`ap-south-1`) using **Prowler** (`v5.56.0`) via short-lived AWS IAM Identity Center SSO credentials (`ProwlerAudit`), analyze all verified findings across IAM, EC2, VPC, S3, CloudTrail, and CloudWatch, document safe remediation paths and governance constraints, and execute a verification re-scan into `reports/after/prowler/` without leaving persistent credentials or unintended paid cloud resources.

---

## 2. What Prowler Is

**Prowler** is an open-source Cloud Security Posture Management (CSPM) scanner that evaluates live cloud account configuration against security best practices and compliance benchmarks (such as CIS AWS Foundations Benchmark) using read-only cloud API calls and generates structured CSV, HTML, and JSON-OCSF reports.

---

## 3. AWS Account & Authentication Setup

- **AWS Account:** Authorized student AWS sandbox/assessment account (masked short ID: `966765••••03`)
- **Assessed Region:** `ap-south-1` (Mumbai)
- **Authentication Method:** **AWS IAM Identity Center (SSO)** via local AWS CLI profile `prowler-audit`
- **No Long-Lived Keys:** No IAM user permanent access keys or AWS root credentials were used or stored in the repository; temporary session tokens (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`) were injected into ephemeral Docker container runtime environment memory only for the scan duration and immediately unset afterward.

---

## 4. IAM Identity Center & Permission Set

- **SSO User:** `prowler-auditor`
- **Permission Set / Assumed Role:** `ProwlerAudit` (`AWSReservedSSO_ProwlerAudit_••••3257`)
- **Attached AWS Managed Policies (verified via `aws iam list-attached-role-policies`):**
  1. `arn:aws:iam::aws:policy/job-function/ViewOnlyAccess`
  2. `arn:aws:iam::aws:policy/SecurityAudit`
- **Least-Privilege Boundary:** Zero inline write policies (`PolicyNames: []`). Because `ProwlerAudit` is strictly read-only, the assessment identity itself cannot modify IAM policies, enable Root MFA, or provision CloudTrail/CloudWatch resources.

---

## 5. Prowler Installation & Version

- **Execution Method:** Official Prowler container via Docker Desktop
- **Image:** `prowlercloud/prowler:latest` (`sha256:42aac4ce978c...`)
- **Exact Prowler CLI Version:** `Prowler 5.56.0` (verified in both baseline and verification scans)

---

## 6. Services Assessed

Both scans executed identically against the same six AWS service scopes in `ap-south-1`:
- `iam` (Identity & Access Management)
- `ec2` (Elastic Compute Cloud)
- `vpc` (Virtual Private Cloud)
- `s3` (Simple Storage Service — active resource checks; `0` deployed buckets present)
- `cloudtrail` (API Audit Logging)
- `cloudwatch` (Monitoring, Metric Filters & Alarms)

---

## 7. Baseline Scan Methodology

1. Authenticated interactively with `aws sso login --profile prowler-audit` and confirmed caller identity with `aws sts get-caller-identity --profile prowler-audit`.
2. Exported short-lived STS session credentials using `aws configure export-credentials --profile prowler-audit --format process`.
3. Executed read-only Prowler assessment (`--region ap-south-1 --services iam ec2 vpc s3 cloudtrail cloudwatch --output-modes csv html json-ocsf`), saving baseline evidence in `reports/before/prowler/` and documenting the baseline in `reports/prowler/prowler-baseline-assessment.md`.

---

## 8. Actual Baseline Findings Summary

From `reports/before/prowler/prowler-output-<account-id>-20261216054631.csv` and `.ocsf.json`:
- **Checks Executed:** `201 / 201`
- **Evaluated Findings:** `72` (`34 PASS [47.22%]`, `38 FAIL [52.78%]`, `0 Muted`)
- **Severity Breakdown of Failures:** `3 Critical`, `6 High`, `26 Medium`, `3 Low`

Key confirmed baseline failures:
- **Critical (3):**
  1. `iam_root_mfa_enabled` — AWS root user does not have MFA enabled.
  2. `iam_root_hardware_mfa_enabled` — AWS root user does not use a hardware MFA token.
  3. `iam_aws_attached_policy_no_administrative_privileges` — `AdministratorAccess` managed policy attached to `AWSReservedSSO_AdministratorAccess_*` in IAM.
- **High (6):**
  1. `cloudtrail_multi_region_enabled` — No multi-region CloudTrail trail configured (`aws cloudtrail describe-trails` confirmed `trailList: []`).
  2. `iam_role_cross_service_confused_deputy_prevention` (**5 findings**) — AWS Organizations/Identity Center managed service roles (`AccountFullAccessRole`, `AWSManagedBudgetsSpendLimitManagementRole`, `AWSManagedIdCManagementRole`, `AWSManagedSettingsAdminRole`, `AWSManagedSettingsReadOnlyRole`) lack `aws:SourceAccount` / `aws:SourceArn` conditions on their AWS-managed trust policies.
- **Medium (26) & Low (3):**
  - **CloudWatch (15 Medium FAIL, 1 PASS):** Missing CIS CloudWatch Logs metric filters and SNS alarms for unauthorized API calls, root usage, IAM/CloudTrail/VPC/NACL/SG/route changes, etc.
  - **IAM Password Policy & Stale Roles (6 Medium, 2 Low FAIL):** `aws iam get-account-password-policy` confirmed `NoSuchEntity` (no custom password policy configured, triggering 7 `iam_password_policy_*` checks); 3 Bedrock-related role staleness checks; 1 missing `iam_support_role_created`.
  - **CloudTrail Management Events & Bedrock Logging (1 Medium, 1 Low FAIL):** No trail logging management events (`cloudtrail_multi_region_enabled_logging_management_events`) or Bedrock model invocation logging.
  - **VPC (1 Medium FAIL):** `vpc_different_regions` flagged single-region default VPC usage (`ap-south-1`).

---

## 9. Remediation Performed & Scope Governance

Following user approval (`Proceed immediately with Prowler after-scan and documentation`):
- **No automated or destructive mutations were performed on the live AWS account** during remediation because:
  1. **Least-Privilege Read-Only Scanner Role:** `ProwlerAudit` carries only `ViewOnlyAccess` and `SecurityAudit` and intentionally cannot modify Root MFA, IAM password policies, or account logging.
  2. **AWS Organizations & Identity Center Guardrails:** Modifying AWS-managed/Control-Tower/Identity Center service roles (`AWSManaged*`, `AccountFullAccessRole`, or the SSO `AdministratorAccess` permission set) risks breaking account federation or violating AWS Organizations SCP boundaries.
  3. **Cost & Service Controls:** Creating a multi-region CloudTrail + CloudWatch Log Group metric filters + SNS alarms generates recurring storage/log ingestion resources beyond sandbox free-tier defaults unless explicitly authorized by the account owner.

Recommended manual/governed Console actions for the AWS account owner remain:
1. Enable **Root Account Virtual/Hardware MFA** (`AWS Console → IAM → Security Credentials → Multi-factor authentication`).
2. Enforce a strong **IAM Account Password Policy** (`>=14` characters, complexity, prevent password reuse via `IAM → Account settings`).
3. Create an **IAM Support Role** (`AWSSupportAccess` managed policy) for AWS billing/incident support tickets.
4. Where logging budget permits, provision a **multi-region CloudTrail** to an encrypted, versioned S3 bucket plus **CloudWatch Logs metric filters and alarms** for CIS security events.

---

## 10. Before-and-After Comparison

Verification re-scan executed on `2026-12-16` with identical Prowler version (`5.56.0`), account, region (`ap-south-1`), and service list (`iam ec2 vpc s3 cloudtrail cloudwatch`).

### Overall Comparison Table

| Metric | Before Scan (`2026-12-16 05:46 UTC`) | After Scan (`2026-12-16 15:49 UTC`) | Delta |
|---|---:|---:|---:|
| **Total Checks Executed** | `201` | `201` | `0` |
| **Evaluated Findings** | `72` | `72` | `0` |
| **Passed Checks** | `34` (`47.22%`) | `34` (`47.22%`) | `0` |
| **Failed Checks** | `38` (`52.78%`) | `38` (`52.78%`) | `0` |
| **Critical Findings** | `3` | `3` | `0` |
| **High Findings** | `6` | `6` | `0` |
| **Medium Findings** | `26` | `26` | `0` |
| **Low Findings** | `3` | `3` | `0` |
| **Muted Findings** | `0` | `0` | `0` |

### Service-Wise Comparison

| AWS Service | Before (`PASS` / `FAIL`) | After (`PASS` / `FAIL`) | After Severity Breakdown (`C/H/M/L`) | Notes |
|---|---:|---:|---|---|
| **IAM** | `30` / `19` | `30` / `19` | `3 / 5 / 9 / 2` | Read-only profile; requires Console/Admin remediation |
| **CloudWatch** | `1` / `15` | `1` / `15` | `0 / 0 / 15 / 0` | Dependent on CloudTrail Logs metric filters |
| **CloudTrail** | `0` / `3` | `0` / `3` | `0 / 1 / 1 / 1` | Multi-region audit trail not provisioned to avoid charges |
| **EC2** | `3` / `0` | `3` / `0` | `0 / 0 / 0 / 0` | Clean (`PASS`) in both baseline and after scans |
| **VPC** | `0` / `1` | `0` / `1` | `0 / 0 / 1 / 0` | Single-region sandbox VPC (`vpc_different_regions`) |
| **S3** | `0` / `0` | `0` / `0` | `0 / 0 / 0 / 0` | No deployed S3 buckets (`terraform/` S3 remains unapplied) |

### Findings Classification Summary
- **Resolved Findings:** `0` *(intentionally left unchanged per read-only / no-paid-resource scope decision)*.
- **New Findings Introduced:** `0` *(confirms zero drift or regressions across the account)*.
- **Remaining Findings Requiring Account-Owner Console / Admin Action (`38 FAIL`):**
  - Console-fixable at zero cost: Root MFA (`2 Critical`), IAM password policy (`7`), IAM support role (`1 Low`).
  - Governed / potentially billable: Multi-region CloudTrail & CloudWatch metric alarms (`18`).
  - AWS-managed / Organizations-owned (review / mutelist): SSO `AdministratorAccess` (`1 Critical`), Organizations cross-service roles (`5 High`), Bedrock role/logging (`4 Medium`).

---

## 11. Remaining Risks

1. **Unprotected Root Account without MFA (`Critical`):** Root user compromise would grant unrestricted control over billing, IAM Identity Center, and all AWS resources until Root MFA is enabled in AWS Console.
2. **Absence of Multi-Region Audit Trail (`High`):** Without an active CloudTrail + CloudWatch alarm pipeline, historical API forensics and real-time root-login/IAM-change alerting remain unavailable.
3. **IAM Password Policy Default (`Medium`):** Direct IAM user creation (if any IAM users are created outside SSO) lacks minimum 14-character complexity/reuse enforcement until an account password policy is set.

---

## 12. Evidence File Locations

- **Baseline Assessment Reports (untouched):**
  - `reports/before/prowler/prowler-output-<account-id>-20261216054631.csv`
  - `reports/before/prowler/prowler-output-<account-id>-20261216054631.html`
  - `reports/before/prowler/prowler-output-<account-id>-20261216054631.ocsf.json`
  - `reports/prowler/prowler-baseline-assessment.md`
- **Verification / After-Scan Reports:**
  - `reports/after/prowler/prowler-output-<account-id>-20261216154917.csv`
  - `reports/after/prowler/prowler-output-<account-id>-20261216154917.html`
  - `reports/after/prowler/prowler-output-<account-id>-20261216154917.ocsf.json`
  - `reports/after/prowler/prowler-after-terminal.txt`

---

## 13. Conclusion

The A5 Prowler Cloud Security Posture Assessment verified least-privilege IAM Identity Center SSO authentication (`ViewOnlyAccess` + `SecurityAudit`) and generated reproducible CSV, HTML, and JSON-OCSF evidence across `201` AWS checks (`34 PASS`, `38 FAIL`) in both `reports/before/prowler/` and `reports/after/prowler/`. Zero unapproved cloud mutations or paid AWS resources were introduced, EC2 security checks remain `3/3 PASS`, and prioritized manual remediation guidance is documented for the account owner.
