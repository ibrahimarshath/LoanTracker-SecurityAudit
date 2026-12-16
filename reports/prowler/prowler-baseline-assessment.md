# Artefact 5 (A5) – Cloud Security Posture Baseline Assessment (Prowler)

*Cybersecurity Sprint 2 – Cloud-Native Security & Container Hardening | Atria University*

> **Read-Only Baseline Notice:** This baseline Prowler scan was executed in read-only mode using temporary IAM Identity Center SSO credentials (`ProwlerAudit`). No AWS resources were modified, no remediations were applied yet, and no Terraform infrastructure was deployed.

---

## 1. A5 Objective

To assess the live AWS cloud security posture of the authorized LoanTracker training/sandbox AWS account using **Prowler** (Cloud Security Posture Management / CSPM), establish a verified baseline across IAM, EC2, VPC, S3, CloudTrail, and CloudWatch before applying any cloud-side changes, and preserve raw CSV, HTML, JSON-OCSF, and compliance evidence under `reports/before/prowler/`.

---

## 2. What Prowler Is

Prowler is an open-source Cloud Security Posture Management (CSPM) tool that evaluates live AWS accounts against security best practices and compliance benchmarks (such as CIS AWS Foundations). While **Checkov (A4)** inspects intended Terraform configuration code locally before deployment, **Prowler (A5)** inspects the actual live AWS control plane to detect active misconfigurations, account-level security gaps, and configuration drift.

---

## 3. AWS Account and Region Scope

| Scope Attribute | Value / Observation |
|---|---|
| **AWS Account Scope** | Authorized sandbox/management account (`<REDACTED-ACCOUNT-ID>`) |
| **Requested Assessment Region** | `ap-south-2` (Asia Pacific – Hyderabad) |
| **Actual Verified Region Assessed** | `ap-south-1` (Asia Pacific – Mumbai) |
| **Reason for Region Adjustment** | `aws ec2 describe-regions` showed `ap-south-2` (`not-opted-in`) on the account, causing `AuthFailure` on `ap-south-2` API calls, whereas `[profile prowler-audit]` was configured for `ap-south-1` (`opt-in-not-required`). Baseline scan was executed against `ap-south-1` with explicit user approval. |
| **IAM Identity Center (`sso_region`)** | `us-east-1` |
| **Provisioned Lab Workloads** | No custom EC2 instances or S3 buckets were deployed yet (`ec2` contains only the default VPC security group; `s3 list-buckets` returned `[]`). |

*Sensitive account numbers, SSO portal URLs, user email identifiers, and temporary credentials are intentionally omitted from this report.*

---

## 4. Authentication Method – IAM Identity Center and SSO

- Authentication uses **AWS IAM Identity Center (SSO)** via the local AWS CLI v2 (`aws-cli/2.43.7`) profile `prowler-audit`.
- Verified caller identity (`aws sts get-caller-identity --profile prowler-audit`) assumed the IAM Identity Center role `AWSReservedSSO_ProwlerAudit_<suffix>` corresponding to the `ProwlerAudit` permission set (`SecurityAudit` + `ViewOnlyAccess` read-only auditing permissions).
- Temporary STS credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`) were exported at runtime into ephemeral PowerShell environment variables via `aws configure export-credentials --profile prowler-audit --format process`, passed only to the Prowler container (`--rm`), and cleared immediately after execution. No root credentials or permanent IAM access keys were used or stored.

---

## 5. Prowler Version

- **Docker Image:** `prowlercloud/prowler:latest` (Digest: `sha256:42aac4ce978c46ea4c82ad6db8fa0956292082b9ba7e24a74afd7ef463380b5f`)
- **Prowler Version:** `5.56.0`
- **Same Version Policy:** Version `5.56.0` must also be used for the future post-remediation (`reports/after/prowler/`) assessment to ensure an apples-to-apples comparison.

---

## 6. Services Assessed

Six AWS services specified for A5 were targeted (`--services iam ec2 vpc s3 cloudtrail cloudwatch`):

- `iam` (Global AWS Identity and Access Management checks)
- `ec2` (EC2 account settings and security groups in `ap-south-1`)
- `vpc` (VPC topology in `ap-south-1`)
- `s3` (S3 buckets / storage checks)
- `cloudtrail` (Audit logging configuration in `ap-south-1`)
- `cloudwatch` (Monitoring, cross-account sharing, and CloudTrail metric filters/alarms in `ap-south-1`)

---

## 7. Baseline Scan Execution

- **Total Checks Executed by Prowler (`5.56.0`):** `201/201` completed in `51.7s` (`PROWLER_RC=3`, standard exit code indicating `FAIL` findings exist; `0` permission-denied execution errors).
- **Scanner Config Note:** Prowler ran with default `Scanning unused services and resources: False`. Because `s3` currently has `0` buckets in the account (`list-buckets = []`), Prowler skipped unused `s3` resource checks cleanly rather than fabricating synthetic S3 findings.
- **Output Formats Generated:** `csv`, `html`, `json-ocsf` (plus Prowler's default `compliance/` CSV exports) under `reports/before/prowler/`.

---

## 8. Actual Findings Summary

### Overall Baseline Summary

| Metric | Actual Count | Percentage |
|---|---:|---:|
| **Total Evaluated Findings** | **72** | `100%` |
| **Failed Checks (`FAIL`)** | **38** | `52.78%` |
| **Passed Checks (`PASS`)** | **34** | `47.22%` |
| **Manual Checks (`MANUAL`)** | **0** | `0%` |
| **Muted Checks (`MUTED`)** | **0** | `0%` |

### Severity Distribution (`FAIL` Findings Only — 38 Total)

| Severity | Failed Count |
|---|---:|
| **Critical** | 3 |
| **High** | 6 |
| **Medium** | 26 |
| **Low** | 3 |
| **Total Failed** | **38** |

### Service-Wise Assessment Breakdown

| AWS Service | Passed (`PASS`) | Failed (`FAIL`) | Critical | High | Medium | Low | Notes |
|---|---:|---:|---:|---:|---:|---:|---|
| `iam` | 30 | 19 | 3 | 5 | 9 | 2 | Global IAM checks (root MFA, policies, password policy, service roles) |
| `cloudwatch` | 1 | 15 | 0 | 0 | 15 | 0 | 1 pass (`cloudwatch_cross_account_sharing_disabled`); 15 missing log metric filters/alarms |
| `cloudtrail` | 0 | 3 | 0 | 1 | 1 | 1 | No active multi-region CloudTrail trail logging management events |
| `ec2` | 3 | 0 | 0 | 0 | 0 | 0 | Default VPC SG & EC2 public AMI block passed (`3/3`) |
| `vpc` | 0 | 1 | 0 | 0 | 1 | 0 | `vpc_different_regions` (VPC present in one region only) |
| `s3` | 0 | 0 | 0 | 0 | 0 | 0 | `0` S3 buckets present in account; unused service skipped by default config |

---

## 9. Detailed Important Findings

### Critical & High Findings (All 9 Confirmed Critical/High Failures)

| # | Severity | Service | Check ID | Resource Name / Identifier | Observed Finding |
|---:|---|---|---|---|---|
| 1 | **Critical** | `iam` | `iam_root_mfa_enabled` | `<root_account>` (`arn:aws:iam::<ACCOUNT_ID>:root`) | Root account has credentials without MFA enabled (despite organizational root management being enabled). |
| 2 | **Critical** | `iam` | `iam_root_hardware_mfa_enabled` | `<root_account>` (`arn:aws:iam::<ACCOUNT_ID>:mfa`) | Root account does not have a hardware MFA device configured. |
| 3 | **Critical** | `iam` | `iam_aws_attached_policy_no_administrative_privileges` | `AdministratorAccess` (`arn:aws:iam::aws:policy/AdministratorAccess`) | `AdministratorAccess` (`*:*`) AWS-managed policy is attached in the account. |
| 4 | **High** | `cloudtrail` | `cloudtrail_multi_region_enabled` | Account trail scope (`ap-south-1`) | No CloudTrail trails enabled with active logging were found. |
| 5–9 | **High** | `iam` | `iam_role_cross_service_confused_deputy_prevention` | `AccountFullAccessRole`, `AWSManagedBudgetsSpendLimitManagementRole`, `AWSManagedIdCManagementRole`, `AWSManagedSettingsAdminRole`, `AWSManagedSettingsReadOnlyRole` | Five service roles lack `aws:SourceArn` / `aws:SourceAccount` trust-policy conditions to prevent cross-service confused-deputy abuse. |

### Significant Medium & Low Findings by Security Domain

- **IAM Password Policy & Governance (`7` findings: `6` Medium, `1` Low):** Account IAM password policy does not enforce expiration `<= 90` days, minimum length `>= 14`, at least one number, symbol, uppercase, or lowercase character, or password reuse prevention (`24`), and no IAM support role has `AWSSupportAccess` attached (`iam_support_role_created`, Low).
  - *Passed IAM hygiene checks worth noting:* `iam_no_root_access_key` (**PASS**), `iam_avoid_root_usage` (**PASS**), and unused/stale user access key checks (**PASS**).
- **IAM Unused Bedrock Permissions (`3` Medium):** `iam_role_access_not_stale_to_bedrock` flagged unused Bedrock permissions on `AccountFullAccessRole`, `AWSReservedSSO_ProwlerAudit_<suffix>`, and `AWSServiceRoleForSupport`.
- **EC2 & Networking (`ec2`: `3` PASS, `0` FAIL; `vpc`: `1` Medium FAIL):** Only the default security group currently exists in `ap-south-1` (`ec2_securitygroup_from_launch_wizard` and `ec2_ami_account_block_public_access` passed; no unrestricted SSH `0.0.0.0/0` SG currently exists in AWS). `vpc_different_regions` (Medium) notes VPCs exist in only a single region (`ap-south-1`).
- **CloudTrail & CloudWatch Monitoring (`cloudtrail`: `3` FAIL; `cloudwatch`: `15` Medium FAIL):** Beyond `cloudtrail_multi_region_enabled` (High), `cloudtrail_bedrock_logging_enabled` (Medium) and `cloudtrail_multi_region_enabled_logging_management_events` (Low) failed due to absent CloudTrail logging. Because CloudTrail is not streaming to CloudWatch Logs, all `15` CIS CloudWatch metric-filter/alarm checks failed (root usage, unauthorized API calls, sign-in without MFA, authentication failures, IAM/S3/KMS/CloudTrail/Config/Organizations/VPC/NACL/RouteTable/Gateway/SG change alarms).
- **S3 (`0` evaluated findings):** No S3 buckets exist in the account yet (`aws s3api list-buckets` returned `[]`), so S3 public access block, default encryption, and versioning cannot be verified against a live bucket until an assessment bucket exists (or `--services s3` is evaluated after creating an authorized lab bucket).

---

## 10. Potential Security Impact

- **Root Account Takeover Exposure (`iam_root_mfa_enabled`):** Without MFA on the root account, compromise of the root email/password grants unrestricted control over the AWS account and Organizations configuration.
- **Unmonitored API & Configuration Activity (`cloudtrail_*`, `15` CloudWatch alarm checks):** Without an active multi-region CloudTrail trail and CloudWatch security alarms, unauthorized API calls, privilege escalations, security-group drift, or S3 policy changes occur silently without audit history or alerting.
- **Over-Privileged / Confused-Deputy Roles & Weak Password Policy:** Attached `AdministratorAccess` (`*:*`) widens blast radius if assumed/compromised, unmanaged service trust policies increase confused-deputy risk, and weak IAM password defaults would expose any future local IAM users (though SSO mitigates daily console logins).

---

## 11. Recommended Remediation (Not Yet Applied)

> **Preservation Notice:** Per A5 Stage 1 rules, no AWS changes have been executed yet. All actions below require explicit approval before execution.

1. **Enable Root MFA (Immediate — Critical):** Enable a hardware/virtual MFA device on the AWS root user (`Account security credentials -> Multi-factor authentication -> Assign MFA device`) while keeping root access keys absent.
2. **Enforce Least Privilege on Attached Policies (Critical / Medium):** Review where `AdministratorAccess` is attached (replacing with scoped permission sets/roles where feasible) and tighten password policy settings (`>= 14` chars, upper/lower/number/symbol, `24`-password history, `90`-day rotation) if local IAM users will ever exist.
3. **Enable Multi-Region CloudTrail & CloudWatch Alarms (High / Medium, Cost-Aware):** Before creating paid CloudTrail/CloudWatch Logs resources, review budget impact (`Example 11 Step 5`): enable a multi-region CloudTrail trail logging management events with log file validation, stream events to CloudWatch Logs, and configure priority security alarms (root usage, IAM policy changes, SG/NACL changes, console login without MFA).
4. **S3 & Lab Drift Demonstration (Optional Controlled A5 Lab):** To test live S3 and EC2 SG posture controls (`Examples 9 & 10`), provision an isolated unattached SG or empty test bucket in `ap-south-1` only with explicit authorization, scan before/after, and clean up afterward.

---

## 12. Evidence Report Locations

All baseline Prowler scan artefacts are saved intact under `reports/before/prowler/`:

- `reports/before/prowler/prowler-output-966765630603-20261216054631.csv` (`337,173` bytes — tabular check details)
- `reports/before/prowler/prowler-output-966765630603-20261216054631.html` (`242,245` bytes — interactive visual report)
- `reports/before/prowler/prowler-output-966765630603-20261216054631.ocsf.json` (`1,636,857` bytes — OCSF v1 JSON findings)
- `reports/before/prowler/compliance/` — Compliance framework CSV breakdowns auto-generated by Prowler `5.56.0`
- `reports/prowler/prowler-baseline-assessment.md` — This baseline assessment document

*(Sanitization Reminder: Raw CSV/HTML/OCSF files under `reports/before/prowler/` include the AWS account number and IAM Identity Center identity email/ARN. Review or sanitize/exclude raw exports before pushing publicly to GitHub.)*

---

## 13. Conclusion

The read-only Prowler `5.56.0` baseline scan succeeded cleanly against the authorized AWS account in `ap-south-1` using temporary `ProwlerAudit` SSO credentials (`201` checks executed, `0` permission errors). Across `72` evaluated findings, **`34` (`47.22%`) passed** and **`38` (`52.78%`) failed** (`3` Critical, `6` High, `26` Medium, `3` Low). Key priority risks are missing Root MFA, attached `AdministratorAccess`, missing CloudTrail logging, and `15` missing CloudWatch security metric filters/alarms, while S3 evaluated `0` buckets because no S3 buckets exist in the account yet. Baseline evidence is preserved under `reports/before/prowler/`, awaiting approval before performing any remediation or after-remediation scans.
