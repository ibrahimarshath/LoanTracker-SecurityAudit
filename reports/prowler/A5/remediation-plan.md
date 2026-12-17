# Artefact 5 (A5) – Complete Prowler Findings Analysis & Prioritized Remediation Plan

- **Account:** `966765••••03` (`Organization: o-x••••f9l6`, Management Account)
- **Region:** `ap-south-1`
- **Scanner & Profile:** `Prowler 5.56.0` via read-only IAM Identity Center SSO (`prowler-audit` → `AWSReservedSSO_ProwlerAudit_<sso-hash>`, `ViewOnlyAccess` + `SecurityAudit`)
- **Baseline Full-Service Evidence (`reports/prowler/A5/before/`):**
  - `prowler-output-<account-id>-20261217123321.csv`
  - `prowler-output-<account-id>-20261217123321.ocsf.json`
  - `prowler-output-<account-id>-20261217123321.html`
  - `prowler-full-baseline-terminal.txt`

---

## 1. Baseline Scan Comparison & Counts

| Metric | User Prior Scan Note | Verified Full Baseline (`2026-12-17 12:33 UTC`) | Delta Explanation |
|---|---:|---:|---|
| **Checks Executed** | `680` | `680` | Identical full-service scan scope (`ap-south-1`) |
| **Evaluated Resource Findings** | `104` (`56` fail, `48` pass) | `109` (`55` fail, `49` pass, `5` manual) | Virtual Root MFA (`iam_root_mfa_enabled`) is now **PASS** |
| **Critical Failures** | `3` | `3` | `2` IAM + `1` Organizations |
| **High Failures** | `11` | `12` | `+1` (`iam_avoid_root_usage` triggered after Root login today) |
| **Medium Failures** | `32` | `30` | Updated resource count across Bedrock/IAM/CW |
| **Low Failures** | `10` | `10` | Identical (`accessanalyzer`, `backup`, `bedrock`, `cloudtrail`, `iam`×2, `org`, `sagemaker`×3) |

### Service-Wise Breakdown (`2026-12-17` Baseline CSV)

| Service | PASS | FAIL | MANUAL | Failure Severities | Primary Root Cause |
|---|---:|---:|---:|---|---|
| `iam` | `31` | `18` | `0` | `2C, 6H, 8M, 2L` | Missing password policy (`7`), support role (`1`), root hardware MFA/usage (`2`), `/managed/*` & service-linked roles (`8`) |
| `cloudwatch` | `1` | `15` | `0` | `15M` | Missing CIS CloudWatch Logs metric filters & alarms |
| `cloudtrail` | `0` | `3` | `0` | `1H, 1M, 1L` | No multi-region trail (`2`) + unused Bedrock API trail (`1`) |
| `organizations` | `2` | `3` | `0` | `1C, 1M, 1L` | Trusted delegated admin `4397••••4841` not in Prowler allowlist (`1C`); AI opt-out & tag policies unset (`2`) |
| `bedrock` | `1` | `3` | `0` | `2M, 1L` | Unused AI service (no Bedrock workloads deployed in LoanTracker) |
| `sagemaker` | `6` | `3` | `0` | `3L` | Unused ML service (Clarify, Model Monitor, Model Registry) |
| `guardduty` | `0` | `2` | `0` | `2H` | Paid threat detection service disabled |
| `securityhub` | `0` | `2` | `0` | `2H` | Paid CSPM aggregator disabled |
| `config` | `0` | `2` | `0` | `1H, 1M` | Paid Config recorder & org aggregator disabled |
| `inspector2` | `0` | `1` | `0` | `1M` | Paid vulnerability scanner disabled |
| `vpc` | `0` | `1` | `0` | `1M` | Single-region student sandbox VPC (`ap-south-1` only) |
| `accessanalyzer` | `0` | `1` | `0` | `1L` | Free IAM External Access Analyzer not created yet |
| `backup` | `0` | `1` | `0` | `1L` | Backup vault not created yet |
| `ec2`, `emr`, `eventbridge`, `bedrockagentcore`, `resourceexplorer2`, `account`, `kms` | `8` | `0` | `5` | `0` | Clean (`PASS` or account contact/KMS `MANUAL`) |

---

## 2. Prioritized Findings Analysis & Remediation Plan

> **IAM Permission Requirement:** `prowler-audit` (`SecurityAudit` + `ViewOnlyAccess`) is strictly **read-only**. Applying AWS remediations requires either AWS Console Root/Management Admin login or an authorized AWS IAM Identity Center admin profile (which must only be used after explicit student approval).

### Tier 1 – CRITICAL (`3` Findings)

| # | Check ID | Service / Resource | Security Risk | Classification & Remediation Plan | Cost | App Impact |
|---|---|---|---|---|---|---|
| C1 | `iam_aws_attached_policy_no_administrative_privileges` | `iam` — `arn:aws:iam::aws:policy/AdministratorAccess` on `AccountFullAccessRole` (`/managed/`) | Full `*:*` administrative privilege increases blast radius if assumed. | **AWS-Managed Org Role (Do Not Delete):** `AccountFullAccessRole` is created by AWS Organizations Account Management (`/managed/`). Deleting or stripping it can break AWS Organizations member-account delegation. Restrict human/daily work to scoped SSO roles (`ProwlerAudit` / least-privilege dev role) and document exception rather than deleting AWS-managed `/managed/` roles. | `$0` | None if preserved; **High** breakage risk if deleted |
| C2 | `iam_root_hardware_mfa_enabled` | `iam` — Root user (`arn:aws:iam::966765••••03:mfa`) | Virtual MFA protects root against password compromise (`iam_root_mfa_enabled` = `PASS`), but lacks phishing-resistant hardware FIDO2 token. | **Console Hardware Exception / Documented Risk:** Requires buying & enrolling a physical hardware MFA/FIDO2 device in AWS Console (Root). Virtual MFA is already active with `0` root access keys (`AccountAccessKeysPresent: 0`). | Hardware key (`~$25–$55`) | None |
| C3 | `organizations_delegated_administrators` | `organizations` — `o-x••••f9l6` (`4397••••4841`) | Untrusted delegated administrator accounts could alter org-wide Identity/security settings. | **False Positive / Allowlist Verification:** Verified via `aws organizations list-delegated-administrators` that `4397••••4841` (`Identity Delegated Admin`, same email) is your own IAM Identity Center delegated admin account. Configure `organizations_trusted_delegated_admins: ["4397••••4841"]` in Prowler config (`config.yaml`) and verify via `aws organizations list-delegated-services-for-account` — **do NOT deregister without confirming IdC dependencies**. | `$0` | Breaking if deregistered; **None** when allowlisted |

---

### Tier 2 – HIGH (`12` Findings)

| # | Check ID | Service / Resource | Security Risk | Classification & Remediation Plan | Cost | App Impact |
|---|---|---|---|---|---|---|
| H1 | `cloudtrail_multi_region_enabled` | `cloudtrail` — `ap-south-1` (`trail`) | Without CloudTrail, API calls, IAM edits, and root logins leave zero audit forensics trail. | **Actionable (Approval Needed):** Provision a multi-region CloudTrail trail (`loantracker-audit-trail`) logging management events to an encrypted, versioned, public-blocked S3 bucket (plus optional CloudWatch Log Group if metric alarms are approved). | `$0` for first copy of management events in Trail + pennies/GB for S3 logs | None |
| H2 | `iam_avoid_root_usage` | `iam` — `root` (`0 days ago`) | Routine root sign-ins expose the highest-privilege credential. | **Operational Fix:** Stop signing into Root (last used today to enable Virtual MFA). Re-scanning after >24h with SSO admin role clears this automatically. | `$0` | None |
| H3–H7 | `iam_role_cross_service_confused_deputy_prevention` *(5 roles)* | `iam` — `/managed/`: `AWSManagedBudgetsSpendLimitManagementRole`, `AWSManagedIdCManagementRole`, `AWSManagedSettingsAdminRole`, `AWSManagedSettingsReadOnlyRole`, `AccountFullAccessRole` | Service trust policies missing `aws:SourceAccount` / `aws:SourceArn` conditions. | **AWS Organizations / Managed Roles (Do Not Mutate Blindly):** All 5 roles live under `/managed/` and are governed by AWS Account/Budgets/IdC delegation. Manually editing AWS-managed `/managed/` trust policies can desync Control Tower / Identity Delegated Admin. Document as vendor-managed exception (while Terraform `network.tf` enforces `aws:SourceAccount` on all customer-defined service roles). | `$0` | Risk of breaking org automation if edited |
| H8–H9 | `guardduty_is_enabled`, `guardduty_delegated_admin_enabled_all_regions` | `guardduty` — `ap-south-1` | No continuous ML threat detection on CloudTrail, DNS, or VPC flow logs across regions. | **Paid Enterprise Security Service (Approval Needed):** Requires org-wide GuardDuty delegated admin + detectors across all regions. Has a 30-day free trial, then ongoing per-GB/event fees. | Recurring (`30-day trial`, then paid) | None |
| H10–H11 | `securityhub_enabled`, `securityhub_delegated_admin_enabled_all_regions` | `securityhub` — `ap-south-1` | No centralized AWS CSPM dashboard or delegated org hub across regions. | **Paid Enterprise Security Service (Approval Needed):** 30-day free trial, then per-finding ingestion & standard check fees (also recommends AWS Config enabled). | Recurring (`30-day trial`, then paid) | None |
| H12 | `config_delegated_admin_and_org_aggregator_all_regions` | `config` — `ap-south-1` | No org-wide resource configuration history/aggregator. | **Paid Service (Approval Needed):** AWS Config bills per recorded configuration item across regions/accounts immediately (`no permanent free tier`). | Paid (`$0.003`/item recorded) | None |

---

### Tier 3 – MEDIUM (`30` Findings)

| # | Check ID(s) | Service / Resource | Security Risk | Classification & Remediation Plan | Cost | App Impact |
|---|---|---|---|---|---|---|
| M1–M6 | `iam_password_policy_expires_passwords_within_90_days_or_less`, `minimum_length_14`, `number`, `reuse_24`, `symbol`, `uppercase` *(6 checks)* | `iam` — `password-policy` | Any future IAM user would lack length/complexity/rotation protections (`NoSuchEntity`). | **Actionable Free Fix:** Run `aws iam update-account-password-policy` with `--minimum-password-length 14`, upper/lower/number/symbol, `max-password-age 90`, `password-reuse-prevention 24`. | `$0.00` | Zero (account uses SSO) |
| M7–M21 | `cloudwatch_changes_to_*` & `cloudwatch_log_metric_filter_*` *(15 CIS checks)* | `cloudwatch` — `ap-south-1` `log-group` | Missing real-time alarms on root login, IAM/CloudTrail/VPC/NACL/SG/KMS changes, auth failures, S3 policies. | **Actionable if CloudTrail + Log Group Approved:** Requires CloudTrail streaming management events to a CloudWatch Log Group, 1 SNS topic, 15 metric filters, and 15 CloudWatch Alarms (can be authored cleanly in an optional Terraform module!). | First 10 CW alarms `$0`; alarms 11–15 `~$0.50/mo` + CloudWatch log ingestion >5 GB Free Tier | None |
| M22 | `config_recorder_all_regions_enabled` | `config` — `recorder` | No continuous resource state recording. | **Paid Service (Approval Needed):** Same as H12 (`$0.003`/configuration item). | Paid | None |
| M23 | `inspector2_is_enabled` | `inspector2` — `ap-south-1` | No managed AWS Inspector v2 scanning (`0` EC2/ECR resources currently deployed). | **Paid Service / Redundant with Trivy:** Currently `0` EC2/ECR workloads in AWS; A2 already uses Trivy (`0` CVEs). 15-day trial then paid if workloads launch. | Paid post-trial | None |
| M24 | `organizations_opt_out_ai_services_policy` | `organizations` — `o-x••••f9l6` | Child accounts not blocked by org-level AI data opt-out policy. | **Actionable Free Fix:** Enable `AISERVICES_OPT_OUT_POLICY` at Org root and attach org-wide `optOut` policy with child override prevention (`@@none`). | `$0.00` | Zero |
| M25–M27 | `bedrock_guardrails_configured`, `bedrock_model_invocation_logging_enabled`, `cloudtrail_bedrock_logging_enabled` *(3 checks)* | `bedrock` / `cloudtrail` | Bedrock governance/logging absent. | **Non-Applicable:** LoanTracker does not use Amazon Bedrock; creating Bedrock guardrails or logging adds unused complexity/cost for no AI workload. | N/A | N/A |
| M28–M29 | `iam_role_access_not_stale_to_bedrock` *(2 roles)* | `iam` — `AWSServiceRoleForSupport`, `AccountFullAccessRole` | Broad AWS service-linked / org admin roles never called Bedrock. | **Non-Actionable AWS-Managed Roles:** `AWSServiceRoleForSupport` is an immutable AWS service-linked role; `AccountFullAccessRole` is `/managed/`. Neither should be modified. | `$0` | Breakage risk if edited |
| M30 | `vpc_different_regions` | `vpc` — `ap-south-1` | Account only has default VPC in 1 region. | **Intentional Single-Region Scope:** Creating extra multi-region VPCs is out of scope for single-region student `ap-south-1` architecture. | `$0` | N/A |

---

### Tier 4 – LOW (`10` Findings)

| # | Check ID | Service / Resource | Security Risk | Classification & Remediation Plan | Cost | App Impact |
|---|---|---|---|---|---|---|
| L1 | `accessanalyzer_enabled` | `accessanalyzer` — `ap-south-1` | External cross-account/public resource policies not continuously analyzed. | **Actionable Free Fix:** Create an External Access Analyzer (`--type ACCOUNT`) in `ap-south-1` (`$0.00`). | `$0.00` | Zero |
| L2 | `iam_support_role_created` | `iam` — `AWSSupportAccess` | No dedicated role for AWS Support incident handling. | **Actionable Free Fix:** Create `LoanTrackerSupportRole` with MFA-required trust condition and `arn:aws:iam::aws:policy/AWSSupportAccess`. | `$0.00` | Zero |
| L3 | `iam_password_policy_lowercase` | `iam` — `password-policy` | Missing lowercase character requirement. | **Actionable Free Fix:** Included automatically with M1–M6 (`$0.00`). | `$0.00` | Zero |
| L4 | `cloudtrail_multi_region_enabled_logging_management_events` | `cloudtrail` — `ap-south-1` | Management read/write events not logged by CloudTrail. | **Actionable with H1:** Resolved automatically when multi-region CloudTrail trail is enabled. | Included in H1 | Zero |
| L5 | `organizations_tags_policies_enabled_and_attached` | `organizations` — `o-x••••f9l6` | Standardized tagging (`Environment`, `Project`) not enforced at Org level. | **Actionable Free Fix:** Enable `TAG_POLICY` and attach baseline tag policy at Org root `o-x••••f9l6` (`$0.00`). | `$0.00` | Zero |
| L6 | `backup_vaults_exist` | `backup` — `ap-south-1` | No backup vault defined in region. | **Actionable Free Vault ($0 empty):** Create an encrypted Backup Vault (`aws backup create-backup-vault`) (`$0` until snapshots are stored). | `$0.00` while empty | Zero |
| L7–L10 | `bedrock_prompt_management_exists`, `sagemaker_clarify_exists`, `sagemaker_models_monitor_enabled`, `sagemaker_models_registry_in_use` *(4 checks)* | `bedrock` / `sagemaker` | ML/AI prompt & SageMaker governance checks absent. | **Non-Applicable:** LoanTracker has zero Bedrock or SageMaker workloads; provisioning fake ML pipelines solely for scanner score is out of scope. | Would incur ML fees | N/A |

---

## 3. Recommended Approval Packages

1. **Package A – Zero-Cost Immediate Hardening (`$0.00/month`, resolves 13 findings + 1 allowlisted false positive):**
   - IAM Password Policy (`7` checks: `6 Medium + 1 Low`)
   - IAM Support Role (`1 Low`)
   - IAM External Access Analyzer (`1 Low`, `ACCOUNT` type)
   - AWS Organizations AI Services Opt-Out Policy + Tag Policy (`1 Medium + 1 Low`)
   - AWS Backup Vault (`1 Low`, empty encrypted vault `$0`)
   - Prowler Trusted Delegated Admin Allowlist (`1 Critical`: `4397••••4841`) + >24h Root inactivity (`1 High`: `iam_avoid_root_usage`)
2. **Package B – Free-Tier + Low-Cost Audit Logging & Alarms (`~$0.50/month` for alarms 11–15 + S3/CW Logs pennies, resolves 17 additional findings):**
   - Multi-Region CloudTrail (`1 High + 1 Low`) streaming management events to an encrypted S3 bucket + CloudWatch Log Group (`retention = 30 days`) + 15 CIS CloudWatch Metric Filters & Alarms (`15 Medium`) + 1 SNS topic.
3. **Package C – Documented Exceptions & Paid Services (`16`–`23` checks kept documented without unnecessary charges/breakage):**
   - Non-applicable Bedrock (`4`) & SageMaker (`3`), single-region VPC (`1`), Root Hardware MFA (`1 Critical` — Virtual MFA active), AWS-managed `/managed/*` & service-linked IAM roles (`1 Critical + 5 High + 2 Medium`), and optional paid enterprise services (`GuardDuty`, `Security Hub`, `AWS Config`, `Inspector2` = `4 High + 2 Medium` unless free-trial activation is explicitly approved).

---

## 4. Complete 109-Finding Classification Cross-Reference

- **Full Row-by-Row Breakdown (`6` Categories):** See [prowler-findings-classification.md](./prowler-findings-classification.md) covering all `109` evaluated findings (`13` zero-cost remediable, `25` paid AWS services/hardware, `8` AWS-managed roles, `9` false positives / not applicable, `5` manual checks, `49` verified compliant). Notice `prowler-audit` is strictly read-only (`SecurityAudit` + `ViewOnlyAccess`), so all AWS mutations remain withheld under the `₹0` policy; `iam_avoid_root_usage` clears automatically after >24h using SSO, whereas the remaining `12` zero-cost IAM/Org/AccessAnalyzer/Backup changes require authorized admin write approval.
- **Compliance Frameworks Preserved:** Baseline folder `reports/prowler/A5/before/compliance/` retains `56` Prowler compliance CSV/JSON outputs unmodified for historical audit traceability.
