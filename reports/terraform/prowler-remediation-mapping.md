# Prowler-to-Terraform Remediation Mapping (`reports/terraform/prowler-remediation-mapping.md`)

Cross-reference of all **38 failed checks** (`19` IAM, `15` CloudWatch, `3` CloudTrail, `1` VPC) from `reports/after/prowler/prowler-output-966765630603-20261216154917.csv` (`Prowler 5.56.0`, Account `966765••••03`, `ap-south-1`) against our hardened `terraform/` codebase (`Plan: 39 to add, 0 to change, 0 to destroy`).

> **Scope & Safety Boundary:** Terraform code was validated offline and planned read-only via `prowler-audit`. `terraform apply` was **not** executed, and no live AWS IAM, Identity Center, Root, CloudTrail, or CloudWatch resources were altered.

---

## 1. Prowler Failed Checks vs. Terraform Coverage Mapping

| Prowler Check ID | Severity | Finding Description | Addressable by App Terraform? | Relevant File | Proposed Fix | Implemented in Local HCL? | New Prowler Scan Needed? |
|---|---|---|---|---|---|---|---|
| `iam_root_mfa_enabled` | Critical | Root account lacks MFA | **No** (Account root credential) | N/A | Account owner enables MFA on root user in AWS Console | **No** (Account-owner Console action) | Yes, after Console fix |
| `iam_root_hardware_mfa_enabled` | Critical | Root account lacks hardware MFA | **No** (Account root credential) | N/A | Account owner enrolls hardware FIDO2/TOTP key in AWS Console | **No** (Account-owner Console action) | Yes, after Console fix |
| `iam_aws_attached_policy_no_administrative_privileges` | Critical | SSO `AdministratorAccess` managed policy exists in IAM | **No** (AWS IAM Identity Center managed) | N/A | Governance / AWS Organizations Identity Center review; Terraform `iam.tf` creates only scoped least-privilege EC2 S3 policy | **No** (Pre-existing SSO permission set outside repo IaC) | Only if SSO permission sets change |
| `iam_role_cross_service_confused_deputy_prevention` *(5 roles)* | High | Organizations / Identity Center service roles (`AccountFullAccessRole`, `AWSManaged*`) lack `aws:SourceAccount` in AWS-managed trust policy | **Partial** (account-wide Org roles: No; **repo IAM roles: Yes**) | `terraform/network.tf` (`aws_iam_role.vpc_flow_logs`), `terraform/iam.tf` | Added `aws:SourceAccount = data.aws_caller_identity.current.account_id` condition to `vpc-flow-logs.amazonaws.com` trust policy; existing `AWSManaged*` roles cannot be edited in app Terraform | **Yes for new VPC Flow Logs role**; No for pre-existing AWS Organizations roles | Yes (for repo resources after future deploy) |
| `cloudtrail_multi_region_enabled` | High | No multi-region CloudTrail trail enabled | **Possible** (Account baseline logging) | Future account-security module (not `terraform/`) | Provision encrypted, multi-region CloudTrail S3 trail if authorized | **No** (Excluded intentionally to avoid recurring log/S3 charges in student account) | Yes, if enabled |
| `cloudtrail_multi_region_enabled_logging_management_events` | Low | No CloudTrail trail logs management read/write events | **Possible** (Account baseline logging) | Future account-security module | Enable management event selectors alongside CloudTrail | **No** (Dependent on CloudTrail provisioning decision) | Yes, if enabled |
| `cloudtrail_bedrock_logging_enabled` | Medium | CloudTrail Bedrock API data events not enabled | **Possible** | Out of scope (LoanTracker uses MERN, not Amazon Bedrock) | N/A unless Bedrock is adopted | **No** (Unused service; avoids unnecessary cost) | No |
| `cloudwatch_log_metric_filter_*` / `cloudwatch_changes_to_*` *(15 checks)* | Medium | 15 CIS CloudWatch Log metric filters and SNS alarms missing (root login, IAM/CloudTrail/VPC/NACL/SG/KMS changes, auth failures) | **Possible** (Requires active CloudTrail -> CloudWatch Logs destination) | `terraform/network.tf` (`aws_cloudwatch_log_group.vpc_flow_logs`) | Note: `terraform/` provisions a CloudWatch Log Group (`retention_in_days = 365`, tunable to `30`) for VPC Flow Logs, whereas CIS metric filters require CloudTrail log delivery + SNS subscriptions | **No** (CloudTrail + 15 metric alarms incur recurring CloudWatch/SNS charges) | Yes, if CIS monitoring baseline is authorized |
| `iam_password_policy_*` *(7 checks: min length 14, uppercase, lowercase, number, symbol, reuse 24, expiry 90d)* | 6 Medium, 1 Low | No account IAM password policy set (`NoSuchEntity`) | **Technical Yes / Governance Restricted** | N/A (do not mutate live account IAM unapproved) | Operator configures `aws iam update-account-password-policy` in AWS Console or explicit account-baseline module after approval | **No** (Blocked from unapproved live AWS IAM mutation) | Yes, after Console/admin fix |
| `iam_role_access_not_stale_to_bedrock` *(3 findings)* | Medium | Unused Bedrock permissions on existing roles | **No** (Account pre-existing roles) | N/A | Trim unused Bedrock policies on existing AWS roles if unused | **No** (Existing account roles outside Terraform state) | Yes, after Console cleanup |
| `iam_support_role_created` | Low | No IAM role with `AWSSupportAccess` | **Technical Yes / Scope Excluded** | Future account-governance module | Create support role via AWS Console or explicit governance module if needed | **No** (Account-level governance outside LoanTracker app host) | Yes, if created |
| `vpc_different_regions` | Medium | Pre-existing default VPC exists only in one region (`ap-south-1`) | **Architectural Choice** | `terraform/network.tf` | Deliberately targets single-region `ap-south-1`; multi-region VPCs add unnecessary cost for student workload | **No** (Intentional single-region student scope) | No |

---

## 2. Checkov Verification Summary (After Security & Variable Fixes)

Scanned with `bridgecrew/checkov:latest` (`v3.4.15`) against `/tf` after all fixes:
- **Passed Checks:** `111`
- **Failed Checks:** `5`
- **Skipped Checks:** `0`
- **Fixed in This Review:**
  - Region & AZ mismatch (`us-east-1` / `us-east-1a` -> `ap-south-1` / `ap-south-1a` aligned with `prowler-audit`).
  - Moved `aws_instance.app_server` into `aws_subnet.private.id` (`associate_public_ip_address = false`), removed all SSH (`22`) ingress rules, and added `AmazonSSMManagedInstanceCore` + 3 SSM Interface VPC Endpoints (`ssm`, `ssmmessages`, `ec2messages`) + `$0` S3 Gateway Endpoint + conditional `enable_nat_gateway = false` toggle.
  - Hardcoded stale `ami-0c02fb55956c7d316` replaced with regional dynamic `data "aws_ami" "amazon_linux_2023"` (`ami-03e774e57598ff6d2` in `ap-south-1`).
  - Hardcoded documentation CIDRs `203.0.113.10/32` purged from `variables.tf` and `terraform.tfvars.example`; `app_trusted_cidr` defaults to `null` (fail-closed) and rejects RFC 5737 test ranges.
  - Placeholder S3 bucket `"loantracker-dev-documents-placeholder-001"` replaced with deterministic globally unique `loantracker-dev-documents-966765630603-ap-south-1`, plus `$0` `aws_s3_bucket_lifecycle_configuration` (resolving Checkov `CKV2_AWS_61`).
  - Added `aws:SourceAccount` confused-deputy condition to `aws_iam_role.vpc_flow_logs`, `s3:GetObject`/`s3:PutObject` object-ARN scoping in `iam.tf`, EC2 `disable_api_termination = true`, and stateful/Atlas-compatible ephemeral TCP (`32768-65535`) & MongoDB (`27017`) NACL rules without triggering `CKV_AWS_231`.
- **Remaining 5 Checkov Checks (Kept Unsuppressed for Cost Control):**
  1. `CKV_AWS_158` (`aws_cloudwatch_log_group.vpc_flow_logs`): Uses default AWS encryption instead of a customer-managed KMS CMK (`~$1/month`).
  2. `CKV_AWS_145` (`aws_s3_bucket.documents`): Uses `AES256` SSE-S3 with Bucket Key instead of a KMS CMK (`~$1/month`).
  3. `CKV_AWS_144` (`aws_s3_bucket.documents`): Cross-region S3 replication omitted for single-region student sandbox.
  4. `CKV_AWS_18` (`aws_s3_bucket.documents`): Dedicated S3 server-access-logging bucket omitted to avoid extra S3 bucket management/storage cost.
  5. `CKV2_AWS_62` (`aws_s3_bucket.documents`): S3 bucket event notifications (SNS/SQS/Lambda) not needed before app integration.
