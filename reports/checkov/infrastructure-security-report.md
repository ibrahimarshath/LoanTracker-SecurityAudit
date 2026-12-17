# Artefact 4 (A4) – Infrastructure Security Assessment & Remediation Report (Checkov)

*Cybersecurity Sprint 2 – Cloud-Native Security & Container Hardening | Atria University*

> **Deployment Safety Notice:** All A4 checks were performed statically against `terraform/`. Neither `terraform apply` nor `terraform destroy` was executed, and **zero live AWS resources were provisioned**.

---

## 1. Student and Project Details

| Field | Details |
|---|---|
| **Student Name** | Ibrahim Arshath |
| **Student ID** | AU24UG-016 |
| **Project Name** | LoanTracker – Security Audit |
| **Application Architecture** | Containerized MERN Loan Tracker (`Final-app/` backend/frontend, MongoDB Atlas) |
| **GitHub Repository URL** | https://github.com/ibrahimarshath/LoanTracker-SecurityAudit.git |
| **Assessment Date** | `2026-12-17` (Baseline captured `2026-12-14`, final hardening & re-verification `2026-12-17`) |
| **Artefact** | A4 – Infrastructure Security Assessment Using Checkov (Baseline + Remediation) |

---

## 2. A4 Assessment Objective

To evaluate the LoanTracker AWS Terraform Infrastructure-as-Code (`terraform/`) using Checkov static policy analysis, capture baseline misconfiguration evidence across network, security group, compute, IAM, and storage configurations, implement least-privilege and defense-in-depth remediations, verify post-remediation scan improvements, and honestly document any remaining policy findings.

---

## 3. Checkov Tool and Version

- **Container Image:** `docker.io/bridgecrew/checkov:latest`
- **Image Digest:** `sha256:acd111fb24e3d81856817aa2fbd113f39f0d40fcc895fb7670e5421731a053bc`
- **Checkov Version:** `3.4.15` (`reports/checkov/checkov-version.txt`)
- **Terraform Version:** `Terraform v1.17.3` (`hashicorp/aws v6.75.0`)
- **Execution Mode:** Read-only bind mounts via Docker Desktop (`-v "${PWD}/terraform:/tf:ro"`)
- **Note on Severity Field:** Open-source Checkov `3.4.15` without a Prisma Cloud API key reports `"severity": null` in JSON output. Rather than inventing vendor severity labels, Checkov's `null` value is reported alongside the A4 Example 15 (`Likelihood × Impact`) risk classification.

---

## 4. Terraform Assessment Scope

Static analysis covers all Terraform configuration files inside `terraform/`:

- `versions.tf` and `provider.tf` — Terraform/AWS provider pins and region/default-tag configuration (no hardcoded credentials).
- `variables.tf` and `outputs.tf` — Input validation rules and resource ID/name outputs (`0` intentional or detected findings before and after).
- `network.tf` — VPC, default security group lockdown, VPC Flow Logs, IGW, public/private subnets, route tables, and public Network ACL.
- `security.tf` — Application host security group and ingress/egress rules.
- `compute.tf` — Future EC2 application host (`aws_instance.app_server`).
- `iam.tf` — EC2 assume-role policy, least-privilege inline role policy, and instance profile.
- `storage.tf` — Future LoanTracker documents S3 bucket, Public Access Block, AES-256 encryption, ownership controls, and versioning.

---

## 5. Baseline Assessment Results

Measured directly from `reports/before/checkov/before-report.json` (`checkov_version: 3.4.15`):

| Baseline Metric | Actual Count |
|---|---:|
| **Resources Scanned** | `28` |
| **Passed Checks** | `74` |
| **Failed Checks** | `15` |
| **Skipped Checks** | `0` |
| **Parsing Errors** | `0` |
| **Baseline Pass Rate** (`74 / (74 + 15) × 100`) | `83.15%` |

Baseline targeted single-file scans (`reports/checkov/*-report.txt`):
- `network-report.txt`: `Passed: 25, Failed: 5, Skipped: 0`
- `security-report.txt`: `Passed: 19, Failed: 2, Skipped: 0` (`CKV2_AWS_5` also failed in single-file mode because EC2 attachment lives in `compute.tf`)
- `compute-report.txt`: `Passed: 6, Failed: 1, Skipped: 0`
- `iam-report.txt`: `Passed: 12, Failed: 1, Skipped: 0`
- `storage-report.txt`: `Passed: 9, Failed: 7, Skipped: 0`

---

## 6. Detailed Baseline Findings

### Nine Controlled Baseline Findings

| ID | Policy ID | File | Resource Name | Baseline Issue | Risk Rating (Example 15) | Status After |
|---|---|---|---|---|---|---|
| `A4-N1` | `CKV2_AWS_11` | `network.tf` | `aws_vpc.main` | VPC Flow Logs missing | Medium (`4`) | **Remediated** |
| `A4-N2` | `CKV2_AWS_12` | `network.tf` | `aws_vpc.main` | Default VPC security group unrestricted | High (`6`) | **Remediated** |
| `A4-N3` | `CKV_AWS_130` | `network.tf` | `aws_subnet.public` | `map_public_ip_on_launch = true` | Medium (`4`) | **Remediated** |
| `A4-N4` | `CKV_AWS_232` | `network.tf` | `aws_network_acl_rule.public_ssh_ingress` | NACL SSH (`22`) open to `0.0.0.0/0` | High (`9`) | **Remediated** |
| `A4-N5` | `CKV_AWS_231` | `network.tf` | `aws_network_acl_rule.public_rdp_ingress` | NACL RDP (`3389`) open to `0.0.0.0/0` | High (`9`) | **Remediated** |
| `A4-SG1` | `CKV_AWS_24` | `security.tf` | `aws_vpc_security_group_ingress_rule.ssh_admin` | Security group SSH (`22`) open to `0.0.0.0/0` | High (`9`) | **Remediated** |
| `A4-EC1` | `CKV_AWS_8` | `compute.tf` | `aws_instance.app_server` | Root EBS volume `encrypted = false` | High (`6`) | **Remediated** |
| `A4-IAM1` | `CKV_AWS_355` | `iam.tf` | `aws_iam_role_policy.app_policy` | `s3:ListBucket` allowed on `Resource = "*"` | High (`6`) | **Remediated** |
| `A4-S3-1` | `CKV_AWS_53` | `storage.tf` | `aws_s3_bucket_public_access_block.documents` | `block_public_acls = false` (coupled with `CKV2_AWS_6`) | High (`6`) | **Remediated** |

### Additional Baseline S3 Checks Detected Natively on `storage.tf`

Checkov `3.4.15` also reported `CKV2_AWS_6` (coupled with `block_public_acls = false`) plus 5 broader S3 compliance checks (`CKV_AWS_18`, `CKV_AWS_144`, `CKV_AWS_145`, `CKV2_AWS_61`, `CKV2_AWS_62`) on `aws_s3_bucket.documents`.

---

## 7. Five Network Findings and Their Security Impact (`network.tf`)

| Finding | Policy ID | Resource | Security Impact |
|---|---|---|---|
| **Missing VPC Flow Logs** | `CKV2_AWS_11` | `aws_vpc.main` | No accepted/rejected IP flow telemetry is captured for forensics, lateral-movement detection, or anomaly auditing inside the VPC. |
| **Unrestricted Default Security Group** | `CKV2_AWS_12` | `aws_vpc.main` | Any resource inadvertently deployed without an explicit security group inherits the permissive AWS default SG, allowing unintended intra-VPC traffic. |
| **Auto-Assigned Public IPs in Subnet** | `CKV_AWS_130` | `aws_subnet.public` | Setting `map_public_ip_on_launch = true` exposes workloads to routable public IPs by default rather than intentionally through a reverse proxy or load balancer. |
| **Unrestricted SSH (`22`) at Public NACL** | `CKV_AWS_232` | `aws_network_acl_rule.public_ssh_ingress` | Removes defense-in-depth at the subnet perimeter, allowing worldwide Internet hosts (`0.0.0.0/0`) to probe SSH port `22`. |
| **Unrestricted RDP (`3389`) at Public NACL** | `CKV_AWS_231` | `aws_network_acl_rule.public_rdp_ingress` | Leaves Windows RDP (`3389`) exposed globally even though LoanTracker runs exclusively on Linux Node.js/Nginx containers. |

---

## 8. Remediation Performed for Each Finding

| File | Policy Addressed | Actual Remediation Implemented |
|---|---|---|
| `network.tf` | `CKV2_AWS_11` | Added `aws_cloudwatch_log_group.vpc_flow_logs` (`retention_in_days = 365`), `aws_iam_role.vpc_flow_logs`, `aws_iam_role_policy.vpc_flow_logs` scoped to the log group ARN, and `aws_flow_log.main` capturing `ALL` VPC traffic. |
| `network.tf` | `CKV2_AWS_12` | Added explicit `aws_default_security_group.default` (`vpc_id = aws_vpc.main.id`) with zero ingress and zero egress rules. |
| `network.tf` | `CKV_AWS_130` | Updated `aws_subnet.public` to `map_public_ip_on_launch = false`. |
| `network.tf` | `CKV_AWS_232` | Restricted `aws_network_acl_rule.public_ssh_ingress` `cidr_block` from `"0.0.0.0/0"` to `var.ssh_trusted_cidr`. |
| `network.tf` | `CKV_AWS_231` | Deleted the unused `aws_network_acl_rule.public_rdp_ingress` (`3389`) rule completely. |
| `security.tf` | `CKV_AWS_24` | Updated `aws_vpc_security_group_ingress_rule.ssh_admin` `cidr_ipv4` from `"0.0.0.0/0"` back to `var.ssh_trusted_cidr` (enforced by `variables.tf` validation never to equal `0.0.0.0/0`). |
| `compute.tf` | `CKV_AWS_8` | Enabled EBS encryption at rest (`root_block_device.encrypted = true`), while retaining `iam_instance_profile = aws_iam_instance_profile.app_profile.name`, `metadata_options.http_tokens = "required"` (IMDSv2), `ebs_optimized = true`, `monitoring = true`, and `associate_public_ip_address = false`. |
| `network.tf` / `security.tf` | `CKV2_AWS_11`, `12`, `CKV_AWS_130`, `232`, `231`, `CKV_AWS_24` & Private EC2 Networking | Locked default SG (`CKV2_AWS_12`), enabled VPC Flow Logs (`CKV2_AWS_11`) with `aws:SourceAccount` trust condition, disabled subnet public IP auto-assign (`CKV_AWS_130`), removed SSH (`22`) ingress completely in favor of SSM, added `$0` S3 Gateway Endpoint + SSM Interface VPC Endpoints (`ssm`, `ssmmessages`, `ec2messages`) with dedicated `vpce-sg` restricted to TCP `443` from `app_host` SG, added fail-closed `app_trusted_cidr` (`null` default), ephemeral return NACL ports (`32768–65535`), and optional `enable_nat_gateway = false` toggle. |
| `compute.tf` | `CKV_AWS_8` & Private Host Hardening | Moved `aws_instance.app_server` cleanly into `aws_subnet.private.id` (`associate_public_ip_address = false`), resolved `ap-south-1` AL2023 AMI dynamically (`ami-03e774e57598ff6d2`), enforced IMDSv2, encrypted `gp3` root EBS, and enabled `disable_api_termination = true`. |
| `iam.tf` | `CKV_AWS_355` | Replaced `Resource = "*"` with resource-scoped bucket/object ARNs (`aws_s3_bucket.documents.arn` and `/*`), plus attached `AmazonSSMManagedInstanceCore` for zero-SSH Session Manager administration. |
| `storage.tf` | `CKV_AWS_53`, `CKV2_AWS_6`, `CKV2_AWS_61` | Set `block_public_acls = true` (`BucketOwnerEnforced`, `Enabled` versioning, `AES256`), added dynamic account/region bucket naming, and added `$0` S3 lifecycle rule (`cleanup-noncurrent-and-multipart`). |
| `provider.tf` / `variables.tf` | Region / CIDR / AMI safety | Aligned region/AZ to `ap-south-1`/`ap-south-1a`, replaced stale AMI with dynamic AL2023 lookup, removed `203.0.113.10/32` test CIDRs (fail-closed `null` defaults), and removed `ssh_trusted_cidr`. |

**Terraform Verification After Final Network Corrections (`prowler-audit` read-only):**
- `terraform -chdir=terraform fmt -check -recursive` → **PASS** (`exit 0`)
- `terraform -chdir=terraform validate` → **PASS** (`Success! The configuration is valid.`, `0` errors)
- `terraform -chdir=terraform plan` → **PASS** (`Plan: 39 to add, 0 to change, 0 to destroy` in `ap-south-1`)

---

## 9. Before-and-After Comparison

### Overall Scan Comparison (`before-report.json` vs. `after-report.json`)

| Metric | Before | After |
|---|---:|---:|
| **Passed checks** | 74 | 111 |
| **Failed checks** | 15 | 5 |
| **Skipped checks** | 0 | 0 |
| **Resources scanned** | 28 | 42 |
| **Pass rate** | 83.15% | 95.69% |

### File-Wise Comparison (`after/checkov/*-report.txt` Single-File & Directory Scans)

| Terraform file | Before failed | After failed (`-d` / `-f`) | Notes |
|---|---:|---:|---|
| `network.tf` | 5 | 1 | All 5 baseline findings resolved; SSM Interface Endpoints & S3 Gateway Endpoint pass cleanly; `CKV_AWS_158` (Flow Logs KMS CMK) intentionally omitted for cost control (`50` passed, `1` failed). |
| `security.tf` | 1 | 0 (`2` in `-f`) | `CKV_AWS_24` resolved & SSH ingress removed (`0` in `-d`; `-f` shows cross-file `CKV2_AWS_5` on `app_host` & `vpc_endpoints` because attachments live in `compute.tf`/`network.tf`; `26` passed, `2` failed in `-f`). |
| `compute.tf` | 1 | 0 | `CKV_AWS_8` resolved; private-subnet EC2 + dynamic AL2023 AMI + termination protection pass (`8` passed, `0` failed). |
| `iam.tf` | 1 | 0 | `CKV_AWS_355` resolved; least-privilege S3 policy + `AmazonSSMManagedInstanceCore` pass (`8` passed, `0` failed). |
| `storage.tf` | 7 | 4 (`5` in `-d`) | `CKV_AWS_53`, `CKV2_AWS_6`, and `CKV2_AWS_61` resolved; `4` failed in `-f` (`13` passed) plus directory-evaluated `CKV2_AWS_62`. |
| `variables.tf` | 0 | 0 | Clean before and after (`203.0.113.10/32`, `ssh_trusted_cidr`, and placeholder bucket defaults removed). |
| `outputs.tf` | 0 | 0 | Clean before and after. |

---

## 10. Remaining Findings (`after-report.json` — 5 Failed Checks)

Checkov was **not** suppressed (`skipped: 0`). Five non-suppressed checks remain in `reports/after/checkov/after-report.json` because enabling them requires recurring paid resources or multi-bucket/multi-region infrastructure disproportionate to this student dev baseline:

| Policy ID | File | Resource | Criticality vs. Cost Rationale & Future Production Action |
|---|---|---|---|
| `CKV_AWS_158` | `network.tf` | `aws_cloudwatch_log_group.vpc_flow_logs` | Uses AWS-managed CloudWatch encryption rather than a customer-managed KMS CMK (**`~$1/month`** per CMK + KMS API charges). **Action:** Attach dedicated `aws_kms_key` before production compliance workloads. |
| `CKV_AWS_145` | `storage.tf` | `aws_s3_bucket.documents` | Uses `SSE-S3` (`AES256`) with `bucket_key_enabled = true` (`$0` key fee) rather than a KMS CMK (**`~$1/month`**). Non-critical for static dev placeholder while bucket remains encrypted. **Action:** Upgrade `sse_algorithm` to `"aws:kms"` when KMS key rotation is required. |
| `CKV_AWS_18` | `storage.tf` | `aws_s3_bucket.documents` | Separate S3 server access-logging target bucket omitted to avoid extra bucket/log-storage costs (`$0` saved). **Action:** Provision an access-log bucket in production. |
| `CKV_AWS_144` | `storage.tf` | `aws_s3_bucket.documents` | Cross-Region Replication (CRR) requires a secondary-region S3 bucket plus inter-region data transfer fees; inappropriate for single-region (`ap-south-1`) student dev. **Action:** Add secondary-region CRR if DR SLA requires it. |
| `CKV2_AWS_62` | `storage.tf` | `aws_s3_bucket.documents` | S3 event notifications (SNS/SQS/Lambda) omitted until document-processing integration is built. **Action:** Add `aws_s3_bucket_notification` when downstream workers are added. |

---

## 11. Evidence File Locations

- **Original Baseline Reports (Unchanged):**
  - `reports/before/checkov/before-report.json`
  - `reports/before/checkov/before-report.txt`
  - `reports/before/checkov/before-report.xml`
  - `reports/checkov/checkov-version.txt`
  - `reports/checkov/{network,security,compute,iam,storage}-report.txt` (initial targeted captures)
- **Post-Remediation Reports (`reports/after/checkov/`):**
  - `reports/after/checkov/after-report.json`
  - `reports/after/checkov/after-report.txt`
  - `reports/after/checkov/after-report.xml`
  - `reports/after/checkov/network-report.txt` (`Passed: 50, Failed: 1, Skipped: 0`)
  - `reports/after/checkov/security-report.txt` (`Passed: 26, Failed: 2, Skipped: 0` — cross-file `CKV2_AWS_5` only)
  - `reports/after/checkov/compute-report.txt` (`Passed: 8, Failed: 0, Skipped: 0`)
  - `reports/after/checkov/iam-report.txt` (`Passed: 8, Failed: 0, Skipped: 0`)
  - `reports/after/checkov/storage-report.txt` (`Passed: 13, Failed: 4, Skipped: 0`)
- **Consolidated Assessment Report:**
  - `reports/checkov/infrastructure-security-report.md`

---

## 12. Final Conclusion

All **9 intentional baseline findings** (plus coupled `CKV2_AWS_6` and `CKV2_AWS_61`) and private-EC2 connectivity hardening checks (`ap-south-1` alignment, `aws_subnet.private` placement, SSM Interface Endpoints + `$0` S3 Gateway Endpoint, zero SSH ingress, dynamic AL2023 AMI lookup, fail-closed `app_trusted_cidr`, `$0` S3 lifecycle cleanup, SSM Session Manager core policy, EC2 termination protection, and Flow Logs `aws:SourceAccount` trust condition) were remediated and verified in `terraform/`, raising Checkov's directory pass rate from **83.15%** (`74` passed, `15` failed across `28` resources) to **95.69%** (`111` passed, `5` failed across `42` resources, `0` skipped, `0` parsing errors). All baseline evidence files in `reports/before/checkov/` remain untouched, and no AWS infrastructure was provisioned.
