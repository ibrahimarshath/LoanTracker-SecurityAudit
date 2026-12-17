# Network Security – Terraform `network.tf` & VPC Analysis and Remediation Report

- **Project:** `LoanTracker-SecurityAudit` (`terraform/network.tf`, `Final-app/backend/server.js`, AWS Region: `ap-south-1`, AZ: `ap-south-1a`)
- **Terraform Version:** `v1.17.3` (`hashicorp/aws v6.75.0`)
- **Checkov Version:** `3.4.15` (`bridgecrew/checkov:latest`)
- **Cost & Deployment Boundary:** **₹0 / $0 additional AWS spending.** All changes are local repository edits only; zero AWS resources were deployed, modified, or destroyed (`terraform apply` and `terraform destroy` were never executed).

---

## 1. Summary of the Original 5 Errors (`network.tf` Baseline)

Extracted from immutable baseline evidence (`reports/before/checkov/before-report.json`) and initial commit `fed789d`:

| # | Policy ID | Severity | Type | Original Baseline Location & Resource | Issue Summary | Current Status |
|---|---|---|---|---|---|---|
| **1** | `CKV2_AWS_12` | High | Security | `network.tf:4-12` (`aws_vpc.main`) | No explicit `aws_default_security_group` resource restricting the VPC default security group (left implicit intra-VPC traffic open). | **Fixed** (`aws_default_security_group.default` locks down all ingress/egress) |
| **2** | `CKV2_AWS_11` | Medium | Security | `network.tf:4-12` (`aws_vpc.main`) | No VPC Flow Logs configured for accepted/rejected traffic auditing. | **Fixed** (`aws_cloudwatch_log_group.vpc_flow_logs` + `aws_iam_role.vpc_flow_logs` + `aws_flow_log.main`) |
| **3** | `CKV_AWS_130` | Medium | Security | `network.tf:22-33` (`aws_subnet.public`) | `map_public_ip_on_launch = true` automatically assigned public IPv4 addresses in the public subnet. | **Fixed** (`map_public_ip_on_launch = false`) |
| **4** | `CKV_AWS_232` | High | Security | `network.tf:89-98` (`aws_network_acl_rule.public_ssh_ingress`) | Public NACL allowed SSH (TCP `22`) ingress from `0.0.0.0/0`. | **Fixed & Removed** (SSH ingress completely eliminated in favor of SSM Session Manager) |
| **5** | `CKV_AWS_231` | High | Security | `network.tf:101-110` (`aws_network_acl_rule.public_rdp_ingress`) | Public NACL allowed RDP (TCP `3389`) ingress from `0.0.0.0/0`. | **Fixed & Removed** (RDP rule deleted; return traffic constrained to Linux ephemeral `32768–65535`) |

---

## 2. Additional VPC & Review Findings Identified and Fixed

Inspecting the active `terraform/network.tf`, `Final-app/backend/server.js`, and VPC setup identified **8 additional findings** across two review rounds, all remediated safely at **`$0.00` extra AWS spending**:

| Finding | Severity | Type | File & Target | Issue Identified | Resolution & Cost |
|---|---|---|---|---|---|
| **V1** | Medium | Security (Confused Deputy) | `network.tf` (`aws_iam_role.vpc_flow_logs`) | Flow Logs assume-role trust policy checked `aws:SourceAccount` without `aws:SourceArn`. | Added `ArnLike` `aws:SourceArn = "arn:aws:ec2:${var.aws_region}:${account}:*"` (`$0.00`). |
| **V2** | High | Security (Data Exfiltration) | `network.tf` (`aws_vpc_endpoint.s3`) | S3 Gateway Endpoint initially omitted `policy`, defaulting to `*` across all S3 buckets in `ap-south-1`. | Added `AllowLoanTrackerBucketOnly` (`s3:ListBucket`/`GetObject`/`PutObject` scoped to `documents` bucket + `aws:PrincipalAccount`) (`$0.00`). |
| **V3** | Medium | Security (Private Subnet Perimeter) | `network.tf` (`aws_subnet.private`) | Private subnet lacked a dedicated NACL and fell back to the open VPC default NACL. | Added `$0` `aws_network_acl.private_nacl` (`443` from `vpc_cidr`, egress `443`/`27017`, return `32768–65535`; zero SSH/RDP). |
| **V4** | Medium | Host Functionality Risk on S3 Gateway | `network.tf` (`aws_vpc_endpoint.s3`) | Scoping S3 endpoint strictly to `documents` + `PrincipalAccount` would block `dnf` AL2023 OS updates, SSM Agent S3 fetches, and ECR image layers (`403 AccessDenied`). | Added second least-privilege read-only `AllowAwsRegionRepoSsmEcrRead` statement (`s3:GetObject` only on `al2023-repos-${region}-*/*`, `amazonlinux-2-repos-${region}/*`, `aws-ssm-${region}/*`, `patch-baseline-snapshot-${region}/*`, `prod-${region}-starport-layer-bucket/*`; zero `*` policy) (`$0.00`). |
| **V5** | Medium | DNS Resolver / Atlas SRV Compatibility | `Final-app/backend/server.js` & `network.tf` | `server.js` unconditionally hardcoded `dns.setServers(["8.8.8.8", "8.8.4.4"])`, while `private_nacl` & `app_host` SG intentionally omit outbound port `53` DNS. | Updated `server.js` to prefer OS / AWS VPC Route 53 Resolver (`.2`) DNS by default, applying optional `DNS_SERVERS` env override only if explicitly configured locally; kept port `53` closed in VPC NACLs/SGs (`$0.00`). |
| **V6** | Medium | CIDR Containment & Overlap Validation | `network.tf` (`locals`, `aws_subnet.public`, `aws_subnet.private`) | Initial prefix checks verified `!=` and mask narrowness but did not reject disjoint out-of-VPC CIDRs (e.g., `192.168.1.0/24`). | Added pure-HCL `cidrhost` base alignment (`cidrhost("${cidrhost(subnet, 0)}/${vpc_prefix_len}", 0) == cidrhost(vpc_cidr, 0)`) and `min(prefix)` overlap checks in both subnet `lifecycle { precondition }` blocks (`$0.00`). |
| **V7** | Info | Cost & Encryption Tradeoff | `network.tf` (`vpc_flow_logs`, `ssm`, `nat`) | Flow Logs KMS CMK (`CKV_AWS_158`), SSM endpoints (`~$21.60/mo` if applied), and NAT Gateway (`false` default) carry cost tradeoffs if deployed. | `$0.00` unapplied; override `enable_ssm_vpc_endpoints = false`, `vpc_flow_log_retention_days = 7` if deploying minimal budget tests. |

---

## 3. Code Changes Summary

### 1. S3 Gateway Endpoint Policy (`terraform/network.tf`)
Preserves `AllowLoanTrackerBucketOnly` (scoped to `aws_s3_bucket.documents.arn` and `/*` with `aws:PrincipalAccount`) and adds a separate read-only `AllowAwsRegionRepoSsmEcrRead` statement (`s3:GetObject` only) covering regional Amazon Linux 2023/2 repositories, AWS SSM Agent & Patch Manager snapshot buckets, and AWS ECR container layer buckets—without granting `PutObject`, `DeleteObject`, or `*` resource access.

### 2. DNS Configuration (`Final-app/backend/server.js`)
- **Before:** Unconditional `dns.setServers(["8.8.8.8", "8.8.4.4"])` for `mongodb+srv://`.
- **After:** Reads optional `process.env.DNS_SERVERS` (empty by default), preferring AWS VPC `.2` Route 53 Resolver (`enable_dns_support = true` / `enable_dns_hostnames = true` on `aws_vpc.main`) inside AWS and Docker/OS DNS locally without opening unrestricted DNS (`53`) rules in Terraform NACLs or Security Groups.
- **Live Verification:** Rebuilt `loan-tracker-backend:v1` without setting `DNS_SERVERS`; container connected live to MongoDB Atlas (`MongoDB connected`, `GET /api/health` -> `200 {"status":"ok"}`, `POST /api/auth/login` Atlas query clean, Semgrep `0` findings).

### 3. Subnet CIDR Containment & Overlap Preconditions (`terraform/network.tf`)
Added `locals` (`vpc_prefix_len`, `public_prefix_len`, `private_prefix_len`, `overlap_prefix_len`, `subnets_overlap`) and updated `lifecycle { precondition }` blocks in both `aws_subnet.public` and `aws_subnet.private`.
- **Negative Precondition Tests (Verified):**
  - `-var="public_subnet_cidr=192.168.1.0/24"` → failed with `Error: Resource precondition failed: public_subnet_cidr must be strictly contained inside var.vpc_cidr...`
  - `-var="private_subnet_cidr=10.0.1.128/25"` → failed with `Error: Resource precondition failed` (`subnets_overlap`).

---

## 4. Terraform Validation & Plan Results

Executed locally without modifying live AWS infrastructure (`$0.00` spent):
- `terraform -chdir=terraform fmt -check -recursive`: **PASS** (`exit 0`)
- `terraform -chdir=terraform validate`: **PASS** (`Success! The configuration is valid.`)
- `terraform -chdir=terraform plan` (`prowler-audit`, `ap-south-1`): **PASS** — **`Plan: 45 to add, 0 to change, 0 to destroy.`**

---

## 5. Checkov Results Comparison (`bridgecrew/checkov:latest`, `v3.4.15`)

| Scan Scope | Original Baseline (`before-report.json`) | Prior Iteration | Current Final (`after` fixes) | Change Summary |
|---|---:|---:|---:|---|
| **`network.tf` (`-f /tf/network.tf`)** | `25` passed, `5` failed | `73` passed, `1` failed | **`73` passed, `1` failed, `0` skipped** | Zero regressions; only `CKV_AWS_158` remains (`$0` KMS choice) |
| **Full `terraform/` (`-d /tf`)** | `74` passed, `15` failed (`83.15%`) | `134` passed, `5` failed | **`134` passed, `5` failed, `0` skipped (`96.40%`)** | Identical 5 cost-control checks (`CKV_AWS_158`, `145`, `144`, `18`, `CKV2_AWS_62`) |

---

## 6. Remaining Risks & Limitations

1. **`CKV_AWS_158` (`aws_cloudwatch_log_group.vpc_flow_logs`):** Remains on AWS-managed encryption instead of a customer-managed KMS CMK (`~$1/month`).
2. **Future ALB → EC2 App Port:** `private_vpc_https_ingress` currently opens TCP `443` within `var.vpc_cidr`; adding an ALB forwarding HTTP/HTTPS on container port `8080` in the future requires adding a `public_subnet_cidr` → `8080` rule.
3. **ECR / Docker Pulls & MongoDB Atlas Egress When Deployed:** Reading `prod-*-starport-layer-bucket` covers S3 image layers, while ECR control-plane APIs (`443`) and external Docker Hub/MongoDB Atlas (`27017` public endpoint without PrivateLink) still require `enable_nat_gateway = true` (disabled by default to maintain `$0` baseline cost).
4. **Local ISP DNS Fallback:** On local developer Windows networks where host ISP resolvers block SRV queries, `DNS_SERVERS=8.8.8.8,8.8.4.4` can be passed optionally via local `.env` without modifying code.

---

## 7. Non-Deployment Confirmation

Confirmed strictly:
- `terraform apply` and `terraform destroy` were **never executed**.
- Zero AWS resources, NAT Gateways, VPC endpoints, IAM permissions, or account settings were created or modified in AWS (`₹0 / $0` spent).
