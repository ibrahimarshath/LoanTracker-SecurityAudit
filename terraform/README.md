# LoanTracker AWS Infrastructure as Code (Terraform – A3 & A4)

Defines a modular, private-first AWS baseline architecture in `ap-south-1` for a future LoanTracker deployment (**design, static validation, and read-only `plan` only — never execute `terraform apply` or `terraform destroy` without explicit approval**).

---

## 1. Overall Architecture & Subnet Roles

```text
Internet / Trusted Operator HTTPS (when app_trusted_cidr configured)
        |
        v  IGW (Public Route Table: 0.0.0.0/0 -> igw)
+-------------------------------------------------------------------+
| Public Subnet (10.0.1.0/24, ap-south-1a, Public NACL)             |
| - Future public ALB / reverse proxy OR optional NAT Gateway       |
|   (enable_nat_gateway = false by default to avoid ~$33+/mo cost)  |
+-------------------------------------------------------------------+
        |  Private AWS VPC Backbone
        v
+-------------------------------------------------------------------+
| Private Subnet (10.0.2.0/24, ap-south-1a, Private Route Table)    |
| - EC2 Application Host (aws_instance.app_server)                  |
|   - associate_public_ip_address = false (no public IP, no SSH 22) |
|   - IMDSv2 required, encrypted gp3 EBS, termination protection    |
|   - Role: AmazonSSMManagedInstanceCore + S3 bucket-scoped IAM     |
| - SSM Interface VPC Endpoints (ssm, ssmmessages, ec2messages)     |
|   - Protected by vpce-sg: TCP 443 from app_host SG only           |
| - S3 Gateway VPC Endpoint ($0.00/mo on private route table)       |
+-------------------------------------------------------------------+
```

- **Public Subnet (`aws_subnet.public`, `10.0.1.0/24`):** Routed to the Internet Gateway (`0.0.0.0/0 -> aws_internet_gateway.main`) and guarded by `aws_network_acl.public_nacl`. Reserved for a future HTTPS reverse proxy/ALB or optional NAT Gateway (`enable_nat_gateway = true`); `map_public_ip_on_launch = false` is enforced.
- **Private Subnet (`aws_subnet.private`, `10.0.2.0/24`):** Hosts `aws_instance.app_server` with `associate_public_ip_address = false`, keeping the application instance completely non-public.

---

## 2. Private EC2 Administration (SSM Session Manager)

- **Zero SSH Exposure:** All SSH (TCP `22`) ingress rules are intentionally removed from `security.tf`, `network.tf`, and `variables.tf`. No key-pair SSH bastion or port `22` exposure is configured.
- **AWS Systems Manager (SSM) Support:**
  1. **IAM (`iam.tf`):** `aws_iam_role.app_role` attaches `arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore` alongside least-privilege S3 permissions (`s3:ListBucket` on bucket ARN; `s3:GetObject`, `s3:PutObject` on `${arn}/*`).
  2. **Networking (`network.tf`, `security.tf`):** When `enable_ssm_vpc_endpoints = true` (default), Terraform provisions three private Interface VPC Endpoints in `aws_subnet.private` (`com.amazonaws.ap-south-1.ssm`, `ssmmessages`, `ec2messages`) with `private_dns_enabled = true` and `aws_vpc.main` DNS enabled. Endpoint ENIs accept TCP `443` **exclusively** from `aws_security_group.app_host.id`.
  3. **Private S3 Access:** `aws_vpc_endpoint.s3` (`Gateway` type, `$0.00/month`) attaches to `aws_route_table.private` so private EC2 reaches S3 over the AWS internal network without NAT or Internet access.

---

## 3. MongoDB Atlas Connectivity (`27017` TLS & Prerequisite Options)

Because `aws_instance.app_server` is private (`associate_public_ip_address = false`) in `aws_subnet.private`, AWS Internet Gateways will **not** translate outbound traffic for instances without a public IP. Outbound connectivity to external **MongoDB Atlas** (`mongodb+srv://`, TCP `27017`) requires one of two explicit choices at deployment time:

1. **Option B – Optional NAT Gateway (Works with M0 Free Tier & all Atlas clusters):**
   - Set `enable_nat_gateway = true` in gitignored `terraform.tfvars` (kept `false` by default to prevent `~$33+/month` charges).
   - Creates `aws_eip.nat`, `aws_nat_gateway.main` (in `aws_subnet.public`), and `aws_route.private_nat` (`0.0.0.0/0 -> nat_gateway`).
   - Whitelist the output `nat_gateway_public_ip/32` in **MongoDB Atlas → Network Access** so the container host connects safely from a single deterministic static IP.
2. **Option C – MongoDB Atlas AWS PrivateLink (Enterprise/Dedicated M10+):**
   - Requires an Atlas M10+ cluster (not available on M0 Free Tier). Kept out of scope to avoid inventing unavailable Atlas PrivateLink service names.

DNS resolution (`enable_dns_support = true`, `enable_dns_hostnames = true`) and outbound `app_host` security-group egress rules for HTTPS (`443`) and MongoDB Atlas TLS (`27017`) are already enabled.

---

## 4. Security Groups, NACLs & Storage Controls

- **Security Groups (`security.tf`):**
  - `aws_default_security_group.default` locks down the VPC default SG with zero rules (`CKV2_AWS_12`).
  - `aws_security_group.app_host` stays fail-closed on ingress (`app_trusted_cidr = null` by default, zero SSH ingress) and restricts egress strictly to TCP `443` and TCP `27017`.
  - `aws_security_group.vpc_endpoints` allows TCP `443` ingress strictly from `app_host`.
- **Stateless Public NACL (`network.tf`):** Restricts ingress on HTTPS (`443`, only when `app_trusted_cidr` is set) and allows stateless return traffic on Linux ephemeral ports (`32768–65535`, avoiding RDP `3389` exposure) alongside outbound `443` and `27017`.
- **Compute (`compute.tf`):** Resolves latest `ap-south-1` Amazon Linux 2023 AMI dynamically (`data "aws_ami" "amazon_linux_2023"`, resolved `ami-03e774e57598ff6d2`), enforces IMDSv2 (`http_tokens = "required"`), encrypted `gp3` root EBS (`20 GB`), `ebs_optimized = true`, detailed `monitoring = true`, and `disable_api_termination = true`.
- **Storage & Flow Logs (`storage.tf`, `network.tf`):** Bucket `loantracker-dev-documents-<account_id>-<region>` enforces all 4 Public Access Block flags, `BucketOwnerEnforced`, `AES256` SSE-S3 with Bucket Key, versioning enabled, and `$0` lifecycle cleanup (`cleanup-noncurrent-and-multipart`). VPC Flow Logs write `ALL` traffic to `/aws/vpc/loantracker-dev-flow-logs` (`365`-day default retention via `vpc_flow_log_retention_days`, overridable to `7`/`30`) with `aws:SourceAccount` trust condition.

---

## 5. Required Variables, Trusted CIDRs & Cost Implications

- **Core Variables (`variables.tf` / `terraform.tfvars.example`):**
  - `aws_region` (`ap-south-1`), `availability_zone` (`ap-south-1a`), `ec2_ami` (`""` auto-lookup), `s3_bucket_name` (`""` account+region deterministic name).
  - `app_trusted_cidr`: Default `null` (fail-closed). Validation rejects `0.0.0.0/0`, `::/0`, and RFC 5737 test ranges (`192.0.2.*`, `198.51.100.*`, `203.0.113.*`). Set your real `<YOUR_PUBLIC_IP>/32` in gitignored `terraform.tfvars` only if exposing HTTPS (`443`) to a future public ingress resource.
- **Estimated Monthly Costs If Provisioned Later (Student Account Warning):**
  - **S3 Gateway Endpoint, IAM, Security Groups, NACLs:** `$0.00/month`.
  - **3× SSM Interface VPC Endpoints (`enable_ssm_vpc_endpoints = true`):** `~$0.01/hr` per endpoint in `ap-south-1` (`~$21.60/month` total + `$0.01/GB`) if deployed continuously; can be set `false` or replaced by NAT Gateway if only single-AZ test runs are needed.
  - **Optional NAT Gateway (`enable_nat_gateway = false` default):** Adds `~$0.045/hr` (`~$32.85/month`) + EIP + `$0.045/GB` data processing **only** if enabled.
  - **EC2 (`t3.micro` + 20 GB `gp3` + detailed monitoring):** Free Tier eligible where applicable (`~$8.30/mo` EC2 + `~$1.80–$2.30/mo` EBS outside Free Tier; detailed monitoring adds per-metric CloudWatch fees).
  - **VPC Flow Logs:** Free Tier covers 5 GB/month ingestion; override `vpc_flow_log_retention_days = 7` or `30` in `terraform.tfvars` if log storage volume grows.

---

## 6. Offline Validation, Plan & Checkov Verification

```powershell
# Format & syntax check
terraform -chdir=terraform fmt -check -recursive
terraform -chdir=terraform validate

# Read-only plan via SSO (never run apply/destroy without approval)
$env:AWS_PROFILE = "prowler-audit"
$env:AWS_SDK_LOAD_CONFIG = "1"
terraform -chdir=terraform plan

# Checkov policy scan
docker run --rm -v "${PWD}/terraform:/tf:ro" bridgecrew/checkov:latest -d /tf --framework terraform --compact
```

- **Terraform Validation (`v1.17.3`, `hashicorp/aws v6.75.0`):** `valid = true`, `error_count = 0` ([validation.json](../reports/terraform/validation.json)) | **Plan:** `39 to add, 0 to change, 0 to destroy` (`ap-south-1`).
- **Checkov `3.4.15` (`Before -> After`):** `74 -> 111` passed checks, `15 -> 5` failed checks (`83.15% -> 95.69%` pass rate across `42` resources, `0` skipped; remaining `5` checks are cost-bearing KMS CMK, S3 access-log bucket, cross-region replication, and S3 event notifications) — see [infrastructure-security-report.md](../reports/checkov/infrastructure-security-report.md) and [prowler-remediation-mapping.md](../reports/terraform/prowler-remediation-mapping.md).
