# LoanTracker AWS Infrastructure as Code (Terraform – A3 & A4)

Defines a modular AWS baseline architecture for a future LoanTracker deployment (**design and static validation only — never execute `terraform apply` or `terraform destroy`**).

---

## Architecture & Security Controls

- **Networking (`network.tf`):** Isolated VPC (`10.0.0.0/16`) in `ap-south-1`, public and private subnets (`ap-south-1a`), Internet Gateway, route tables, explicit default security group lockdown (zero ingress/egress), stateless-compatible Network ACLs (outbound `443`/`27017`, ephemeral return ports `32768–65535`, fail-closed SSH/HTTPS only when trusted CIDRs are set), and VPC Flow Logs streaming to CloudWatch Logs (`365`-day default, tunable via `vpc_flow_log_retention_days`) with an `aws:SourceAccount` trust condition.
- **Security Group (`security.tf`):** Fail-closed least-privilege firewall rules (SSH `22` and HTTPS `443` rules omitted until real `ssh_trusted_cidr` and `app_trusted_cidr` are configured; RFC 5737 test ranges and `0.0.0.0/0` rejected by validation) and egress limited to HTTPS (`443`) and MongoDB Atlas TLS (`27017`).
- **Compute (`compute.tf`):** Future EC2 host (`aws_instance.app_server`) resolving regional AL2023 AMI dynamically (`ami-03e774e57598ff6d2` in `ap-south-1`), encrypted `gp3` root EBS volume, enforced IMDSv2 (`http_tokens = "required"`), API termination protection (`disable_api_termination = true`), EBS optimization, detailed monitoring enabled, and no public IP auto-assigned.
- **IAM (`iam.tf`):** Least-privilege EC2 instance role/profile scoped exclusively to `aws_s3_bucket.documents.arn` (`s3:ListBucket`) and `/*` (`s3:GetObject`, `s3:PutObject`), plus `AmazonSSMManagedInstanceCore` for zero-SSH Systems Manager administration.
- **Storage (`storage.tf`):** Private S3 document bucket (`loantracker-dev-documents-<account>-<region>` default) with all four Public Access Block flags enabled (`true`), `AES256` server-side encryption with Bucket Keys, versioning enabled, `$0` lifecycle cleanup (`cleanup-noncurrent-and-multipart`), and `BucketOwnerEnforced`.

---

## Offline Validation & Checkov Assessment Results

1. **Terraform Offline Validation (`Terraform v1.17.3`, `hashicorp/aws v6.75.0`):**
   ```bash
   cd terraform
   terraform init -backend=false
   terraform fmt -check -recursive
   terraform validate
   ```
   Saved outputs: [`../reports/terraform/version.txt`](../reports/terraform/version.txt), [`providers.txt`](../reports/terraform/providers.txt), and [`validation.json`](../reports/terraform/validation.json). *(Running `terraform plan` requires live AWS STS credentials.)*

2. **Checkov IaC Policy Scan (`bridgecrew/checkov:latest`, `v3.4.15`):**
   - **Baseline:** `74` passed, `15` failed (`83.15%` pass rate across `28` resources, `0` skipped) — [`../reports/before/checkov/`](../reports/before/checkov/)
   - **After Remediation:** `106` passed, `5` failed (`95.50%` pass rate across `37` resources, `0` skipped; all `9` controlled findings + `CKV2_AWS_6`/`61` resolved, with `5` cost-bearing advisory recommendations documented) — [`../reports/checkov/infrastructure-security-report.md`](../reports/checkov/infrastructure-security-report.md)
   - **Read-Only Plan (`prowler-audit`):** `Plan: 33 to add, 0 to change, 0 to destroy` (`ap-south-1`). See also [`../reports/terraform/prowler-remediation-mapping.md`](../reports/terraform/prowler-remediation-mapping.md).
