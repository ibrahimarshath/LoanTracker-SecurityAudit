# LoanTracker AWS Infrastructure as Code (Terraform – A3 & A4)

Defines a modular AWS baseline architecture for a future LoanTracker deployment (**design and static validation only — never execute `terraform apply` or `terraform destroy`**).

---

## Architecture & Security Controls

- **Networking (`network.tf`):** Isolated VPC (`10.0.0.0/16`), public and private subnets, Internet Gateway, route tables, explicit default security group lockdown (zero ingress/egress), Network ACLs restricting SSH (`22`) to `var.ssh_trusted_cidr`, and VPC Flow Logs streaming to CloudWatch Logs (`365`-day retention).
- **Security Group (`security.tf`):** Least-privilege firewall rules restricting SSH (`22`) and HTTPS (`443`) to configurable trusted CIDRs (explicit variable validation rejects `0.0.0.0/0` SSH) and limiting egress to HTTPS (`443`) and MongoDB Atlas TLS (`27017`).
- **Compute (`compute.tf`):** Future EC2 host (`aws_instance.app_server`) with encrypted `gp3` root EBS volume, enforced IMDSv2 (`http_tokens = "required"`), EBS optimization, detailed monitoring enabled, and no public IP auto-assigned.
- **IAM (`iam.tf`):** Least-privilege EC2 instance role/profile scoped exclusively to `aws_s3_bucket.documents.arn`.
- **Storage (`storage.tf`):** Private S3 document bucket with all four Public Access Block flags enabled (`true`), `AES256` server-side encryption with Bucket Keys, versioning enabled, and `BucketOwnerEnforced`.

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
   - **After Remediation:** `95` passed, `6` failed (`94.06%` pass rate across `32` resources, `0` skipped; all `9` controlled findings resolved, with `6` remaining enterprise advisory recommendations documented) — [`../reports/checkov/infrastructure-security-report.md`](../reports/checkov/infrastructure-security-report.md)
