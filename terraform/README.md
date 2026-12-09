# LoanTracker AWS Infrastructure as Code (Terraform)

Defines a secure, modular AWS baseline architecture for a future LoanTracker deployment (design and validation only — **do not run `terraform apply` or `terraform destroy`**).

## Resources Defined
- **Networking (`network.tf`)**: VPC, public subnet, private subnet, Internet Gateway, public/private route tables, and subnet route associations.
- **Security Group (`security.tf`)**: Least-privilege firewall rules restricting SSH (`22`) and HTTPS (`443`) to configurable trusted CIDRs (never `0.0.0.0/0` SSH) and limiting egress to HTTPS (`443`) and MongoDB Atlas TLS (`27017`).
- **Compute (`compute.tf`)**: EC2 host with encrypted `gp3` root EBS volume, IMDSv2 enforced (`http_tokens = "required"`), EBS optimization, and detailed monitoring enabled.
- **Storage (`storage.tf`)**: Private S3 bucket with all 4 Public Access Block flags enabled, AES-256 server-side encryption, bucket versioning, and `BucketOwnerEnforced`.

## Usage (Validation & Plan Only)
```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars   # Optional local overrides (gitignored)
terraform init
terraform fmt -recursive
terraform validate
terraform plan
```

> **Scope Notice:** `terraform plan` requires AWS credentials (or AWS STS access). When AWS credentials are unavailable offline, run `terraform init -backend=false` followed by `terraform fmt -check -recursive` and `terraform validate`.
