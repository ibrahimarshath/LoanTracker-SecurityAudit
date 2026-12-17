variable "aws_region" {
  description = "AWS region for the future LoanTracker deployment (aligned with prowler-audit ap-south-1)."
  type        = string
  default     = "ap-south-1"

  validation {
    condition     = can(regex("^[a-z]{2}-[a-z-]+-[0-9]+$", var.aws_region))
    error_message = "aws_region must be a valid AWS region identifier (for example: ap-south-1)."
  }
}

variable "project_name" {
  description = "Project identifier applied to resource names and tags."
  type        = string
  default     = "loantracker"
}

variable "environment" {
  description = "Deployment environment label (for example: dev, staging, prod)."
  type        = string
  default     = "dev"
}

variable "vpc_cidr" {
  description = "CIDR block for the LoanTracker VPC."
  type        = string
  default     = "10.0.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "vpc_cidr must be a valid IPv4 CIDR block."
  }
}

variable "public_subnet_cidr" {
  description = "CIDR block for the public subnet hosting ingress/reverse-proxy resources."
  type        = string
  default     = "10.0.1.0/24"

  validation {
    condition     = can(cidrhost(var.public_subnet_cidr, 0))
    error_message = "public_subnet_cidr must be a valid IPv4 CIDR block."
  }
}

variable "private_subnet_cidr" {
  description = "CIDR block for the private subnet reserved for internal workloads."
  type        = string
  default     = "10.0.2.0/24"

  validation {
    condition     = can(cidrhost(var.private_subnet_cidr, 0))
    error_message = "private_subnet_cidr must be a valid IPv4 CIDR block."
  }
}

variable "availability_zone" {
  description = "AWS Availability Zone inside aws_region for the VPC subnets."
  type        = string
  default     = "ap-south-1a"

  validation {
    condition     = startswith(var.availability_zone, var.aws_region)
    error_message = "availability_zone must belong to the configured var.aws_region."
  }
}

variable "ec2_ami" {
  description = "Optional explicit AMI ID in aws_region. Leave empty to resolve the latest Amazon Linux 2023 x86_64 AMI dynamically."
  type        = string
  default     = ""

  validation {
    condition     = var.ec2_ami == "" || can(regex("^ami-[0-9a-f]{8,}$", var.ec2_ami))
    error_message = "ec2_ami must be empty or a valid AWS AMI identifier starting with 'ami-'."
  }
}

variable "ec2_instance_type" {
  description = "EC2 instance type for the future LoanTracker host."
  type        = string
  default     = "t3.micro"
}

variable "enable_termination_protection" {
  description = "Enable EC2 API termination protection to prevent accidental deletion."
  type        = bool
  default     = true
}

variable "ssh_trusted_cidr" {
  description = "Restricted trusted IPv4 CIDR block for SSH (TCP 22). Defaults to null (fail-closed: no SSH ingress rule created until operator provides their real IP)."
  type        = string
  default     = null

  validation {
    condition = var.ssh_trusted_cidr == null || (
      var.ssh_trusted_cidr != "0.0.0.0/0" &&
      var.ssh_trusted_cidr != "::/0" &&
      !startswith(var.ssh_trusted_cidr, "192.0.2.") &&
      !startswith(var.ssh_trusted_cidr, "198.51.100.") &&
      !startswith(var.ssh_trusted_cidr, "203.0.113.") &&
      can(cidrhost(var.ssh_trusted_cidr, 0))
    )
    error_message = "ssh_trusted_cidr must be null or a valid non-documentation, restricted CIDR block (never 0.0.0.0/0 or RFC 5737 test CIDRs)."
  }
}

variable "app_trusted_cidr" {
  description = "Trusted IPv4 CIDR block permitted to reach HTTPS (TCP 443). Defaults to null (fail-closed: no HTTPS ingress rule created until operator configures a real CIDR)."
  type        = string
  default     = null

  validation {
    condition = var.app_trusted_cidr == null || (
      var.app_trusted_cidr != "0.0.0.0/0" &&
      var.app_trusted_cidr != "::/0" &&
      !startswith(var.app_trusted_cidr, "192.0.2.") &&
      !startswith(var.app_trusted_cidr, "198.51.100.") &&
      !startswith(var.app_trusted_cidr, "203.0.113.") &&
      can(cidrhost(var.app_trusted_cidr, 0))
    )
    error_message = "app_trusted_cidr must be null or a valid non-documentation, restricted CIDR block."
  }
}

variable "vpc_flow_log_retention_days" {
  description = "CloudWatch log retention in days for VPC Flow Logs (defaults to 365 to satisfy CKV_AWS_338; override to 7 or 30 in student sandboxes to minimize log storage charges)."
  type        = number
  default     = 365

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.vpc_flow_log_retention_days)
    error_message = "vpc_flow_log_retention_days must be a supported CloudWatch Logs retention period."
  }
}

variable "s3_bucket_name" {
  description = "Optional globally unique S3 bucket name. Leave empty to generate <project>-<env>-documents-<account>-<region> automatically."
  type        = string
  default     = ""

  validation {
    condition = var.s3_bucket_name == "" || (
      !can(regex("(placeholder|replace)", lower(var.s3_bucket_name))) &&
      can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.s3_bucket_name))
    )
    error_message = "s3_bucket_name must be empty or 3-63 lowercase letters/digits/hyphens without placeholder strings."
  }
}
