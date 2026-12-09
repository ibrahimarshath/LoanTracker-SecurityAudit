variable "aws_region" {
  description = "AWS region for the future LoanTracker deployment."
  type        = string
  default     = "us-east-1"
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
}

variable "public_subnet_cidr" {
  description = "CIDR block for the public subnet hosting ingress/reverse-proxy resources."
  type        = string
  default     = "10.0.1.0/24"
}

variable "private_subnet_cidr" {
  description = "CIDR block for the private subnet reserved for internal workloads."
  type        = string
  default     = "10.0.2.0/24"
}

variable "availability_zone" {
  description = "AWS Availability Zone for the VPC subnets."
  type        = string
  default     = "us-east-1a"
}

variable "ec2_ami" {
  description = "AMI ID for the future LoanTracker EC2 host."
  type        = string
  default     = "ami-0c02fb55956c7d316"

  validation {
    condition     = can(regex("^ami-[0-9a-f]+$", var.ec2_ami))
    error_message = "ec2_ami must be a valid AWS AMI identifier starting with 'ami-'."
  }
}

variable "ec2_instance_type" {
  description = "EC2 instance type for the future LoanTracker host."
  type        = string
  default     = "t3.micro"
}

variable "ssh_trusted_cidr" {
  description = "Restricted trusted IPv4 CIDR block permitted for administrative SSH access (must not be 0.0.0.0/0)."
  type        = string
  default     = "203.0.113.10/32"

  validation {
    condition     = var.ssh_trusted_cidr != "0.0.0.0/0" && var.ssh_trusted_cidr != "::/0" && can(cidrhost(var.ssh_trusted_cidr, 0))
    error_message = "ssh_trusted_cidr must be a valid restricted CIDR block and must never be 0.0.0.0/0 or ::/0."
  }
}

variable "app_trusted_cidr" {
  description = "Trusted IPv4 CIDR block allowed to reach HTTPS (443) on the future LoanTracker host."
  type        = string
  default     = "203.0.113.10/32"

  validation {
    condition     = var.app_trusted_cidr != "0.0.0.0/0" && var.app_trusted_cidr != "::/0" && can(cidrhost(var.app_trusted_cidr, 0))
    error_message = "app_trusted_cidr must be a valid restricted CIDR block."
  }
}

variable "s3_bucket_name" {
  description = "Globally unique S3 bucket name for future LoanTracker encrypted document storage."
  type        = string
  default     = "loantracker-dev-documents-placeholder-001"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.s3_bucket_name))
    error_message = "s3_bucket_name must be 3-63 characters using lowercase letters, digits, or hyphens."
  }
}
