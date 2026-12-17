output "aws_region" {
  description = "Configured AWS deployment region."
  value       = var.aws_region
}

output "availability_zone" {
  description = "Configured Availability Zone used by VPC subnets."
  value       = var.availability_zone
}

output "resolved_ec2_ami" {
  description = "Resolved EC2 AMI ID (region-matched Amazon Linux 2023 or explicit override)."
  value       = local.resolved_ec2_ami
}

output "vpc_id" {
  description = "ID of the LoanTracker VPC."
  value       = aws_vpc.main.id
}

output "public_subnet_id" {
  description = "ID of the public subnet."
  value       = aws_subnet.public.id
}

output "private_subnet_id" {
  description = "ID of the private subnet."
  value       = aws_subnet.private.id
}

output "subnet_ids" {
  description = "Map of public and private subnet IDs."
  value = {
    public  = aws_subnet.public.id
    private = aws_subnet.private.id
  }
}

output "security_group_id" {
  description = "ID of the LoanTracker application host security group."
  value       = aws_security_group.app_host.id
}

output "ec2_instance_id" {
  description = "ID of the future LoanTracker EC2 instance."
  value       = aws_instance.app_server.id
}

output "s3_bucket_name" {
  description = "Name of the future LoanTracker document storage S3 bucket."
  value       = aws_s3_bucket.documents.bucket
}
