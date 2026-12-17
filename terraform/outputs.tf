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
  description = "ID of the private future LoanTracker EC2 instance."
  value       = aws_instance.app_server.id
}

output "ec2_subnet_id" {
  description = "Private subnet ID hosting the LoanTracker EC2 instance."
  value       = aws_instance.app_server.subnet_id
}

output "s3_vpc_endpoint_id" {
  description = "ID of the $0 Gateway VPC Endpoint for S3."
  value       = aws_vpc_endpoint.s3.id
}

output "ssm_vpc_endpoint_ids" {
  description = "Map of Systems Manager Interface VPC Endpoint IDs (when enable_ssm_vpc_endpoints is true)."
  value       = { for k, ep in aws_vpc_endpoint.ssm : k => ep.id }
}

output "nat_gateway_public_ip" {
  description = "Static public IP of the optional NAT Gateway (for MongoDB Atlas Network Access whitelist when enable_nat_gateway is true)."
  value       = var.enable_nat_gateway ? aws_eip.nat[0].public_ip : null
}

output "s3_bucket_name" {
  description = "Name of the future LoanTracker document storage S3 bucket."
  value       = aws_s3_bucket.documents.bucket
}
