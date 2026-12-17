data "aws_ami" "amazon_linux_2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023*-x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }

  filter {
    name   = "root-device-type"
    values = ["ebs"]
  }
}

locals {
  resolved_ec2_ami = var.ec2_ami != "" ? var.ec2_ami : data.aws_ami.amazon_linux_2023.id
}

resource "aws_instance" "app_server" {
  ami                         = local.resolved_ec2_ami
  instance_type               = var.ec2_instance_type
  subnet_id                   = aws_subnet.private.id
  vpc_security_group_ids      = [aws_security_group.app_host.id]
  iam_instance_profile        = aws_iam_instance_profile.app_profile.name
  associate_public_ip_address = false
  ebs_optimized               = true
  monitoring                  = true
  disable_api_termination     = var.enable_termination_protection

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted             = true
    volume_type           = "gp3"
    volume_size           = 20
    delete_on_termination = true
  }

  tags = {
    Name = "${var.project_name}-${var.environment}-app-server"
    Role = "application-host"
  }
}
