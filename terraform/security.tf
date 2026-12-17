resource "aws_security_group" "app_host" {
  name        = "${var.project_name}-${var.environment}-app-sg"
  description = "Least-privilege firewall rules for future LoanTracker EC2 host."
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-${var.environment}-app-sg"
  }
}

# Created only when ssh_trusted_cidr is explicitly set (fail-closed by default).
resource "aws_vpc_security_group_ingress_rule" "ssh_admin" {
  count = var.ssh_trusted_cidr != null ? 1 : 0

  security_group_id = aws_security_group.app_host.id
  description       = "Allow SSH (TCP 22) exclusively from operator's trusted CIDR."
  cidr_ipv4         = var.ssh_trusted_cidr
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}

# Created only when app_trusted_cidr is explicitly set; backend port 5001 stays internal to Docker.
resource "aws_vpc_security_group_ingress_rule" "https_app" {
  count = var.app_trusted_cidr != null ? 1 : 0

  security_group_id = aws_security_group.app_host.id
  description       = "Allow HTTPS (TCP 443) from configured trusted CIDR for TLS frontend access."
  cidr_ipv4         = var.app_trusted_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# Outbound HTTPS (443) for OS security patches, container registry pulls, and TLS APIs.
resource "aws_vpc_security_group_egress_rule" "https_outbound" {
  security_group_id = aws_security_group.app_host.id
  description       = "Allow outbound HTTPS (TCP 443) for OS updates and container pulls."
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# Outbound MongoDB Atlas TLS port (27017) for managed Atlas database connectivity.
resource "aws_vpc_security_group_egress_rule" "mongodb_atlas_outbound" {
  security_group_id = aws_security_group.app_host.id
  description       = "Allow outbound TCP 27017 for encrypted MongoDB Atlas connections."
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 27017
  to_port           = 27017
  ip_protocol       = "tcp"
}
