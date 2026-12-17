resource "aws_security_group" "app_host" {
  name        = "${var.project_name}-${var.environment}-app-sg"
  description = "Least-privilege firewall rules for private LoanTracker EC2 host (SSM administered, zero SSH ingress)."
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-${var.environment}-app-sg"
  }
}

# Created only when app_trusted_cidr is explicitly set; SSH (22) is intentionally omitted in favor of Systems Manager Session Manager.
resource "aws_vpc_security_group_ingress_rule" "https_app" {
  count = var.app_trusted_cidr != null ? 1 : 0

  security_group_id = aws_security_group.app_host.id
  description       = "Allow HTTPS (TCP 443) from configured trusted CIDR for future TLS reverse-proxy/ALB integration."
  cidr_ipv4         = var.app_trusted_cidr
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# Outbound HTTPS (443) for SSM VPC endpoints inside VPC and OS/container registry updates when NAT egress is enabled.
resource "aws_vpc_security_group_egress_rule" "https_outbound" {
  security_group_id = aws_security_group.app_host.id
  description       = "Allow outbound HTTPS (TCP 443) for SSM endpoints and container/OS updates."
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# Outbound MongoDB Atlas TLS port (27017) for managed Atlas database connectivity (via NAT EIP or PrivateLink).
resource "aws_vpc_security_group_egress_rule" "mongodb_atlas_outbound" {
  security_group_id = aws_security_group.app_host.id
  description       = "Allow outbound TCP 27017 for encrypted MongoDB Atlas connections."
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 27017
  to_port           = 27017
  ip_protocol       = "tcp"
}

# Dedicated security group for SSM Interface VPC Endpoints accepting TLS strictly from app_host SG.
resource "aws_security_group" "vpc_endpoints" {
  count = var.enable_ssm_vpc_endpoints ? 1 : 0

  name        = "${var.project_name}-${var.environment}-vpce-sg"
  description = "Restrict Systems Manager VPC Interface Endpoints to HTTPS (443) from app_host SG only."
  vpc_id      = aws_vpc.main.id

  tags = {
    Name = "${var.project_name}-${var.environment}-vpce-sg"
  }
}

resource "aws_vpc_security_group_ingress_rule" "vpc_endpoints_https" {
  count = var.enable_ssm_vpc_endpoints ? 1 : 0

  security_group_id            = aws_security_group.vpc_endpoints[0].id
  description                  = "Allow HTTPS (TCP 443) strictly from LoanTracker private EC2 host security group."
  referenced_security_group_id = aws_security_group.app_host.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}
