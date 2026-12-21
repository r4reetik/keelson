# The network: a VPC of its own with one public subnet (unless a subnet is given), and the security group.
# Port 80 is open to everyone because Let's Encrypt checks the name there and Caddy only redirects it to HTTPS; port 443
# is open to the ranges chosen; nothing else comes in, and Keelson's own port is never published on the instance.

resource "aws_vpc" "this" {
  count                = local.new_vpc ? 1 : 0
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name }
}

# The VPC's default security group lets its members reach each other; nothing here uses it, so it lets nothing in or out.
resource "aws_default_security_group" "this" {
  count  = local.new_vpc ? 1 : 0
  vpc_id = aws_vpc.this[0].id
  tags   = { Name = "${var.name}-default-unused" }
}

resource "aws_internet_gateway" "this" {
  count  = local.new_vpc ? 1 : 0
  vpc_id = aws_vpc.this[0].id
  tags   = { Name = var.name }
}

resource "aws_subnet" "public" {
  count                   = local.new_vpc ? 1 : 0
  vpc_id                  = aws_vpc.this[0].id
  cidr_block              = cidrsubnet(var.vpc_cidr, 24 - tonumber(split("/", var.vpc_cidr)[1]), 0)
  availability_zone       = local.zone
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.name}-public" }

  # Made in one zone for good: the data disk is there (local.subnet_zone).
  lifecycle {
    ignore_changes = [availability_zone]
  }
}

resource "aws_route_table" "public" {
  count  = local.new_vpc ? 1 : 0
  vpc_id = aws_vpc.this[0].id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this[0].id
  }
  tags = { Name = "${var.name}-public" }
}

resource "aws_route_table_association" "public" {
  count          = local.new_vpc ? 1 : 0
  subnet_id      = aws_subnet.public[0].id
  route_table_id = aws_route_table.public[0].id
}

# Flow logs for the VPC made here, so Keelson's own check on VPCs without them (AMO-002) has nothing to say about it.
resource "aws_cloudwatch_log_group" "flow" {
  count             = local.new_vpc && var.flow_logs ? 1 : 0
  name              = "/keelson/${var.name}/vpc-flow-logs"
  retention_in_days = var.flow_logs_days
}

data "aws_iam_policy_document" "flow_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "flow" {
  count              = local.new_vpc && var.flow_logs ? 1 : 0
  name               = "${var.name}-flow-logs"
  description        = "Lets VPC flow logs of Keelson's VPC (${var.name}) write to CloudWatch Logs."
  assume_role_policy = data.aws_iam_policy_document.flow_trust.json
}

resource "aws_iam_role_policy" "flow" {
  count = local.new_vpc && var.flow_logs ? 1 : 0
  name  = "write-flow-logs"
  role  = aws_iam_role.flow[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
      Resource = "${aws_cloudwatch_log_group.flow[0].arn}:*"
    }]
  })
}

resource "aws_flow_log" "this" {
  count                    = local.new_vpc && var.flow_logs ? 1 : 0
  vpc_id                   = aws_vpc.this[0].id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow[0].arn
  iam_role_arn             = aws_iam_role.flow[0].arn
  max_aggregation_interval = 600
  tags                     = { Name = var.name }
}

resource "aws_security_group" "this" {
  name_prefix = "${var.name}-"
  # EC2 takes only letters, digits, spaces and ._-:/()#,@[]+=&;{}!$* in descriptions: no apostrophes.
  description = "Keelson: HTTPS from the chosen ranges, and HTTP for certificate checks and redirects"
  vpc_id      = local.vpc_id
  tags        = { Name = var.name }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "http" {
  security_group_id = aws_security_group.this.id
  description       = "Certificate checks; everything else is redirected to HTTPS"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  for_each          = toset(var.https_cidrs)
  security_group_id = aws_security_group.this.id
  description       = "Keelson over HTTPS"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  for_each          = toset(var.ssh_cidrs)
  security_group_id = aws_security_group.this.id
  description       = "SSH"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = each.value
}

# Out to anywhere: the platforms Keelson scans (some on ports of their own, such as a Gitea instance), GitHub's and
# Docker's registries, Ubuntu's mirrors, Let's Encrypt, AWS's APIs and the vendors' lists Keelson reads.
resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.this.id
  description       = "Everything Keelson, Ubuntu and Docker reach"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}
