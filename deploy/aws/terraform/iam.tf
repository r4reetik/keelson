# The instance's role, and the role Data Lifecycle Manager snapshots the data disk with.
#
# The instance's role always has Session Manager (no SSH key or port is needed to reach the instance) and may read the
# deploy files in its own bucket. Keelson can sign in with it only when asked: SecurityAudit and the reads Keelson's own
# session policy adds (src/shared/aws.ts, which test/deploy.test.ts compares with this) to scan this account, and
# sts:AssumeRole on one role name to scan other accounts through the role each trusts with its entity's external ID.

data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "instance" {
  name               = "${var.name}-instance"
  description        = "Keelson's EC2 instance (${var.name}): Session Manager, its deploy files, and what Keelson may read with it."
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_instance_profile" "instance" {
  name = "${var.name}-instance"
  role = aws_iam_role.instance.name
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "deploy_files" {
  name = "read-deploy-files"
  role = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "${aws_s3_bucket.deploy.arn}/*"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "security_audit" {
  count      = var.scan_this_account ? 1 : 0
  role       = aws_iam_role.instance.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy" "keelson_reads" {
  count = var.scan_this_account ? 1 : 0
  name  = "keelson-reads"
  role  = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "PullImagesToScan"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        Resource = "*"
      },
      {
        Sid      = "ReadsSecurityAuditLeavesOut"
        Effect   = "Allow"
        Action   = ["amplify:ListApps", "amplify:ListBranches"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_role_policy" "assume_audit_roles" {
  count = var.assume_role_name == "" ? 0 : 1
  name  = "assume-keelson-roles"
  role  = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["sts:AssumeRole"]
      Resource = "arn:${data.aws_partition.current.partition}:iam::*:role/${trim(var.assume_role_name, "/")}"
    }]
  })
}

data "aws_iam_policy_document" "dlm_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["dlm.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "dlm" {
  count              = var.snapshot_days > 0 ? 1 : 0
  name               = "${var.name}-snapshots"
  description        = "Lets Data Lifecycle Manager snapshot Keelson's data disk (${var.name})."
  assume_role_policy = data.aws_iam_policy_document.dlm_trust.json
}

resource "aws_iam_role_policy_attachment" "dlm" {
  count      = var.snapshot_days > 0 ? 1 : 0
  role       = aws_iam_role.dlm[0].name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSDataLifecycleManagerServiceRole"
}
