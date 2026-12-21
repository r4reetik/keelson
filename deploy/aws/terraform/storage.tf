# Where things are kept: the data disk, its daily snapshots, and the bucket the instance reads its deploy files from.
#
# Keelson's data, Caddy's certificates and keelsonctl's backups are on a disk of their own, so the instance can be
# replaced (a new Ubuntu release, a lost instance) without losing them, and destroying the deployment leaves a final
# snapshot. The bucket holds keelsonctl and deploy.json, never a secret: the instance fetches them at first boot and on
# every `keelsonctl sync`, so running deploy.sh again changes a running instance without replacing it.

resource "aws_ebs_volume" "data" {
  availability_zone = local.zone
  size              = var.data_volume_gb
  type              = "gp3"
  encrypted         = true
  final_snapshot    = true
  tags = {
    Name        = "${var.name}-data"
    KeelsonData = var.name
  }

  # A disk can't move zones: a new zone would make a new, empty disk. deploy.sh also refuses any plan that replaces it.
  lifecycle {
    ignore_changes = [availability_zone]
  }
}

resource "aws_volume_attachment" "data" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.data.id
  instance_id = aws_instance.this.id
  # Stopping first unmounts the disk cleanly when the instance is replaced.
  stop_instance_before_detaching = true
}

resource "aws_dlm_lifecycle_policy" "data" {
  count              = var.snapshot_days > 0 ? 1 : 0
  description        = "Keelson ${var.name} daily snapshots of the data disk"
  execution_role_arn = aws_iam_role.dlm[0].arn
  state              = "ENABLED"

  policy_details {
    resource_types = ["VOLUME"]
    target_tags    = { KeelsonData = var.name }

    schedule {
      name      = "Daily"
      copy_tags = true
      create_rule {
        interval      = 24
        interval_unit = "HOURS"
        times         = ["05:00"]
      }
      retain_rule {
        count = var.snapshot_days
      }
    }
  }

  depends_on = [aws_iam_role_policy_attachment.dlm]
}

resource "aws_s3_bucket" "deploy" {
  bucket_prefix = "${var.name}-deploy-"
  # Only keelsonctl and deploy.json are in it, both made again from this folder.
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "deploy" {
  bucket                  = aws_s3_bucket.deploy.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "deploy" {
  bucket = aws_s3_bucket.deploy.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "deploy" {
  bucket = aws_s3_bucket.deploy.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "deploy" {
  bucket = aws_s3_bucket.deploy.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "HttpsOnly"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.deploy.arn, "${aws_s3_bucket.deploy.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
  depends_on = [aws_s3_bucket_public_access_block.deploy]
}

resource "aws_s3_object" "keelsonctl" {
  bucket       = aws_s3_bucket.deploy.id
  key          = "keelsonctl"
  source       = "${path.module}/../instance/keelsonctl"
  source_hash  = filemd5("${path.module}/../instance/keelsonctl")
  content_type = "text/x-python"
}

resource "aws_s3_object" "config" {
  bucket       = aws_s3_bucket.deploy.id
  key          = "deploy.json"
  content      = jsonencode(local.instance_config)
  content_type = "application/json"
}
