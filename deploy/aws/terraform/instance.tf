# The instance, its fixed public address, and the hostname's A record when its zone is in Route 53 here.
#
# The instance only holds the system: on first boot, bootstrap.sh.tftpl fetches keelsonctl, which installs Docker,
# mounts the data disk and starts Keelson behind Caddy. A newer Ubuntu image or a changed bootstrap doesn't replace a
# running instance (ignore_changes); `terraform apply -replace=aws_instance.this` does, and the new one carries on
# from the data disk.

resource "aws_instance" "this" {
  ami                         = data.aws_ssm_parameter.ubuntu.insecure_value
  instance_type               = var.instance_type
  subnet_id                   = local.subnet_id
  vpc_security_group_ids      = [aws_security_group.this.id]
  iam_instance_profile        = aws_iam_instance_profile.instance.name
  key_name                    = var.ssh_key_name == "" ? null : var.ssh_key_name
  monitoring                  = false
  user_data_replace_on_change = false
  # A public address from the start, so the first boot can download before the Elastic IP takes its place.
  associate_public_ip_address = true

  user_data = templatefile("${path.module}/bootstrap.sh.tftpl", {
    bucket = aws_s3_bucket.deploy.id
    region = var.region
  })

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = local.hop_limit
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    encrypted             = true
    delete_on_termination = true
    tags                  = { Name = "${var.name}-system" }
  }

  maintenance_options {
    auto_recovery = "default"
  }

  tags = { Name = var.name }

  lifecycle {
    ignore_changes = [ami, user_data]
    precondition {
      condition     = contains(data.aws_ec2_instance_type_offerings.zones.locations, local.subnet_zone)
      error_message = "${var.instance_type} isn't offered in ${local.subnet_zone}, the subnet's zone. Choose another instance type or subnet."
    }
    precondition {
      condition     = aws_ebs_volume.data.availability_zone == local.subnet_zone
      error_message = "The data disk is in ${aws_ebs_volume.data.availability_zone} and the subnet in ${local.subnet_zone}, and an instance can only use a disk in its own zone. Choose a subnet in ${aws_ebs_volume.data.availability_zone}."
    }
  }

  # The first boot reads these straight away.
  depends_on = [
    aws_s3_object.keelsonctl,
    aws_s3_object.config,
    aws_iam_role_policy.deploy_files,
    aws_iam_role_policy_attachment.ssm,
    aws_route_table_association.public,
  ]
}

resource "aws_eip" "this" {
  domain     = "vpc"
  tags       = { Name = var.name }
  depends_on = [aws_internet_gateway.this]
}

resource "aws_eip_association" "this" {
  instance_id   = aws_instance.this.id
  allocation_id = aws_eip.this.id
}

resource "aws_route53_record" "this" {
  count           = var.route53_zone_id == "" ? 0 : 1
  zone_id         = var.route53_zone_id
  name            = var.hostname
  type            = "A"
  ttl             = 300
  records         = [aws_eip.this.public_ip]
  allow_overwrite = var.route53_replace_record
}
