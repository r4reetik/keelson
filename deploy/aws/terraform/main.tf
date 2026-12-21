# The provider, what is looked up before anything is made, and the values the other files share.
# The instance runs Ubuntu LTS from Canonical's own public parameter, for the architecture of the instance type, in an
# availability zone that offers that type.

provider "aws" {
  region  = var.region
  profile = var.aws_profile

  default_tags {
    tags = merge(var.tags, {
      Application       = "Keelson"
      KeelsonDeployment = var.name
      ManagedBy         = "Terraform"
    })
  }
}

data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}

data "aws_ec2_instance_type" "this" {
  instance_type = var.instance_type
}

# Where the type is offered, so a VPC made here puts its subnet in a zone that can run it.
data "aws_ec2_instance_type_offerings" "zones" {
  location_type = "availability-zone"
  filter {
    name   = "instance-type"
    values = [var.instance_type]
  }
}

data "aws_subnet" "given" {
  count = var.subnet_id == "" ? 0 : 1
  id    = var.subnet_id
}

locals {
  architectures = data.aws_ec2_instance_type.this.supported_architectures
  arch          = contains(local.architectures, "arm64") ? "arm64" : "amd64"

  new_vpc   = var.subnet_id == ""
  zone      = local.new_vpc ? try(sort(data.aws_ec2_instance_type_offerings.zones.locations)[0], "") : data.aws_subnet.given[0].availability_zone
  vpc_id    = local.new_vpc ? aws_vpc.this[0].id : data.aws_subnet.given[0].vpc_id
  subnet_id = local.new_vpc ? aws_subnet.public[0].id : var.subnet_id
  # The zone above is only where a new subnet and data disk go. The first zone that offers the instance type can change
  # later (AWS adds a zone, another type is chosen), and a new zone would replace the data disk, so both keep the zone
  # they were made in (ignore_changes) and the instance is checked against where they are.
  subnet_zone = local.new_vpc ? aws_subnet.public[0].availability_zone : data.aws_subnet.given[0].availability_zone

  # Containers reach the metadata service only when Keelson is to sign in with the instance's role: Docker's bridge is
  # one more hop away, so a hop limit of 1 keeps every container from the role's credentials.
  machine_role = var.scan_this_account || var.assume_role_name != ""
  hop_limit    = local.machine_role ? 2 : 1

  # Who may open Keelson: when that isn't everyone, Let's Encrypt can only check the name over port 80.
  https_open = contains(var.https_cidrs, "0.0.0.0/0")

  # What keelsonctl on the instance reads (deploy.json in the bootstrap bucket). No secret is ever in it.
  instance_config = {
    format         = 1
    name           = var.name
    region         = var.region
    hostname       = var.hostname
    acme_email     = var.acme_email
    https_open     = local.https_open
    release_line   = var.release_line
    data_volume_id = aws_ebs_volume.data.id
    machine_role   = local.machine_role
    auto_update    = var.auto_update
    update_time    = var.update_time
    reboot_time    = var.reboot_time
  }
}

data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/${var.ubuntu_release}/stable/current/${local.arch}/hvm/ebs-gp3/ami-id"

  lifecycle {
    precondition {
      condition     = contains(local.architectures, "arm64") || contains(local.architectures, "x86_64")
      error_message = "${var.instance_type} runs neither arm64 nor x86_64 Linux. Choose another instance type."
    }
    precondition {
      condition     = length(data.aws_ec2_instance_type_offerings.zones.locations) > 0
      error_message = "${var.instance_type} isn't offered in ${var.region}. Choose another instance type or region."
    }
  }
}
