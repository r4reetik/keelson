# What a Keelson deployment on EC2 can be told. deploy.sh asks for the ones most people change and writes them to
# deploy/aws/deployments/<name>.tfvars; anything else goes in <name>.override.tfvars beside it (README.md lists them).

variable "name" {
  description = "Name of this deployment, used in resource names and tags. Lowercase letters, digits and dashes."
  type        = string
  default     = "keelson"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,18}[a-z0-9]$", var.name))
    error_message = "Use 2 to 20 lowercase letters, digits and dashes, starting with a letter."
  }
}

variable "region" {
  description = "AWS region to run in, such as us-east-1."
  type        = string
  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]$", var.region))
    error_message = "Give a region code such as us-east-1 or eu-west-2."
  }
}

variable "aws_profile" {
  description = "AWS CLI profile Terraform signs in with. Null uses the environment (AWS_PROFILE, keys or a role)."
  type        = string
  default     = null
}

variable "hostname" {
  description = "The name people open Keelson at, such as keelson.example.com. Its DNS must point at the instance's address."
  type        = string
  validation {
    condition     = can(regex("^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$", var.hostname))
    error_message = "Give a lowercase hostname such as keelson.example.com, without https:// or a path."
  }
}

variable "acme_email" {
  description = "Email for the Let's Encrypt account (optional). Let's Encrypt uses it for notices about the account."
  type        = string
  default     = ""
  validation {
    condition     = var.acme_email == "" || can(regex("^[^@\\s\"]+@[^@\\s\"]+\\.[^@\\s\"]+$", var.acme_email))
    error_message = "Give an email address, or leave it empty."
  }
}

variable "route53_zone_id" {
  description = "Route 53 hosted zone in this account to create the hostname's A record in. Empty: you create the record yourself."
  type        = string
  default     = ""
}

variable "route53_replace_record" {
  description = "Replace an A record for the hostname that already exists in the hosted zone."
  type        = bool
  default     = false
}

variable "https_cidrs" {
  description = "IPv4 ranges that may open Keelson over HTTPS. Port 80 stays open to everyone: Let's Encrypt checks the name there, and it only redirects to HTTPS."
  type        = list(string)
  default     = ["0.0.0.0/0"]
  validation {
    condition     = length(var.https_cidrs) > 0 && alltrue([for c in var.https_cidrs : can(cidrnetmask(c))])
    error_message = "Give at least one IPv4 range in CIDR form, such as 203.0.113.0/24 or 0.0.0.0/0."
  }
}

variable "ssh_cidrs" {
  description = "IPv4 ranges that may connect over SSH. Empty (the default) opens no SSH port: connect with Session Manager instead."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for c in var.ssh_cidrs : can(cidrnetmask(c)) && c != "0.0.0.0/0"])
    error_message = "Give IPv4 ranges in CIDR form. SSH is never opened to the whole internet."
  }
}

variable "ssh_key_name" {
  description = "Name of an EC2 key pair for SSH, with ssh_cidrs. Empty: no key pair."
  type        = string
  default     = ""
}

variable "instance_type" {
  description = "EC2 instance type. Scans run Trivy and Grype, so 8 GB of memory is the comfortable minimum. Graviton (arm64) types cost less."
  type        = string
  default     = "m7g.large"
}

variable "root_volume_gb" {
  description = "Size of the system disk in GB: Ubuntu, Docker and its images."
  type        = number
  default     = 30
  validation {
    condition     = var.root_volume_gb >= 20
    error_message = "Give at least 20 GB."
  }
}

variable "data_volume_gb" {
  description = "Size of the data disk in GB: Keelson's database, the scanners' databases (about 6 GB) and the images Trivy unpacks while it reads them. It can grow later; it can't shrink."
  type        = number
  default     = 100
  validation {
    condition     = var.data_volume_gb >= 30
    error_message = "Give at least 30 GB."
  }
}

variable "subnet_id" {
  description = "Public subnet (with a route to an internet gateway) to run in. Empty: a VPC of its own is made."
  type        = string
  default     = ""
}

variable "vpc_cidr" {
  description = "Address range of the VPC made when subnet_id is empty."
  type        = string
  default     = "10.42.0.0/16"
  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && tonumber(split("/", var.vpc_cidr)[1]) <= 24
    error_message = "Give an IPv4 range of /24 or larger."
  }
}

variable "flow_logs" {
  description = "Keep VPC flow logs in CloudWatch Logs for the VPC made here (not for a subnet you give)."
  type        = bool
  default     = true
}

variable "flow_logs_days" {
  description = "Days to keep VPC flow logs."
  type        = number
  default     = 90

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.flow_logs_days)
    error_message = "CloudWatch Logs keeps logs for 1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545 or 731 days, or 3, 5, 6, 7, 8, 9 or 10 years (1096 to 3653 days)."
  }
}

variable "ubuntu_release" {
  description = "Ubuntu LTS release the instance starts from, such as 26.04. Changing it applies only when the instance is replaced."
  type        = string
  default     = "26.04"
  validation {
    condition     = can(regex("^[0-9]{2}\\.04$", var.ubuntu_release))
    error_message = "Give an LTS release such as 26.04."
  }
}

variable "release_line" {
  description = "Keelson release line installed on first boot, such as 0.26. Empty: the newest. Afterwards keelsonctl update moves between lines."
  type        = string
  default     = ""
  validation {
    condition     = var.release_line == "" || can(regex("^(0\\.[0-9]+|[1-9][0-9]*)$", var.release_line))
    error_message = "Give a release line such as 0.26 (before 1.0) or 1, or leave it empty."
  }
}

variable "scan_this_account" {
  description = "Give the instance's role AWS's SecurityAudit policy, the ECR pulls and the Amplify reads, so Keelson can scan this account with \"This machine's role\" and no access key."
  type        = bool
  default     = false
}

variable "assume_role_name" {
  description = "Name of the role Keelson assumes in other accounts (Add accounts suggests KeelsonAudit). Empty: the instance's role may assume none."
  type        = string
  default     = ""
  validation {
    condition     = var.assume_role_name == "" || can(regex("^[\\w+=,.@/-]{1,512}$", var.assume_role_name))
    error_message = "Give a role name, such as KeelsonAudit or audit/KeelsonAudit."
  }
}

variable "auto_update" {
  description = "Every night, take Keelson's compatible updates (its release line), Caddy's and the deploy tools'. Ubuntu and Docker update on their own either way."
  type        = bool
  default     = true
}

variable "update_time" {
  description = "When the nightly update runs, as HH:MM in UTC."
  type        = string
  default     = "03:30"
  validation {
    condition     = can(regex("^([01][0-9]|2[0-3]):[0-5][0-9]$", var.update_time))
    error_message = "Give a time as HH:MM, in UTC."
  }
}

variable "reboot_time" {
  description = "When the instance restarts, as HH:MM in UTC, on days an Ubuntu update needs it. Keelson starts again by itself."
  type        = string
  default     = "04:30"
  validation {
    condition     = can(regex("^([01][0-9]|2[0-3]):[0-5][0-9]$", var.reboot_time))
    error_message = "Give a time as HH:MM, in UTC."
  }
}

variable "snapshot_days" {
  description = "Days of daily snapshots of the data disk to keep. 0 takes none."
  type        = number
  default     = 7
  validation {
    condition     = var.snapshot_days >= 0 && var.snapshot_days <= 1000
    error_message = "Give a number from 0 to 1000."
  }
}

variable "tags" {
  description = "Tags added to everything this creates."
  type        = map(string)
  default     = {}
}
