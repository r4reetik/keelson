# Keelson on one EC2 instance: the Terraform and provider versions it is written for.
# deploy.sh runs this with Terraform or OpenTofu; deploy/aws/README.md says what it creates.

terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}
