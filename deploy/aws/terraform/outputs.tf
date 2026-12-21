# What deploy.sh reads after an apply, and what someone driving Terraform themselves needs next.

output "url" {
  description = "Where Keelson answers, once the hostname points at public_ip."
  value       = "https://${var.hostname}"
}

output "hostname" {
  value = var.hostname
}

output "public_ip" {
  description = "The instance's fixed address: point an A record for the hostname here."
  value       = aws_eip.this.public_ip
}

output "public_dns" {
  description = "AWS's name for that address: a CNAME for a subdomain may point here instead."
  value       = aws_eip.this.public_dns
}

output "dns_record" {
  description = "Made in Route 53 by this deployment, or the record to make yourself."
  value       = var.route53_zone_id == "" ? "Create an A record: ${var.hostname} -> ${aws_eip.this.public_ip}" : "Route 53 points ${var.hostname} at ${aws_eip.this.public_ip}"
}

output "instance_id" {
  value = aws_instance.this.id
}

output "region" {
  value = var.region
}

output "data_volume_id" {
  value = aws_ebs_volume.data.id
}

output "instance_role_arn" {
  description = "Who Keelson signs in as with \"This machine's role\": the trust policy of a role in another account names this."
  value       = aws_iam_role.instance.arn
}

output "connect" {
  description = "Opens a shell on the instance through Session Manager (needs the session-manager-plugin)."
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.this.id}"
}
