output "owned_role_arn" {
  description = "ARN of the canary role (the remediation PR edits its subjects)."
  value       = aws_iam_role.canary.arn
}

output "signing_key_arn" {
  description = "ARN of the asymmetric key that signs collector run manifests."
  value       = aws_kms_key.signing.arn
}

output "account_id" {
  description = "Account the stack was deployed to."
  value       = data.aws_caller_identity.current.account_id
}

output "partition" {
  description = "AWS partition the stack was deployed to."
  value       = data.aws_partition.current.partition
}
