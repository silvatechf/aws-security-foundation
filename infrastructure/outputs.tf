output "vpc_id" {
  description = "ID of the VPC deployed for Lab 02."
  value       = module.networking.vpc_id
}

output "s3_bucket_name" {
  description = "Name of the hardened data bucket deployed for Lab 03."
  value       = module.storage.bucket_name
}

output "cloudtrail_arn" {
  description = "ARN of the multi-region CloudTrail deployed for Lab 04."
  value       = module.monitoring.trail_arn
}

output "compliance_lambda_arn" {
  description = "ARN of the continuous compliance Lambda deployed for Lab 05."
  value       = module.compliance_lambda.function_arn
}

output "compliance_alerts_topic_arn" {
  description = "ARN of the SNS topic that delivers public-bucket alerts."
  value       = module.compliance_lambda.alerts_topic_arn
}
