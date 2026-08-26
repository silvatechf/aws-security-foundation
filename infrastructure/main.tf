# main.tf
#
# This is the single entry point that deploys the entire
# aws-security-foundation environment as one connected stack: IAM (Lab 01)
# + VPC (Lab 02) + S3 (Lab 03) + CloudTrail/CloudWatch (Lab 04) +
# continuous compliance Lambda (Lab 05).
#
# Each lab's folder still documents the manual, console-driven version and
# the reasoning behind each decision. This file is the "and then I
# automated the whole thing" chapter of that same story.

module "networking" {
  source = "./modules/networking"

  project_name = var.project_name
  vpc_cidr     = var.vpc_cidr
}

module "storage" {
  source = "./modules/storage"

  project_name = var.project_name
}

module "iam" {
  source = "./modules/iam"

  project_name          = var.project_name
  read_only_bucket_arn  = module.storage.bucket_arn
}

module "monitoring" {
  source = "./modules/monitoring"

  project_name = var.project_name
}

module "compliance_lambda" {
  source = "./modules/compliance-lambda"

  project_name         = var.project_name
  alert_email          = var.alert_email
  schedule_expression  = var.compliance_scan_schedule
  log_group_name       = module.monitoring.compliance_lambda_log_group_name
}
