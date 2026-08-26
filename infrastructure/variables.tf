variable "aws_region" {
  description = "AWS region to deploy the environment into."
  type        = string
  default     = "eu-west-1"
}

variable "project_name" {
  description = "Short name used to tag and prefix every resource in this stack."
  type        = string
  default     = "aws-security-foundation"
}

variable "environment" {
  description = "Environment label applied as a tag (e.g. demo, dev)."
  type        = string
  default     = "demo"
}

variable "alert_email" {
  description = "Email address that receives SNS alerts from the compliance Lambda."
  type        = string
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.0.0.0/16"
}

variable "compliance_scan_schedule" {
  description = "EventBridge schedule expression for the compliance scanner."
  type        = string
  default     = "rate(1 hour)"
}
