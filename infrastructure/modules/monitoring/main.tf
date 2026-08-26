# modules/monitoring
#
# Materializes Lab 04 (Cloud Operations & Monitoring) as code: a
# multi-region CloudTrail trail (the account's audit log) writing to a
# dedicated, private log bucket, plus a CloudWatch Log Group for the
# compliance Lambda's execution logs. See
# ../../lab-04-cloud-operations/README.md for the reasoning.

variable "project_name" {
  type = string
}

resource "random_id" "trail_suffix" {
  byte_length = 4
}

# Dedicated bucket for CloudTrail logs -- kept separate from the "data"
# bucket in modules/storage so audit logs are never mixed with application
# data, and so their access policy can stay narrowly scoped to CloudTrail
# itself.
resource "aws_s3_bucket" "trail_logs" {
  bucket = "${var.project_name}-trail-logs-${random_id.trail_suffix.hex}"
}

resource "aws_s3_bucket_public_access_block" "trail_logs" {
  bucket                  = aws_s3_bucket.trail_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_caller_identity" "current" {}

# CloudTrail can only write to this bucket if the bucket policy explicitly
# allows the cloudtrail.amazonaws.com service principal to do so.
resource "aws_s3_bucket_policy" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail_logs.arn
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail_logs.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" }
        }
      }
    ]
  })
}

resource "aws_cloudtrail" "main" {
  name                          = "${var.project_name}-trail"
  s3_bucket_name                = aws_s3_bucket.trail_logs.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true

  depends_on = [aws_s3_bucket_policy.trail_logs]
}

# Log group the compliance Lambda writes to (Lambda creates this
# automatically on first invocation, but declaring it explicitly lets us
# control the retention period instead of keeping logs forever by default).
resource "aws_cloudwatch_log_group" "compliance_lambda" {
  name              = "/aws/lambda/${var.project_name}-compliance-scanner"
  retention_in_days = 30
}

output "trail_arn" {
  value = aws_cloudtrail.main.arn
}

output "compliance_lambda_log_group_name" {
  value = aws_cloudwatch_log_group.compliance_lambda.name
}
