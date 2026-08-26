# modules/compliance-lambda
#
# Materializes Lab 05 (Continuous S3 Compliance Monitoring) as code: the
# same lambda_handler.py from ../../lab-05-continuous-compliance, deployed
# here with Terraform instead of AWS SAM -- wired directly into this
# unified stack's IAM, S3, and monitoring modules.

variable "project_name" {
  type = string
}

variable "alert_email" {
  type = string
}

variable "schedule_expression" {
  type = string
}

variable "log_group_name" {
  description = "Name of the pre-created CloudWatch Log Group (from modules/monitoring) this function writes to."
  type        = string
}

data "archive_file" "lambda_zip" {
  type        = "zip"
  source_dir  = "${path.module}/src"
  output_path = "${path.module}/build/lambda.zip"
}

resource "aws_sns_topic" "compliance_alerts" {
  name = "${var.project_name}-compliance-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.compliance_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# Least-privilege execution role: this function can only read bucket
# metadata, publish to its own alert topic, and write its own logs -- it
# cannot modify or delete any resource in the account.
resource "aws_iam_role" "lambda_exec" {
  name = "${var.project_name}-compliance-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "lambda.amazonaws.com" }
        Action    = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_role_policy" "lambda_exec" {
  name = "${var.project_name}-compliance-lambda-policy"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadOnlyS3Inspection"
        Effect = "Allow"
        Action = [
          "s3:ListAllMyBuckets",
          "s3:GetBucketAcl",
          "s3:GetBucketPolicyStatus",
          "s3:GetBucketPublicAccessBlock",
        ]
        Resource = "*"
      },
      {
        Sid      = "PublishToOwnAlertTopicOnly"
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.compliance_alerts.arn
      },
      {
        Sid    = "WriteOwnLogsOnly"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = "arn:aws:logs:*:*:log-group:${var.log_group_name}:*"
      }
    ]
  })
}

resource "aws_lambda_function" "compliance_scanner" {
  function_name = "${var.project_name}-compliance-scanner"
  role          = aws_iam_role.lambda_exec.arn
  handler       = "lambda_handler.lambda_handler"
  runtime       = "python3.12"
  timeout       = 60
  memory_size   = 128

  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.compliance_alerts.arn
    }
  }
}

resource "aws_cloudwatch_event_rule" "schedule" {
  name                = "${var.project_name}-compliance-scan-schedule"
  description         = "Triggers the S3 compliance scan on a recurring basis."
  schedule_expression = var.schedule_expression
}

resource "aws_cloudwatch_event_target" "lambda" {
  rule = aws_cloudwatch_event_rule.schedule.name
  arn  = aws_lambda_function.compliance_scanner.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.compliance_scanner.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.schedule.arn
}

output "function_arn" {
  value = aws_lambda_function.compliance_scanner.arn
}

output "alerts_topic_arn" {
  value = aws_sns_topic.compliance_alerts.arn
}
