# modules/iam
#
# Materializes Lab 01 (IAM Identity Security) as code: an account-wide
# password policy plus a least-privilege example group, instead of the
# manually-clicked-through console version described in
# ../../lab-01-iam-security/README.md.

variable "project_name" {
  type = string
}

variable "read_only_bucket_arn" {
  description = "ARN of the S3 bucket the read-only group is scoped to."
  type        = string
}

# Account password policy: enforced for every IAM user in the account,
# mirroring the "password complexity & rotation" control from Lab 01.
resource "aws_iam_account_password_policy" "this" {
  minimum_password_length        = 14
  require_uppercase_characters   = true
  require_lowercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
  password_reuse_prevention      = 5
}

# A least-privilege example group: read-only access to exactly one bucket,
# nothing else. This is the Terraform equivalent of the hand-written JSON
# policy documented in lab-01-iam-security/README.md.
resource "aws_iam_group" "read_only" {
  name = "${var.project_name}-read-only"
}

resource "aws_iam_policy" "read_only_s3" {
  name        = "${var.project_name}-read-only-s3-policy"
  description = "Least-privilege read-only access to a single S3 bucket."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowReadOnlyS3Access"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:ListBucket",
        ]
        Resource = [
          var.read_only_bucket_arn,
          "${var.read_only_bucket_arn}/*",
        ]
      }
    ]
  })
}

resource "aws_iam_group_policy_attachment" "read_only_s3" {
  group      = aws_iam_group.read_only.name
  policy_arn = aws_iam_policy.read_only_s3.arn
}

output "read_only_group_name" {
  value = aws_iam_group.read_only.name
}
