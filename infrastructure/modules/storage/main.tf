# modules/storage
#
# Materializes Lab 03 (S3 Storage Security) as code: a versioned bucket,
# blocked public access, and a policy that denies object deletion --
# matching ../../lab-03-s3-storage-security/README.md.

variable "project_name" {
  type = string
}

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "main" {
  bucket = "${var.project_name}-data-${random_id.suffix.hex}"

  # This is a demo/portfolio bucket meant to be torn down with
  # `terraform destroy` after a demo -- force_destroy lets Terraform delete
  # it even if it still contains objects. Never use force_destroy = true on
  # a bucket holding real production data.
  force_destroy = true

  tags = {
    Department = "Marketing"
  }
}

# Versioning: protects against accidental overwrite/delete and is one layer
# of defense against ransomware-style attacks (see Lab 03 README).
resource "aws_s3_bucket_versioning" "main" {
  bucket = aws_s3_bucket.main.id

  versioning_configuration {
    status = "Enabled"
  }
}

# Block Public Access: the modern, account/bucket-level override that keeps
# this bucket private even if a policy or ACL is ever misconfigured to be
# public. This is exactly what tools/s3-public-bucket-scanner checks for.
resource "aws_s3_bucket_public_access_block" "main" {
  bucket = aws_s3_bucket.main.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Explicit Deny on DeleteObject: a guardrail that holds even if some other
# IAM policy in the account accidentally grants delete permissions.
#
# INTENTIONAL DESIGN NOTE: Principal = "*" here means this Deny applies to
# EVERY identity in the account, including the root user and any
# administrator -- there is no exception carved out. This is deliberate:
# the whole point of a resource-based Deny is that it cannot be bypassed by
# an over-permissioned IAM identity. The trade-off is operational, not a
# bug: to delete an object in this bucket (e.g. for legitimate cleanup),
# someone has to first modify or remove this bucket policy, which is a
# separate, auditable action (an explicit "I am relaxing the delete
# guardrail" step) rather than something a broad IAM policy can silently
# override.
resource "aws_s3_bucket_policy" "deny_delete" {
  bucket = aws_s3_bucket.main.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyObjectDeletion"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
        ]
        Resource = "${aws_s3_bucket.main.arn}/*"
      }
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.main]
}

output "bucket_name" {
  value = aws_s3_bucket.main.bucket
}

output "bucket_arn" {
  value = aws_s3_bucket.main.arn
}
