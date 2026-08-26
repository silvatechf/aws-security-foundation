# 📊 Lab 03 · S3 Storage Security

## Overview

This lab hardened an Amazon S3 bucket against the two most common causes of
storage-layer incidents: accidental/malicious deletion and unintended public
exposure — while still enabling legitimate, temporary sharing of objects.

## What Was Built

- An S3 bucket with **versioning enabled**
- A **bucket policy explicitly denying `s3:DeleteObject`** on website assets
- **Presigned URLs** for secure, time-limited, temporary object sharing
- **Static website hosting** configuration, paired with deliberate ACL review
  rather than blanket public access
- **Resource tags** (`Department: Marketing`) applied for cost allocation and
  governance visibility

## Example: Deny-Delete Bucket Policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyObjectDeletion",
      "Effect": "Deny",
      "Principal": "*",
      "Action": "s3:DeleteObject",
      "Resource": "arn:aws:s3:::my-website-bucket/*"
    }
  ]
}
```

An explicit **Deny** overrides any Allow granted elsewhere (including
`AdministratorAccess`), which is why deny-based guardrails are a stronger
control than relying purely on IAM Allow statements.

## Versioning: Recovery Control, Not a Ransomware-Prevention Guarantee

When versioning is enabled, an S3 "delete" doesn't erase an object — it adds
a delete marker while the prior version remains recoverable. This protects
against accidental deletion and against malicious overwrites (an attacker
who has write access can `PUT` an encrypted replacement, but the original
version still exists to restore from).

**This is a recovery mechanism, not a prevention mechanism.** Versioning
alone does not stop a ransomware-style attack from succeeding — an actor
with sufficient IAM permissions could still call `DeleteObjectVersion` to
permanently remove the old, clean versions. That's why the bucket policy in
this lab denies both `s3:DeleteObject` **and** `s3:DeleteObjectVersion`
(see the Terraform in `infrastructure/modules/storage`): versioning gives
you something to recover *to*, and the deny policy protects that recovery
point from being erased. For stronger ransomware resilience in a real
environment, this combination should sit alongside S3 Object Lock
(immutable retention), a proper backup strategy, and tightly scoped write
permissions — versioning plus a deny policy is a solid baseline, not a
complete answer on its own.

## Presigned URL vs. Public ACL — When to Use Which

| Use Case | Recommended Approach | Why |
|----------|----------------------|-----|
| One-time or time-limited file share with a specific person | **Presigned URL** | Expires automatically; no permanent public exposure |
| Static website assets meant to be publicly viewable (HTML/CSS/JS) | **Public read via bucket policy (scoped)** | Content is meant to be public by design |
| Internal-only files, reports, backups | **Neither — keep private, use IAM/roles** | No external exposure needed at all |
| Sharing with an external partner without an AWS account | **Presigned URL** | No AWS credentials required for the recipient |

The general rule applied throughout this lab: default to private, and only
make something public when there is a deliberate, documented reason.

## Security Controls Applied

| Control | Purpose | AWS Feature |
|---------|---------|-------------|
| Versioning | Recover from accidental/malicious overwrites or deletes | S3 Versioning |
| Explicit Deny on DeleteObject | Prevent destructive actions even if permissions are misconfigured elsewhere | Bucket Policy |
| Presigned URLs | Time-limited, credential-free sharing | S3 Presigned URLs |
| Scoped static website hosting | Public exposure limited to intended assets only | S3 Static Website Hosting |
| Resource tagging | Governance, cost tracking, ownership visibility | S3 Tags |

## Lessons Learned

The biggest shift in thinking from this lab: public access in S3 should
never be the default state you fall into by accident — it should be a
narrow, intentional exception. Explicit Deny statements are a stronger
guardrail than relying only on what IAM policies *don't* grant, because they
hold even when other permissions are misconfigured. Versioning turned out to
be one of the highest-value, lowest-effort controls in the entire lab set.
