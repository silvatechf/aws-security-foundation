# 🔒 Lab 01 · IAM Identity Security

## Overview

This lab focused on building a secure identity foundation in AWS Identity and
Access Management (IAM) — the control plane that governs *who* can do *what*
in an AWS account. Rather than relying on the root account or broad
`AdministratorAccess` policies, the goal was to model a real organizational
identity structure with least-privilege access baked in from the start.

## What Was Built

- **IAM Users** representing distinct human identities, instead of shared
  credentials
- **IAM Groups** to attach permissions at the team/role level rather than
  per-user, reducing policy sprawl
- **IAM Roles** for delegated, temporary access (avoiding long-lived
  credentials wherever possible)
- **Custom JSON policies** written from scratch, granting only specific,
  individually-named actions (e.g. `s3:GetObject`, `s3:ListBucket`) within
  the IAM, S3, and EC2 namespaces each group actually needed — never a
  namespace wildcard like `s3:*`
- **Multi-Factor Authentication (MFA)** enabled on privileged accounts to
  protect against credential theft
- **Account password policy** enforcing minimum length, complexity
  (uppercase/lowercase/number/symbol), and periodic rotation

## Security Controls Applied

| Control | Purpose | AWS Feature |
|---------|---------|-------------|
| Least-privilege policies | Limit blast radius of a compromised identity | IAM JSON policies |
| Group-based permission assignment | Consistent, auditable access management | IAM Groups |
| MFA enforcement | Mitigate stolen/leaked credentials | IAM MFA |
| Password complexity & rotation | Reduce brute-force and credential-reuse risk | IAM Account Password Policy |
| No use of root for daily tasks | Protect the highest-privilege identity | IAM best practice |

## Example Policy: Least-Privilege S3 Read Access

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowReadOnlyS3Access",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:ListBucket"
      ],
      "Resource": [
        "arn:aws:s3:::project-bucket",
        "arn:aws:s3:::project-bucket/*"
      ]
    }
  ]
}
```

This policy grants only read access to a single named bucket — no wildcard
resources, no write/delete actions, no access to any other bucket in the
account.

## Architecture Diagram (Text)

```
                     ┌────────────────────┐
                     │   AWS Account Root  │  (never used day-to-day)
                     └──────────┬──────────┘
                                │
                 ┌──────────────┴──────────────┐
                 │           IAM                │
                 └──────────────┬──────────────┘
        ┌────────────┬──────────┴──────────┬────────────┐
        │            │                     │            │
   ┌────▼────┐  ┌────▼────┐          ┌─────▼────┐  ┌─────▼─────┐
   │  Group:  │  │  Group:  │          │  Group:  │  │   Role:   │
   │  Admins  │  │Developers│          │ ReadOnly │  │  EC2App   │
   └────┬────┘  └────┬────┘          └─────┬────┘  └─────┬─────┘
        │            │                      │              │
     User A       User B, C              User D      Assumed by EC2
   (MFA req.)   (least-priv S3/EC2)    (S3 GetObject)   instances
```

## Lessons Learned

Writing policies from scratch (instead of attaching `AdministratorAccess`)
forced a much deeper understanding of the AWS action namespace and how easy
it is to over-grant permissions "just to make it work." The biggest
takeaway: least-privilege is not a one-time setup — it's a discipline of
continuously auditing who has access to what, and why. MFA and password
policies are cheap to configure but close off entire classes of
credential-based attacks, which is exactly the kind of high-leverage control
a security engineer should prioritize early.
