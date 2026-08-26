# 🏗️ Infrastructure — Unified Deployment

This folder deploys **all five labs as one connected environment** using
Terraform, instead of five separate manual console walkthroughs. Each lab's
folder still documents the reasoning behind every decision — this is the
"and then I automated it all" chapter of the same story.

## What Gets Deployed

| Module | Maps to | Resources |
|--------|---------|-----------|
| `modules/iam` | Lab 01 | Account password policy, least-privilege read-only IAM group |
| `modules/networking` | Lab 02 | VPC, 2 public + 2 private subnets across 2 AZs, IGW, route tables, security group |
| `modules/storage` | Lab 03 | Versioned S3 bucket, Block Public Access, deny-delete bucket policy |
| `modules/monitoring` | Lab 04 | Multi-region CloudTrail trail, dedicated log bucket, CloudWatch Log Group |
| `modules/compliance-lambda` | Lab 05 | Lambda scanner, EventBridge schedule, SNS alerting, least-privilege execution role |

`main.tf` wires these five modules together — for example, the IAM
read-only group is scoped to the exact bucket ARN created by the storage
module, and the compliance Lambda writes to the exact log group created by
the monitoring module. Nothing here is standalone; it's one dependency
graph.

## Prerequisites

- [Terraform](https://developer.hashicorp.com/terraform/install) >= 1.5.0
- An AWS account with credentials configured (`aws configure`)
- An IAM identity with permission to create IAM, VPC, S3, CloudTrail,
  Lambda, EventBridge, and SNS resources

## Deploying

```bash
cp terraform.tfvars.example terraform.tfvars
# edit terraform.tfvars with your own alert_email, region, etc.

terraform init
terraform plan    # review exactly what will be created
terraform apply
```

You'll get an SNS subscription confirmation email — confirm it once to
start receiving compliance alerts.

## ⚠️ A Note on Cost

- IAM, VPC, S3, and CloudTrail (management events only) cost **nothing** at
  rest in this configuration.
- The Lambda and its hourly schedule stay comfortably inside the AWS Free
  Tier for a portfolio demo.
- Nothing in this stack provisions EC2 or a NAT Gateway on purpose — those
  are the pieces that actually cost money if left running, and they weren't
  essential to the security story this repo is telling.

## ⚠️ A Note on Duplicated Lambda Code

`modules/compliance-lambda/src/lambda_handler.py` is a **copy** of
`../../lab-05-continuous-compliance/lambda_handler.py`, not a shared
reference — this stack (Terraform) and Lab 05 (AWS SAM) are two independent
deployment paths for the identical scanning logic. This is intentional (it
lets each deployment method be demonstrated standalone), but it is a real
maintenance risk: if you fix a bug or change the detection logic in one
copy, **you must apply the same change to the other**, or the two
deployments will drift apart silently. If this repo grows further, the
more correct long-term fix is a single shared package (e.g. published as a
Lambda Layer, or imported from `tools/s3-public-bucket-scanner` directly)
that both deployment methods reference — noted here rather than done now,
to avoid adding complexity beyond what this portfolio currently needs.

## Tearing It Down

```bash
terraform destroy
```

This is meant to be spun up for a demo or a screenshot and torn back down —
not left running indefinitely.

## A Note on Validation

I don't have a sandboxed environment with Terraform CLI or registry access
to run `terraform init/plan/validate` myself, so I checked this
configuration by hand: every file parses as valid HCL, all braces balance,
and each resource/module reference is wired to the correct output. Please
run `terraform validate` and `terraform plan` yourself before applying, and
let me know if anything doesn't line up — I'll fix it.
