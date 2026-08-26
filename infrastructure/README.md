# 🏗️ Infrastructure — Unified Deployment

For a while I had five separate labs, each with its own README explaining what I clicked through in the console. That was fine for learning, but it didn't really show that I understood how these pieces fit *together* — IAM feeding into what the VPC allows, the bucket that CloudTrail watches, the Lambda that reads all of it. So I rebuilt the whole thing as one Terraform stack.

Honestly, modules and state didn't click for me right away. I come from a Python background, so the shift from "write steps, run steps" to "describe the end state and let Terraform figure out the steps" took a few passes to actually sink in. If you're reading this and you're also newer to Terraform: I'd start with a single throwaway resource (one S3 bucket, nothing else) before touching this folder — that's what finally made `plan`/`apply`/`destroy` click for me.

## What's in here

| Module | Same idea as | What it creates |
|--------|---------|-----------|
| `modules/iam` | Lab 01 | Account password policy, a least-privilege read-only IAM group |
| `modules/networking` | Lab 02 | The VPC — 2 public + 2 private subnets across 2 AZs, IGW, route tables, a security group |
| `modules/storage` | Lab 03 | The S3 bucket — versioning, Block Public Access, and the deny-delete policy |
| `modules/monitoring` | Lab 04 | The CloudTrail trail, its own log bucket, and a CloudWatch log group |
| `modules/compliance-lambda` | Lab 05 | The scanner Lambda, EventBridge schedule, SNS alerting, and its execution role |

`main.tf` is what actually connects these — for example, the read-only IAM group in `modules/iam` is scoped to the exact bucket ARN that `modules/storage` outputs, not a hardcoded name. That wiring is the part I'm actually proud of here; it's the difference between "five labs" and "one system."

## Before you run this

- [Terraform](https://developer.hashicorp.com/terraform/install) >= 1.5.0
- AWS credentials configured (`aws configure`)
- An IAM identity that can create IAM, VPC, S3, CloudTrail, Lambda, EventBridge, and SNS resources — if you're testing this with a locked-down account, you'll hit permission errors on whichever of those you're missing

## Running it

```bash
cp terraform.tfvars.example terraform.tfvars
# put your own alert_email in there, and the region if eu-west-1 isn't what you want

terraform init
terraform plan    # actually read this output before applying, don't skip it
terraform apply
```

You'll get an SNS confirmation email after `apply` — confirm it or you won't get any alerts.

## Cost — this genuinely won't surprise you

IAM, VPC, S3, and CloudTrail (management events, which is all this logs) don't cost anything just sitting there. The Lambda running once an hour stays inside the free tier easily. I left out EC2 and a NAT Gateway on purpose — those are the two things in a stack like this that actually rack up a bill if you forget about them, and they weren't doing anything for the security story I wanted to tell.

## The Lambda code exists twice, and that bugs me a little

`modules/compliance-lambda/src/lambda_handler.py` and `../lab-05-continuous-compliance/lambda_handler.py` are the same file, copy-pasted. Lab 05 deploys it with AWS SAM, this stack deploys it with Terraform — I wanted both deployment paths represented, but I didn't want to add a whole packaging/layer setup just to avoid a duplicate file at this stage. The honest trade-off: if I ever change the detection logic, I have to remember to change it in both places, or they drift apart. If someone asks me about this in an interview, that's exactly what I'll say — I know it's not ideal, and a Lambda Layer or a shared package is the real fix once this needs to scale past "portfolio demo."

## Tearing it down

```bash
terraform destroy
```

I built this to be spun up, screenshotted, and torn down again — not to run 24/7. Both S3 buckets have `force_destroy` set so this actually works cleanly even if the trail's already written some logs.

## One thing I want to be upfront about

I don't have a live AWS account wired into the environment I wrote this in, so I couldn't run `terraform init/plan/apply` myself while building it. What I *did* do: hand-checked every file for valid HCL syntax, balanced braces, and correct references between modules and their outputs. That's not the same as a real `terraform plan`, and I'm not going to pretend it is. Before this goes anywhere near a real account — mine or anyone else's — run `terraform validate` and `terraform plan` yourself. If something doesn't line up, that's on me to fix, not a reason to assume the whole thing is broken.
