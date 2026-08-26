# 📊 Lab 05 · Continuous S3 Compliance Monitoring

## Overview

This lab operationalizes the [S3 Public Bucket Scanner](../tools/s3-public-bucket-scanner)
built in Lab 03: instead of a script you run manually from a laptop, it
deploys the same detection logic as a **scheduled AWS Lambda function** that
scans every S3 bucket automatically and sends a real alert the moment one
becomes public.

## Why This Matters for the Market

A manually-run script only tells you the state of your buckets *at the
moment you happened to run it*. In production AWS accounts, buckets don't
stay static — a rushed deployment, a developer testing something, or
compromised credentials can flip a bucket from private to public at any
time. Companies don't pay security engineers to run scripts by hand once a
quarter; they pay for **continuous, automated detection**. This is exactly
the operating model behind AWS Security Hub, AWS Config Rules, and every
commercial Cloud Security Posture Management (CSPM) product on the market
(Wiz, Prisma Cloud, Orca, Datadog CSM). This lab is a small, working version
of that same architecture — built and understood from the ground up rather
than treated as a black box.

## Architecture

```
        EventBridge (scheduled rule, e.g. every 1 hour)
                        │
                        ▼
        ┌───────────────────────────────┐
        │   Lambda: lambda_handler.py    │
        │   Scans every S3 bucket for:   │
        │     - public ACL grants        │
        │     - public bucket policy     │
        │     - missing Block Public     │
        │       Access protection        │
        └───────────────┬────────────────┘
                         │ if any bucket is public
                         ▼
                ┌─────────────────┐
                │   SNS Topic      │
                └────────┬─────────┘
                         │
                         ▼
              Email (or Slack, via
              subscription) alert
```

## What's in This Folder

| File | Purpose |
|------|---------|
| `lambda_handler.py` | The Lambda function: scans all buckets, publishes an SNS alert if any are public |
| `template.yaml` | AWS SAM template: defines the Lambda, the EventBridge schedule, the SNS topic, and a least-privilege IAM role — all deployable in one command |

## Deploying It

Requires the [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html)
and configured AWS credentials.

```bash
sam build
sam deploy --guided \
  --parameter-overrides AlertEmail=you@example.com ScheduleExpression="rate(1 hour)"
```

You'll receive an SNS subscription confirmation email — confirm it once, and
alerts will start arriving automatically whenever the scheduled scan finds a
public bucket.

## Security Controls Applied

| Control | Purpose |
|---------|---------|
| Least-privilege IAM role (SAM `Policies` block) | The Lambda can only *read* bucket metadata and publish to *its own* alert topic — it cannot modify, delete, or reach any other resource |
| Scheduled, automatic execution | Removes reliance on someone remembering to run a manual scan |
| SNS-based alerting | Gets a human notified within the scan interval, not during the next audit cycle |
| No long-lived credentials in code | The Lambda uses its IAM execution role — no access keys are stored anywhere |

## Lessons Learned

Turning a working script into a deployed, scheduled service surfaces
problems a local script never does: where do credentials come from at
runtime (an execution role, not a `.aws/credentials` file), how do you scope
an IAM policy tightly enough that a compromised function still can't do
damage, and how do you get a human notified without building a whole
notification system from scratch (SNS handles that for free). This is the
difference between "I can write a Python script" and "I can ship a security
control a team would actually run in production."

## Possible Next Steps

- Add a Slack subscription to the SNS topic alongside email
- Extend detection beyond S3: public RDS snapshots, security groups open to
  `0.0.0.0/0`, public AMIs
- Replace the EventBridge polling schedule with an EventBridge rule that
  reacts to `PutBucketAcl` / `PutBucketPolicy` CloudTrail events in near
  real-time instead of on a fixed interval
