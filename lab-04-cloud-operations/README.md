# 🛡️ Lab 04 · Cloud Operations & Monitoring

## Overview

Security controls (IAM policies, VPC segmentation, S3 bucket policies) only
matter if you can prove they're working and detect when something goes
wrong. This lab focused on the observability layer of AWS: **CloudTrail**
for auditing and **CloudWatch** for monitoring, plus how logs feed into
incident response.

## What Was Explored

- **CloudTrail** event history: reviewing who called which API, from where,
  and when
- **CloudWatch** metrics for EC2 instances (CPU utilization, status checks)
- **System logs** and **instance screenshots** for troubleshooting unhealthy
  instances
- The overall **continuous monitoring loop**: collect → analyze → alert →
  respond

## What Is CloudTrail and Why It's Essential for Forensics

CloudTrail records AWS API activity — who made a call (IAM user/role), what
action was taken (e.g., `DeleteBucket`, `AuthorizeSecurityGroupIngress`),
the source IP, and the timestamp — according to the event types and trail
configuration in place. By default, a trail captures **management events**
(control-plane actions like creating or modifying resources); logging
**data events** (like individual S3 `GetObject`/`PutObject` calls) has to be
explicitly enabled and typically costs more, since those events happen at
much higher volume. This lab's trail (see
`infrastructure/modules/monitoring`) logs management events only — enough
to answer "who changed this bucket's policy," not "who downloaded this
specific object." Without CloudTrail, a security incident becomes a
guessing game: with it, an investigator can reconstruct a timeline of what
an attacker (or a misconfigured script) actually did. This is the
foundation of AWS-native forensics — it's the difference between "we think
the bucket was made public" and "IAM user `svc-deploy` ran `PutBucketAcl`
from IP `203.0.113.7` at 14:32 UTC."

## What Is CloudWatch and How It Detects Anomalies

CloudWatch collects metrics (CPU, network, disk, custom application metrics)
and logs, and can trigger **alarms** when a metric crosses a defined
threshold — for example, an unexpected spike in outbound network traffic
(a possible data exfiltration signal) or a sudden spike in failed
authentication attempts. Paired with CloudTrail (the "what happened") and
CloudWatch (the "is something abnormal happening right now"), the two
services form a baseline detection layer even before more advanced tools
like GuardDuty or Security Hub are introduced.

## How Logs Help in Incident Response

| Phase | How Logs Help |
|-------|----------------|
| Detection | CloudWatch alarms flag abnormal metrics in near real-time |
| Triage | CloudTrail shows exactly which identity/action triggered the event |
| Root cause analysis | Correlating CloudTrail events with system logs pinpoints the entry point |
| Containment | Knowing the responsible IAM identity allows immediate credential revocation |
| Post-incident review | A full CloudTrail history supports an accurate timeline for lessons learned |

## Security Controls Applied

| Control | Purpose | AWS Feature |
|---------|---------|-------------|
| API activity logging | Full audit trail of account actions | CloudTrail |
| EC2 metric monitoring | Detect performance anomalies / potential abuse | CloudWatch Metrics |
| Alarming on thresholds | Early warning before an issue becomes an incident | CloudWatch Alarms |
| System log review | Diagnose root cause of instance-level issues | CloudWatch Logs / EC2 console |

## Lessons Learned

This lab reframed monitoring as a security control, not just an
operations nicety. A perfectly configured IAM policy or VPC is still
vulnerable if nobody is watching for misuse — CloudTrail and CloudWatch are
what turn "we configured security controls" into "we can prove the controls
are holding, and we'll know quickly if they aren't." The natural next step
is layering in GuardDuty for automated threat detection on top of this raw
log data.
