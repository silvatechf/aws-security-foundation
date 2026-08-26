# 🛡️ AWS Security Foundation

![AWS](https://img.shields.io/badge/AWS-Cloud-orange?logo=amazonaws)
![Security](https://img.shields.io/badge/Focus-Cloud%20Security-blue)
![DevSecOps](https://img.shields.io/badge/Track-DevSecOps-informational)
![Status](https://img.shields.io/badge/Status-Foundational%20Labs%20Completed-success)

A hands-on portfolio documenting the design and implementation of a secure AWS
foundation, built from scratch across five practical labs: **Identity & Access
Management**, **Network Architecture**, **Storage Security**, **Cloud
Operations & Monitoring**, and **Continuous Compliance**. This repository is
not a theory dump — every control described here was actually configured,
tested, and reasoned through, and the entire environment can be deployed as
one connected stack (see [`infrastructure/`](./infrastructure)).

> # Badges here!👇
  
https://www.credly.com/earner/earned/badge/0bf596bc-f376-42ca-b2ee-9ce1b7993854

<img width="1546" height="709" alt="Captura de pantalla 2026-08-26 222336" src="https://github.com/user-attachments/assets/17705378-2f3d-4189-96de-44e9d133c935" />

## 📊 Labs Overview

| Lab | Focus Area | Key AWS Services |
|-----|-----------|-------------------|
| [01 · IAM Identity Security](./lab-01-iam-security) | Identity, least-privilege, MFA | IAM |
| [02 · Secure VPC Architecture](./lab-02-vpc-networking) | Network segmentation, routing | VPC, EC2, IGW |
| [03 · S3 Storage Security](./lab-03-s3-storage-security) | Data protection, access control | S3 |
| [04 · Cloud Operations & Monitoring](./lab-04-cloud-operations) | Auditing, observability | CloudTrail, CloudWatch |
| [05 · Continuous Compliance Monitoring](./lab-05-continuous-compliance) | Automated detection, alerting, IaC | Lambda, EventBridge, SNS, SAM |

## 🏗️ Unified Deployment

All five labs above are also available as **one connected Terraform stack**
in [`infrastructure/`](./infrastructure) — a single `terraform apply` stands
up the entire secure foundation (IAM, VPC, S3, CloudTrail/CloudWatch, and
the compliance Lambda), fully wired together, instead of five disconnected
exercises. See that folder's README for deployment instructions and cost
notes.

## 🔒 Skills Demonstrated

| Skill | Where It Was Applied |
|-------|----------------------|
| Least-privilege IAM policy design (JSON) | Lab 01 |
| MFA & password policy hardening | Lab 01 |
| Custom VPC design with public/private subnet segmentation | Lab 02 |
| Route table & Internet Gateway configuration | Lab 02 |
| Security Group rule design (stateful firewalling) | Lab 02 |
| S3 bucket policies (explicit deny) | Lab 03 |
| Versioning + deny-delete as a recovery/resilience control | Lab 03 |
| Presigned URLs for temporary, scoped access | Lab 03 |
| CloudTrail-based audit logging | Lab 04 |
| CloudWatch metrics & anomaly awareness | Lab 04 |
| Python security automation (boto3, error handling, testing with moto) | Lab 03 tool |
| Infrastructure as Code (AWS SAM) | Lab 05 |
| Serverless automation & event-driven architecture (Lambda, EventBridge, SNS) | Lab 05 |
| Continuous compliance monitoring | Lab 05 |

## 🧰 Tools

- [S3 Public Bucket Scanner](./tools/s3-public-bucket-scanner) — a tested
  Python CLI that checks every bucket in an account against all three
  public-exposure vectors (ACL, bucket policy, Block Public Access). This is
  the tool that Lab 05 and `infrastructure/modules/compliance-lambda` later
  operationalize into a scheduled, alerting Lambda.

## 🌐 Some Note!

Cloud breaches rarely start with an exotic zero-day — they start with an
over-permissioned IAM role, a public S3 bucket, an open security group, or a
missing audit trail.

## 🚀 Next Steps

- Pursue the **AWS Certified Security – Specialty** certification
- Move from scheduled polling to event-driven detection (CloudTrail → EventBridge rule on `PutBucketAcl`/`PutBucketPolicy`)
- Add Terraform remote state with locking (S3 + DynamoDB) for team use
- Build a CI/CD pipeline with integrated security gates (DevSecOps)

## 🔗 Connect

- LinkedIn: [Fernando Silva](https://www.linkedin.com/in/fernando-silva-83b155a4/)
- GitHub: [github.com/silvatechf](https://github.com/silvatechf)

## 🗂️ Repository Structure

```
aws-security-foundation/
├── README.md                       ← you are here
├── INTERVIEW-GUIDE.md               ← how to present this project in an interview
├── lab-01-iam-security/
├── lab-02-vpc-networking/
├── lab-03-s3-storage-security/
├── lab-04-cloud-operations/
├── lab-05-continuous-compliance/    ← Lambda + AWS SAM (standalone deploy)
├── tools/
│   └── s3-public-bucket-scanner/    ← the Python CLI tool, with tests
└── infrastructure/                  ← all 5 labs as one Terraform stack
    └── modules/
        ├── iam/
        ├── networking/
        ├── storage/
        ├── monitoring/
        └── compliance-lambda/
```

---
*All labs were completed hands-on in a live AWS environment as part of continuous, self-directed Cloud Security training.*
