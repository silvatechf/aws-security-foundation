# 🌐 Lab 02 · Secure VPC Architecture

## Overview

This lab built a custom Virtual Private Cloud (VPC) from the ground up —
no defaults — to establish a network foundation with proper segmentation
between public-facing and internal resources, following the same
segmentation principles used in production cloud environments.

## Architecture Diagram (Text)

```
                         Internet
                            │
                    ┌───────▼────────┐
                    │ Internet Gateway│
                    └───────┬────────┘
                            │
   ┌────────────────────────┴─────────────────────────┐
   │                 VPC 10.0.0.0/16                    │
   │                                                     │
   │   AZ-a                          AZ-b                │
   │  ┌─────────────────┐          ┌─────────────────┐  │
   │  │ Public Subnet    │          │ Public Subnet    │  │
   │  │ 10.0.0.0/24       │          │ 10.0.1.0/24       │  │
   │  │  [EC2: web]       │          │  [EC2: web]       │  │
   │  │  Route: 0.0.0.0/0→IGW        │  Route: 0.0.0.0/0→IGW│
   │  └─────────────────┘          └─────────────────┘  │
   │  ┌─────────────────┐          ┌─────────────────┐  │
   │  │ Private Subnet    │          │ Private Subnet    │  │
   │  │ 10.0.2.0/24        │          │ 10.0.3.0/24        │  │
   │  │  Route: local only │          │  Route: local only │  │
   │  └─────────────────┘          └─────────────────┘  │
   └─────────────────────────────────────────────────────┘
```

## CIDR Block Plan

| Component | CIDR | Availability Zone | Route |
|-----------|------|--------------------|-------|
| VPC | 10.0.0.0/16 | — | — |
| Public Subnet A | 10.0.0.0/24 | AZ-a | 0.0.0.0/0 → Internet Gateway |
| Public Subnet B | 10.0.1.0/24 | AZ-b | 0.0.0.0/0 → Internet Gateway |
| Private Subnet A | 10.0.2.0/24 | AZ-a | local only |
| Private Subnet B | 10.0.3.0/24 | AZ-b | local only |

## Security Controls Applied

| Control | Purpose | AWS Feature |
|---------|---------|-------------|
| Public/private subnet segmentation | Isolate internet-facing resources from internal ones | VPC Subnets |
| Multi-AZ layout | Fault tolerance / no single point of failure | 2 Availability Zones |
| Explicit route tables | Prevent unintended internet egress from private subnets | Route Tables |
| Least-privilege Security Group (HTTP inbound only, all outbound) | Reduce exposed attack surface | Security Groups |
| EC2 termination protection | Prevent accidental instance deletion | EC2 Instance Settings |

## Why Each Decision Was Made

- **Two public + two private subnets across two AZs**: a single-subnet design
  is a single point of failure, and mixing public/private resources in one
  subnet makes network-level isolation impossible. Splitting across AZs also
  models how production workloads achieve high availability.
- **Private subnets with no route to the Internet Gateway**: internal
  resources (e.g., a future database tier) should never be directly
  reachable from the internet — only reachable through controlled paths
  (a NAT Gateway, load balancer, or bastion), which is a natural next
  iteration of this lab. Worth being precise about the terminology: "private"
  here means *no direct inbound/outbound route to the Internet Gateway*, not
  "no internet access under any circumstance" — a NAT Gateway would still
  let these subnets reach the internet outbound (e.g. for OS updates)
  without being reachable from it.
- **Security Groups scoped to HTTP inbound only**: security groups are
  stateful firewalls — opening only the ports actually required (here, HTTP)
  keeps the exposed surface minimal, following the principle that if a rule
  isn't needed, it shouldn't exist.
- **Termination protection on EC2 instances**: a small control, but it
  prevents an accidental `TerminateInstances` call from wiping out
  infrastructure with no safety net.

## Lessons Learned

Designing the CIDR ranges and subnet layout by hand (rather than accepting
the AWS default VPC) made the trade-offs between address space, AZ
redundancy, and segmentation concrete instead of abstract. It also reinforced
that security groups are "allow" lists by default-deny — every open port is
a deliberate decision, not a convenience. The next iteration of this lab
would add a NAT Gateway so private-subnet resources can reach the internet
for updates without being reachable from it.
