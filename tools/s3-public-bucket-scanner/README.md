# 🛡️ S3 Public Bucket Scanner

A read-only Python tool that scans every S3 bucket in an AWS account and
reports which ones are publicly accessible — and *why*. Built as a
practical extension of [Lab 03 · S3 Storage Security](../../lab-03-s3-storage-security)
from this portfolio.

## 📖 Why This Tool Exists

A huge share of real-world AWS breaches trace back to one root cause: an S3
bucket that ended up public by accident. The tricky part is that "public"
isn't controlled by a single setting — it can come from **three
independent places**:

| Source of exposure | What it is |
|---------------------|------------|
| **Bucket ACL** | Legacy per-bucket access grants (e.g. a grant to the special "AllUsers" group) |
| **Bucket Policy** | A JSON policy attached to the bucket that can allow public access |
| **Block Public Access (BPA)** | An account/bucket-level override that can *force* a bucket private even if the ACL or policy tries to expose it |

Most beginner tutorials only check the ACL. That gives a false sense of
security, because a bucket can look "locked down" in its ACL while still
being wide open through its bucket policy — or vice versa. **This tool
checks all three signals and combines them into a public-exposure finding**
— not an exhaustive evaluation of every possible access path (it doesn't
model cross-account access, VPC endpoint policies, or IAM condition logic
on the requester side), but a meaningfully more complete check than the
ACL-only approach most tutorials teach, using the same three signals real
CSPM tooling (AWS Security Hub, Wiz, Prisma Cloud) starts from.

## ⚙️ How It Works

For every bucket in the account, the script:

1. Calls `get_public_access_block` to check whether Block Public Access is
   fully enabled (all 4 sub-settings on).
2. Calls `get_bucket_acl` and looks for a grant to the `AllUsers` or
   `AuthenticatedUsers` special groups.
3. Calls `get_bucket_policy_status`, which asks AWS itself to evaluate the
   bucket policy and simply return `IsPublic: true/false` — no fragile
   manual JSON parsing required.
4. Combines the three results: a bucket is reported **PUBLIC** if its ACL
   or policy expose it, **unless** Block Public Access is actively
   overriding and blocking that exposure.

## 🚀 Getting Started

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Configure AWS credentials
Use whichever method you already use for the AWS CLI:
```bash
aws configure
# or set environment variables:
# export AWS_ACCESS_KEY_ID=...
# export AWS_SECRET_ACCESS_KEY=...
```

### 3. Run the scanner
```bash
# Print a table to the terminal (default)
python scan_public_buckets.py

# Use a specific AWS CLI profile
python scan_public_buckets.py --profile my-profile

# Export a full JSON report
python scan_public_buckets.py --output json --output-file report.json

# Export a full CSV report (easy to open in Excel/Google Sheets)
python scan_public_buckets.py --output csv --output-file report.csv
```

### Example output
```
BUCKET NAME                            STATUS    REASON
----------------------------------------------------------------------------------------------------
company-internal-backups               private   No public grants found in ACL or bucket policy.
marketing-static-assets                PUBLIC    Public via bucket policy (confirmed by AWS policy status).
legacy-uploads-2019                    PUBLIC    Public via ACL grant to AllUsers/AuthenticatedUsers.
----------------------------------------------------------------------------------------------------
Total buckets scanned: 3 | Public buckets found: 2
```

The script exits with code `2` when public buckets are found, and `0` when
everything is private — which means it can be dropped straight into a
CI/CD pipeline as a security gate.

## 🔑 Required IAM Permissions

This tool is strictly **read-only**. It never modifies a bucket. The IAM
identity running it needs:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPublicAccessBlock"
      ],
      "Resource": "*"
    }
  ]
}
```

## 🧪 Running the Tests

Tests use [`moto`](https://github.com/getmoto/moto) to simulate AWS
locally — no real AWS account needed to run them:

```bash
# Run from the tool's root folder (s3-public-bucket-scanner/),
# not from inside tests/ — pytest needs scan_public_buckets.py on the path.
pytest tests/ -v
```

10 tests cover:
- a clean bucket with no public grants is correctly reported as private
- a bucket with a public ACL grant is correctly detected and flagged
- a bucket with a public bucket policy is correctly detected and flagged
- both a public ACL **and** a public policy on the same bucket are both reported
- Block Public Access correctly overrides (suppresses) a public ACL finding
- Block Public Access correctly overrides a public policy finding
- a bucket with no policy at all is not misreported as public via policy
- a bucket with no BPA configuration at all is treated as *not fully protected*, not as safe
- an `AccessDenied` error on `get_bucket_acl` is recorded as an error, never silently treated as "private"
- an unexpected error on `get_public_access_block` is not swallowed by the "no BPA configured" code path

**A note on test design:** `moto` faithfully simulates ACL and Block Public
Access behavior, but it does *not* actually evaluate whether a bucket
policy is public — `get_bucket_policy_status` always returns an empty
result from moto regardless of the policy's content. The bucket-policy
tests above patch that one API call directly (via `unittest.mock`) to
return the response real AWS would give, so they test that *this code*
correctly interprets AWS's evaluation — not that moto can reproduce AWS's
policy evaluation engine, which it doesn't attempt to.

## 🧠 Design Decisions (Why It's Built This Way)

- **No bare `except:` blocks.** Every error is caught by its specific type
  and logged with context. A security tool that silently swallows errors
  can hide the exact buckets it failed to check — which is worse than not
  scanning them at all.
- **AWS evaluates the policy, not us.** Bucket policies can include
  wildcards, conditions, and `NotPrincipal` clauses that are easy to get
  wrong with manual parsing. Using `get_bucket_policy_status` delegates
  that logic to AWS itself.
- **Dataclass-based results.** Using a typed `BucketFinding` dataclass
  (instead of loose dictionaries) makes the code self-documenting and
  trivial to export to JSON/CSV.
- **Exit codes matter.** Returning a non-zero exit code when public buckets
  are found makes this usable as an automated CI/CD security gate, not
  just a script you run manually.

## 🔭 Possible Next Steps

- Add Slack/email notifications when a new public bucket is found
- Scan across multiple AWS accounts using AWS Organizations
- Add a `--severity` flag that treats `AuthenticatedUsers` grants
  differently from `AllUsers` grants
- Package as a scheduled AWS Lambda function for continuous scanning
