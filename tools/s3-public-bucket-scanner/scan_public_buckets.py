#!/usr/bin/env python3
"""
scan_public_buckets.py
=======================

A small AWS Cloud Security tool that scans every S3 bucket in an AWS
account and reports which ones are publicly exposed to the internet.

WHY THIS TOOL EXISTS
---------------------
A huge share of real-world AWS data breaches trace back to a single root
cause: an S3 bucket that was accidentally left public. There isn't one
single "public/private" switch on a bucket -- public access can come from
THREE different, independent places:

    1. Bucket ACL (Access Control List)      -> legacy, per-object/bucket grants
    2. Bucket Policy                          -> JSON policy attached to the bucket
    3. S3 Block Public Access (BPA) settings  -> account/bucket-level override

A bucket can look "private" in its ACL but still be public because of its
bucket policy, or vice versa. A proper scanner has to check all three,
which is exactly what this script does -- most beginner tutorials only
check the ACL, which gives a false sense of security.

WHAT THIS SCRIPT DOES, STEP BY STEP
------------------------------------
For every bucket in the account, it:
    1. Reads the bucket's Block Public Access configuration.
    2. Reads the bucket's ACL and looks for a grant to the "AllUsers" or
       "AuthenticatedUsers" special groups (these mean "the whole internet"
       or "anyone with an AWS account", respectively).
    3. Asks AWS directly whether the bucket policy makes it public, using
       the `get_bucket_policy_status` API (AWS already computes this for
       you -- no need to manually parse policy JSON).
    4. Combines all three signals into one verdict: PUBLIC or PRIVATE,
       plus a plain-English reason.

HOW TO RUN IT
--------------
    # Basic run, prints a table to the terminal
    python scan_public_buckets.py

    # Use a specific AWS CLI profile (instead of the default one)
    python scan_public_buckets.py --profile my-security-profile

    # Save the full results as JSON (useful for feeding into other tools)
    python scan_public_buckets.py --output json --output-file report.json

    # Save the full results as CSV (useful for opening in Excel/Sheets)
    python scan_public_buckets.py --output csv --output-file report.csv

REQUIREMENTS
------------
    pip install boto3
    AWS credentials configured (via `aws configure`, environment
    variables, or an IAM role if running on an EC2 instance).

IAM PERMISSIONS NEEDED
-----------------------
This script is READ-ONLY. It never modifies anything. It needs:
    - s3:ListAllMyBuckets
    - s3:GetBucketAcl
    - s3:GetBucketPolicyStatus
    - s3:GetBucketPublicAccessBlock

Author: Fernando Silva -- part of the aws-security-foundation portfolio.
"""

import argparse
import csv
import json
import logging
import sys
from dataclasses import asdict, dataclass
from typing import List, Optional

import boto3
from botocore.exceptions import ClientError

# ---------------------------------------------------------------------------
# Logging setup
# ---------------------------------------------------------------------------
# We use Python's built-in `logging` module instead of scattered `print()`
# calls. This lets us show progress/errors on stderr while keeping the
# actual report output (JSON/CSV/table) clean on stdout.
logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
# A dataclass gives us a clean, typed structure for each bucket's result,
# instead of passing around loosely-shaped dictionaries. It also makes it
# trivial to convert results to JSON or CSV later (see `asdict()` below).
@dataclass
class BucketFinding:
    bucket_name: str
    is_public: bool
    reason: str
    public_via_acl: bool
    public_via_policy: bool
    block_public_access_fully_enabled: bool
    error: Optional[str] = None


# ---------------------------------------------------------------------------
# Core checks
# ---------------------------------------------------------------------------
def check_block_public_access(s3_client, bucket_name: str) -> bool:
    """
    Returns True if ALL four Block Public Access (BPA) settings are enabled
    for this bucket. When all four are True, AWS will actively block public
    access attempts even if the ACL or policy tries to grant it -- this is
    the strongest and most modern of the three controls.

    If the bucket has no BPA configuration at all, AWS raises a specific
    error (NoSuchPublicAccessBlockConfiguration) -- that is NOT a failure,
    it just means "nothing is configured," which we treat as "not fully
    protected" (i.e. we return False).
    """
    try:
        response = s3_client.get_public_access_block(Bucket=bucket_name)
        config = response["PublicAccessBlockConfiguration"]
        return all(
            [
                config.get("BlockPublicAcls", False),
                config.get("IgnorePublicAcls", False),
                config.get("BlockPublicPolicy", False),
                config.get("RestrictPublicBuckets", False),
            ]
        )
    except ClientError as e:
        error_code = e.response["Error"]["Code"]
        if error_code == "NoSuchPublicAccessBlockConfiguration":
            # No BPA settings exist for this bucket -> not protected by BPA.
            return False
        # Any other error (e.g. AccessDenied) is unexpected -- re-raise so
        # the caller can record it as a real error, instead of silently
        # treating it as "safe."
        raise


def check_acl_for_public_grants(s3_client, bucket_name: str) -> bool:
    """
    Returns True if the bucket's ACL grants access to either of the two
    "special" S3 groups that mean public access:

        - AllUsers            -> literally anyone on the internet
        - AuthenticatedUsers  -> anyone with ANY AWS account (still public
                                  for practical purposes, not just "your team")
    """
    public_group_uris = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }

    acl = s3_client.get_bucket_acl(Bucket=bucket_name)
    for grant in acl.get("Grants", []):
        grantee_uri = grant.get("Grantee", {}).get("URI")
        if grantee_uri in public_group_uris:
            return True
    return False


def check_bucket_policy_public(s3_client, bucket_name: str) -> bool:
    """
    Returns True if the bucket policy makes the bucket public.

    Instead of manually parsing the policy JSON (which is error-prone --
    policies can use wildcards, conditions, NotPrincipal, etc.), we use
    AWS's own `get_bucket_policy_status` API. AWS evaluates the full policy
    logic server-side and just tells us `IsPublic: true/false`.

    If the bucket has no policy at all, AWS raises
    `NoSuchBucketPolicy`, which simply means "not public via policy." We use
    `.get("IsPublic", False)` rather than a direct key lookup as a defensive
    fallback, since some environments return an empty PolicyStatus instead
    of raising -- either way, "no info" should default to "not public."
    """
    try:
        status = s3_client.get_bucket_policy_status(Bucket=bucket_name)
        return status["PolicyStatus"].get("IsPublic", False)
    except ClientError as e:
        error_code = e.response["Error"]["Code"]
        if error_code == "NoSuchBucketPolicy":
            return False
        raise


def evaluate_bucket(s3_client, bucket_name: str) -> BucketFinding:
    """
    Runs all three checks for a single bucket and combines them into one
    BucketFinding with a human-readable explanation of WHY the bucket is
    (or isn't) considered public.
    """
    try:
        bpa_fully_enabled = check_block_public_access(s3_client, bucket_name)
        public_via_acl = check_acl_for_public_grants(s3_client, bucket_name)
        public_via_policy = check_bucket_policy_public(s3_client, bucket_name)

        # A bucket is public if EITHER the ACL or the policy exposes it,
        # UNLESS Block Public Access is fully enabled -- in that case AWS
        # actively blocks the exposure regardless of what the ACL/policy say.
        is_public = (public_via_acl or public_via_policy) and not bpa_fully_enabled

        if is_public and public_via_acl and public_via_policy:
            reason = "Public via both ACL and bucket policy."
        elif is_public and public_via_acl:
            reason = "Public via ACL grant to AllUsers/AuthenticatedUsers."
        elif is_public and public_via_policy:
            reason = "Public via bucket policy (confirmed by AWS policy status)."
        elif (public_via_acl or public_via_policy) and bpa_fully_enabled:
            reason = (
                "ACL or policy would expose this bucket, but Block Public "
                "Access is fully enabled and is actively blocking it."
            )
        else:
            reason = "No public grants found in ACL or bucket policy."

        return BucketFinding(
            bucket_name=bucket_name,
            is_public=is_public,
            reason=reason,
            public_via_acl=public_via_acl,
            public_via_policy=public_via_policy,
            block_public_access_fully_enabled=bpa_fully_enabled,
        )

    except ClientError as e:
        # We NEVER silently swallow errors here. If we can't fully evaluate
        # a bucket (e.g. due to an AccessDenied error), we say so explicitly
        # instead of pretending the bucket is safe. A security tool that
        # hides its own blind spots is worse than no tool at all.
        error_code = e.response["Error"]["Code"]
        logger.warning("Could not fully evaluate bucket '%s': %s", bucket_name, error_code)
        return BucketFinding(
            bucket_name=bucket_name,
            is_public=False,
            reason="Could not be fully evaluated -- see 'error' field.",
            public_via_acl=False,
            public_via_policy=False,
            block_public_access_fully_enabled=False,
            error=error_code,
        )


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
def scan_all_buckets(profile: Optional[str] = None) -> List[BucketFinding]:
    """
    Lists every bucket in the account and evaluates each one.
    Returns a list of BucketFinding objects (one per bucket).
    """
    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    s3_client = session.client("s3")

    logger.info("Listing all buckets in the account...")
    bucket_list = s3_client.list_buckets()["Buckets"]
    logger.info("Found %d bucket(s). Evaluating each one...", len(bucket_list))

    findings: List[BucketFinding] = []
    for bucket in bucket_list:
        name = bucket["Name"]
        logger.info("Checking bucket: %s", name)
        findings.append(evaluate_bucket(s3_client, name))

    return findings


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------
def print_table(findings: List[BucketFinding]) -> None:
    """Prints a simple, readable table to the terminal."""
    if not findings:
        print("No buckets found in this account.")
        return

    print(f"\n{'BUCKET NAME':<40}{'STATUS':<10}{'REASON'}")
    print("-" * 100)
    for f in findings:
        status = "PUBLIC" if f.is_public else "private"
        print(f"{f.bucket_name:<40}{status:<10}{f.reason}")

    public_count = sum(1 for f in findings if f.is_public)
    print("-" * 100)
    print(f"Total buckets scanned: {len(findings)} | Public buckets found: {public_count}\n")


def write_json(findings: List[BucketFinding], file_path: str) -> None:
    with open(file_path, "w", encoding="utf-8") as f:
        json.dump([asdict(finding) for finding in findings], f, indent=2)
    logger.info("JSON report written to %s", file_path)


def write_csv(findings: List[BucketFinding], file_path: str) -> None:
    if not findings:
        logger.warning("No findings to write.")
        return
    fieldnames = list(asdict(findings[0]).keys())
    with open(file_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow(asdict(finding))
    logger.info("CSV report written to %s", file_path)


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan all S3 buckets in an AWS account and report which ones are public."
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="AWS CLI profile name to use (defaults to your default profile/credentials).",
    )
    parser.add_argument(
        "--output",
        choices=["table", "json", "csv"],
        default="table",
        help="Output format. 'table' prints to the terminal (default).",
    )
    parser.add_argument(
        "--output-file",
        default=None,
        help="File path to write the report to (required for --output json/csv).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if args.output in ("json", "csv") and not args.output_file:
        logger.error("--output-file is required when --output is 'json' or 'csv'.")
        sys.exit(1)

    try:
        findings = scan_all_buckets(profile=args.profile)
    except ClientError as e:
        # Top-level catch for account-wide failures (e.g. bad credentials,
        # no permission to even list buckets). We print a clear message
        # instead of a raw stack trace.
        logger.error("AWS API error: %s", e)
        sys.exit(1)
    except Exception as e:  # noqa: BLE001 -- intentional top-level safety net
        logger.error("Unexpected error: %s", e)
        sys.exit(1)

    if args.output == "table":
        print_table(findings)
    elif args.output == "json":
        write_json(findings, args.output_file)
    elif args.output == "csv":
        write_csv(findings, args.output_file)

    public_buckets = [f for f in findings if f.is_public]
    if public_buckets:
        # Exit code 2 signals "scan ran fine, but found a problem" -- useful
        # if this script is ever wired into a CI/CD pipeline as a gate.
        sys.exit(2)


if __name__ == "__main__":
    main()
