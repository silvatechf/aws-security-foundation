"""
lambda_handler.py
==================

AWS Lambda handler that turns the local S3 Public Bucket Scanner
(tools/s3-public-bucket-scanner) into a continuously running compliance
control instead of a script you run manually.

WHY THIS MATTERS
-----------------
A script run once from a laptop only tells you the state of your buckets at
the exact moment you ran it. A bucket can become public at any time -- a
misconfigured deployment, a developer testing something in a hurry, or an
attacker with stolen credentials. Real security teams don't rely on manual,
occasional checks; they rely on continuous, automated detection that fires
within minutes of a misconfiguration appearing. This is the same operating
model behind AWS Security Hub, AWS Config Rules, and commercial CSPM tools
(Wiz, Prisma Cloud, Orca) -- this Lambda is a minimal version of that idea.

ARCHITECTURE
------------
    EventBridge (scheduled rule, e.g. every hour)
            |
            v
    This Lambda function
            |
            v
    Scans every S3 bucket (ACL + bucket policy + Block Public Access)
            |
            v
    If any bucket is public -> publish an alert to an SNS topic
            |
            v
    SNS delivers to email (or Slack, via subscription) -> a human is
    notified within the scan interval, not during the next audit.

See template.yaml in this folder for the AWS SAM template that deploys this
function, the EventBridge schedule, the SNS topic, and a least-privilege
IAM execution role, all in one command.
"""

import json
import logging
import os

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(logging.INFO)

s3_client = boto3.client("s3")
sns_client = boto3.client("sns")

# The SNS topic ARN is injected as an environment variable by template.yaml
# at deploy time -- never hardcoded, so this same code works in dev/prod.
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN")


def is_bucket_public_via_acl(bucket_name: str) -> bool:
    """Check for an ACL grant to the AllUsers or AuthenticatedUsers group."""
    public_uris = {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
    try:
        acl = s3_client.get_bucket_acl(Bucket=bucket_name)
    except ClientError as error:
        logger.warning(
            "Could not read ACL for '%s': %s",
            bucket_name,
            error.response["Error"]["Code"],
        )
        return False
    return any(
        grant.get("Grantee", {}).get("URI") in public_uris
        for grant in acl.get("Grants", [])
    )


def is_bucket_public_via_policy(bucket_name: str) -> bool:
    """Ask AWS directly whether the bucket policy makes it public."""
    try:
        status = s3_client.get_bucket_policy_status(Bucket=bucket_name)
        return status["PolicyStatus"].get("IsPublic", False)
    except ClientError as error:
        error_code = error.response["Error"]["Code"]
        if error_code == "NoSuchBucketPolicy":
            return False
        logger.warning(
            "Could not read policy status for '%s': %s", bucket_name, error_code
        )
        return False


def is_block_public_access_fully_enabled(bucket_name: str) -> bool:
    """True only if all four Block Public Access sub-settings are on."""
    try:
        response = s3_client.get_public_access_block(Bucket=bucket_name)
        config = response["PublicAccessBlockConfiguration"]
        return all(config.values())
    except ClientError as error:
        error_code = error.response["Error"]["Code"]
        if error_code == "NoSuchPublicAccessBlockConfiguration":
            return False
        logger.warning(
            "Could not read Block Public Access for '%s': %s",
            bucket_name,
            error_code,
        )
        return False


def find_public_buckets() -> list[str]:
    """Return the names of every bucket currently exposed to the public."""
    buckets = s3_client.list_buckets().get("Buckets", [])
    public_buckets = []

    for bucket in buckets:
        name = bucket["Name"]
        exposed = is_bucket_public_via_acl(name) or is_bucket_public_via_policy(name)
        protected = is_block_public_access_fully_enabled(name)
        if exposed and not protected:
            public_buckets.append(name)

    return public_buckets


def publish_alert(public_buckets: list[str]) -> None:
    """Send a plain-text alert to the SNS topic wired up in template.yaml."""
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN is not set -- skipping alert publication.")
        return

    bucket_list = "\n".join(f"  - {name}" for name in public_buckets)
    message = (
        f"[S3 Compliance Alert] {len(public_buckets)} publicly exposed "
        f"bucket(s) detected:\n\n{bucket_list}\n\n"
        "Review each bucket's ACL, bucket policy, and Block Public Access "
        "settings immediately."
    )

    sns_client.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject="ALERT: Public S3 bucket(s) detected",
        Message=message,
    )
    logger.info("Alert published for %d public bucket(s).", len(public_buckets))


def lambda_handler(event, context):
    """
    Entry point AWS Lambda invokes on each scheduled trigger.

    `event` and `context` are required by the Lambda runtime contract but
    unused here -- this function doesn't need any input, since it always
    scans every bucket in the account.
    """
    logger.info("Starting scheduled S3 public bucket scan.")
    public_buckets = find_public_buckets()

    if public_buckets:
        logger.warning("Found %d public bucket(s): %s", len(public_buckets), public_buckets)
        publish_alert(public_buckets)
    else:
        logger.info("No public buckets found. All clear.")

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "public_buckets_found": len(public_buckets),
                "buckets": public_buckets,
            }
        ),
    }
