"""
test_scan_public_buckets.py
=============================

Tests for the S3 public bucket scanner, using the `moto` library to
simulate AWS locally -- no real AWS account or credentials needed to run
these tests.

WHY TESTS MATTER FOR A SECURITY TOOL
--------------------------------------
A scanner that silently misses a public bucket is worse than no scanner at
all, because it creates false confidence. These tests exist to prove the
detection logic works correctly across every combination of signal
(ACL, bucket policy, Block Public Access) the scanner is designed to check,
plus how it behaves when it CAN'T fully evaluate a bucket -- which is just
as important as getting the happy path right.

A NOTE ON WHAT MOTO CAN AND CAN'T SIMULATE
--------------------------------------------
`moto` simulates most S3 behavior faithfully, but it does NOT actually
evaluate whether a bucket policy is public the way real AWS does --
`get_bucket_policy_status` always returns an empty `PolicyStatus` from moto,
regardless of the policy's content (verified by hand while writing these
tests). So for the "public via bucket policy" scenarios below, we patch
`get_bucket_policy_status` directly with `unittest.mock` to return the
response real AWS would give -- this tests that OUR CODE correctly
interprets that response, even though moto itself can't produce it. ACL and
Block Public Access checks, by contrast, ARE faithfully simulated by moto,
so those tests exercise the real API calls end to end.

HOW TO RUN
-----------
    pip install -r ../requirements.txt
    pytest -v
"""

from unittest.mock import patch

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from scan_public_buckets import evaluate_bucket

PUBLIC_ACL_GRANT = {
    "Grantee": {
        "Type": "Group",
        "URI": "http://acs.amazonaws.com/groups/global/AllUsers",
    },
    "Permission": "READ",
}

FULLY_BLOCKED_BPA = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


@pytest.fixture
def s3_client():
    """
    Spins up a fake, in-memory S3 service for the duration of a single test.
    Nothing here ever touches a real AWS account.
    """
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


def _grant_public_acl(s3_client, bucket_name: str) -> None:
    """Test helper: applies a public-read ACL grant to a bucket."""
    s3_client.put_bucket_acl(
        Bucket=bucket_name,
        AccessControlPolicy={
            "Owner": s3_client.get_bucket_acl(Bucket=bucket_name)["Owner"],
            "Grants": [PUBLIC_ACL_GRANT],
        },
    )


# ---------------------------------------------------------------------------
# Baseline cases
# ---------------------------------------------------------------------------
def test_private_bucket_is_not_flagged(s3_client):
    """A freshly created bucket with no public ACL or policy should be private."""
    bucket_name = "my-private-test-bucket"
    s3_client.create_bucket(Bucket=bucket_name)

    finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.is_public is False
    assert finding.error is None


def test_bucket_with_no_bucket_policy_is_not_public_via_policy(s3_client):
    """
    A bucket with no policy attached at all should never be flagged public
    via the policy vector specifically (moto returns an empty PolicyStatus
    for this case rather than raising NoSuchBucketPolicy -- this test
    exists to pin down that exact behavior).
    """
    bucket_name = "no-policy-bucket"
    s3_client.create_bucket(Bucket=bucket_name)

    finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.public_via_policy is False


def test_bucket_with_no_bpa_configuration_is_not_fully_protected(s3_client):
    """
    A bucket with no Block Public Access configuration at all should be
    treated as NOT fully protected (block_public_access_fully_enabled =
    False) -- absence of configuration is not the same as "safe."
    """
    bucket_name = "no-bpa-bucket"
    s3_client.create_bucket(Bucket=bucket_name)

    finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.block_public_access_fully_enabled is False


# ---------------------------------------------------------------------------
# Public via ACL (real moto behavior, no mocking needed)
# ---------------------------------------------------------------------------
def test_bucket_with_public_acl_is_flagged(s3_client):
    """A bucket with an AllUsers ACL grant should be detected as public."""
    bucket_name = "my-public-test-bucket"
    s3_client.create_bucket(Bucket=bucket_name)
    _grant_public_acl(s3_client, bucket_name)

    finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.is_public is True
    assert finding.public_via_acl is True
    assert "ACL" in finding.reason


def test_public_acl_but_bpa_fully_enabled_is_not_flagged(s3_client):
    """
    A bucket with a public ACL grant should NOT be flagged public if Block
    Public Access is fully enabled -- BPA is supposed to override the ACL,
    and the scanner needs to reflect that, not just report every public
    grant as a live exposure regardless of the safety net in front of it.
    """
    bucket_name = "public-acl-but-protected-bucket"
    s3_client.create_bucket(Bucket=bucket_name)
    _grant_public_acl(s3_client, bucket_name)
    s3_client.put_public_access_block(
        Bucket=bucket_name, PublicAccessBlockConfiguration=FULLY_BLOCKED_BPA
    )

    finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.is_public is False
    assert finding.public_via_acl is True  # the grant still exists...
    assert finding.block_public_access_fully_enabled is True  # ...but is blocked


# ---------------------------------------------------------------------------
# Public via bucket policy (mocked -- see module docstring on why)
# ---------------------------------------------------------------------------
def test_bucket_with_public_policy_is_flagged(s3_client):
    """
    A bucket whose policy AWS itself evaluates as public (IsPublic: True)
    should be flagged, even with a completely private ACL -- this is the
    exact scenario an ACL-only scanner would miss.
    """
    bucket_name = "public-via-policy-bucket"
    s3_client.create_bucket(Bucket=bucket_name)

    fake_public_policy_status = {"PolicyStatus": {"IsPublic": True}}
    with patch.object(
        s3_client, "get_bucket_policy_status", return_value=fake_public_policy_status
    ):
        finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.is_public is True
    assert finding.public_via_policy is True
    assert finding.public_via_acl is False
    assert "policy" in finding.reason.lower()


def test_public_policy_but_bpa_fully_enabled_is_not_flagged(s3_client):
    """Same override behavior as the ACL case, but via bucket policy."""
    bucket_name = "public-policy-but-protected-bucket"
    s3_client.create_bucket(Bucket=bucket_name)
    s3_client.put_public_access_block(
        Bucket=bucket_name, PublicAccessBlockConfiguration=FULLY_BLOCKED_BPA
    )

    fake_public_policy_status = {"PolicyStatus": {"IsPublic": True}}
    with patch.object(
        s3_client, "get_bucket_policy_status", return_value=fake_public_policy_status
    ):
        finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.is_public is False
    assert finding.public_via_policy is True
    assert finding.block_public_access_fully_enabled is True


def test_bucket_public_via_both_acl_and_policy(s3_client):
    """
    When BOTH the ACL and the policy independently expose the bucket, the
    finding should reflect both signals, not just whichever check happened
    to run first.
    """
    bucket_name = "doubly-public-bucket"
    s3_client.create_bucket(Bucket=bucket_name)
    _grant_public_acl(s3_client, bucket_name)

    fake_public_policy_status = {"PolicyStatus": {"IsPublic": True}}
    with patch.object(
        s3_client, "get_bucket_policy_status", return_value=fake_public_policy_status
    ):
        finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.is_public is True
    assert finding.public_via_acl is True
    assert finding.public_via_policy is True
    assert "both" in finding.reason.lower()


# ---------------------------------------------------------------------------
# Error handling -- arguably the most important tests in this file
# ---------------------------------------------------------------------------
def test_access_denied_is_recorded_as_error_not_treated_as_safe(s3_client):
    """
    If the scanner can't read a bucket's ACL because of an AccessDenied
    error, it must NOT default to "private." Silently treating an
    inspection failure as a safe result is exactly the kind of false
    assurance a security tool must never produce -- this test locks that
    behavior in place.
    """
    bucket_name = "access-denied-bucket"
    s3_client.create_bucket(Bucket=bucket_name)

    access_denied_error = ClientError(
        error_response={"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
        operation_name="GetBucketAcl",
    )
    with patch.object(s3_client, "get_bucket_acl", side_effect=access_denied_error):
        finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.is_public is False
    assert finding.error == "AccessDenied"
    assert "could not be fully evaluated" in finding.reason.lower()


def test_unexpected_bpa_error_is_not_swallowed(s3_client):
    """
    An error code OTHER than NoSuchPublicAccessBlockConfiguration (e.g. a
    genuine AccessDenied on that specific call) must propagate up and be
    recorded as an error on the finding, not be treated the same as "no
    BPA configured."
    """
    bucket_name = "bpa-access-denied-bucket"
    s3_client.create_bucket(Bucket=bucket_name)

    access_denied_error = ClientError(
        error_response={"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
        operation_name="GetPublicAccessBlock",
    )
    with patch.object(
        s3_client, "get_public_access_block", side_effect=access_denied_error
    ):
        finding = evaluate_bucket(s3_client, bucket_name)

    assert finding.error == "AccessDenied"
    assert finding.is_public is False
