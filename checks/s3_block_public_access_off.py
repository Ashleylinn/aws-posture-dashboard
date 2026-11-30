"""Check: S3 buckets not fully protected by Block Public Access.

CIS AWS Foundations Benchmark v7.1.0, control 3.1.4.

Block Public Access (BPA) is a safety switch that overrides bucket policies
and ACLs that would make data public. It has four flags and can be set at
two levels:
- account level: applies to every bucket in the account
- bucket level:  applies to that one bucket

AWS applies the most restrictive combination, so for each flag the
EFFECTIVE value is (account flag OR bucket flag). A bucket is compliant only
if all four effective flags are on.
"""

from __future__ import annotations

import boto3
from botocore.exceptions import ClientError

from checks.finding import Finding, Severity

CHECK_ID = "s3_block_public_access_off"
CIS_CONTROL = "3.1.4"
ATTACK_TECHNIQUE = "T1530"  # Data from Cloud Storage
REMEDIATION = (
    "Enable all four Block Public Access settings on this bucket, or at the "
    "account level."
)

# The four BPA flags, in the order AWS documents them.
BPA_FLAGS = (
    "BlockPublicAcls",       # reject requests that add public ACLs
    "IgnorePublicAcls",      # ignore public ACLs that already exist
    "BlockPublicPolicy",     # reject bucket policies that grant public access
    "RestrictPublicBuckets", # limit access to buckets with public policies
)

# The error AWS returns when BPA was never configured at that level.
_NOT_CONFIGURED = "NoSuchPublicAccessBlockConfiguration"


def check_s3_block_public_access_off(session: boto3.Session) -> list[Finding]:
    """Return one Finding per bucket whose effective BPA flags aren't all on.

    Read-only calls: STS GetCallerIdentity, S3 Control GetPublicAccessBlock,
    S3 ListBuckets, GetPublicAccessBlock, GetBucketLocation.
    """
    account_id = session.client("sts").get_caller_identity()["Account"]
    s3control = session.client("s3control")
    s3 = session.client("s3")

    # Read the account level once; it applies to every bucket.
    account_flags = _read_flags(s3control.get_public_access_block, AccountId=account_id)

    findings: list[Finding] = []
    for page in s3.get_paginator("list_buckets").paginate():
        for bucket in page["Buckets"]:
            name = bucket["Name"]
            bucket_flags = _read_flags(s3.get_public_access_block, Bucket=name)

            # A flag is effectively on if EITHER level turns it on.
            missing = [
                flag for flag in BPA_FLAGS
                if not (account_flags[flag] or bucket_flags[flag])
            ]
            if not missing:
                continue

            # Region is only needed for a finding, so it's looked up only for
            # non-compliant buckets (one fewer API call per compliant bucket).
            location = s3.get_bucket_location(Bucket=name)["LocationConstraint"]
            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    resource_id=f"arn:aws:s3:::{name}",
                    region=normalize_bucket_region(location),
                    issue=(
                        f"Bucket '{name}' is not fully protected by Block Public "
                        f"Access (account and bucket settings combined). "
                        f"Off: {', '.join(missing)}."
                    ),
                    severity=Severity.HIGH,
                    cis_control=CIS_CONTROL,
                    remediation=REMEDIATION,
                    attack_technique=ATTACK_TECHNIQUE,
                )
            )

    return findings


def _read_flags(get_public_access_block, **params) -> dict[str, bool]:
    """Call a GetPublicAccessBlock API and return the four flags.

    The same logic serves both levels: pass s3control's method with AccountId,
    or s3's method with Bucket.

    Only "never configured" (NoSuchPublicAccessBlockConfiguration) means all
    flags are off. Any other error, AccessDenied especially, is raised: if
    we can't read the setting, we must not report it as "off" or "on".
    """
    try:
        config = get_public_access_block(**params)["PublicAccessBlockConfiguration"]
    except ClientError as error:
        if error.response["Error"]["Code"] == _NOT_CONFIGURED:
            return {flag: False for flag in BPA_FLAGS}
        raise
    # A flag missing from the response is treated as off.
    return {flag: bool(config.get(flag, False)) for flag in BPA_FLAGS}


def normalize_bucket_region(location_constraint: str | None) -> str:
    """Turn GetBucketLocation's answer into a normal region name.

    For historical reasons, S3 returns None (empty) for us-east-1, and "EU"
    for some very old buckets in eu-west-1.
    """
    if location_constraint in (None, ""):
        return "us-east-1"
    if location_constraint == "EU":
        return "eu-west-1"
    return location_constraint
