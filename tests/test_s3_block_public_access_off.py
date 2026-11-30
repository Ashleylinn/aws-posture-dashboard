"""Tests for the s3_block_public_access_off check (CIS v7.1.0 3.1.4).

Account-level settings are set through moto's S3 Control API and bucket-level
settings through moto's S3 API. AccessDenied uses a botocore Stubber,
because moto can't simulate missing permissions.
"""

import pytest
from botocore.stub import Stubber

from checks import Severity
from checks.s3_block_public_access_off import (
    BPA_FLAGS,
    check_s3_block_public_access_off,
    normalize_bucket_region,
)

MOTO_ACCOUNT_ID = "123456789012"


# --- Helpers ----------------------------------------------------------------

def flags(*enabled: str) -> dict:
    """A BPA configuration with only the named flags turned on."""
    return {flag: flag in enabled for flag in BPA_FLAGS}


def set_account_bpa(aws, *enabled: str) -> None:
    aws.client("s3control").put_public_access_block(
        AccountId=MOTO_ACCOUNT_ID,
        PublicAccessBlockConfiguration=flags(*enabled),
    )


def create_bucket(aws, name: str, region: str = "us-east-1") -> None:
    s3 = aws.client("s3")
    if region == "us-east-1":
        s3.create_bucket(Bucket=name)  # us-east-1 takes no LocationConstraint
    else:
        s3.create_bucket(
            Bucket=name, CreateBucketConfiguration={"LocationConstraint": region}
        )


def set_bucket_bpa(aws, name: str, *enabled: str) -> None:
    aws.client("s3").put_public_access_block(
        Bucket=name, PublicAccessBlockConfiguration=flags(*enabled)
    )


# --- The eight required scenarios -------------------------------------------

def test_no_buckets_returns_empty_list(aws):
    assert check_s3_block_public_access_off(aws) == []


def test_account_level_covers_bucket_with_nothing_set(aws):
    set_account_bpa(aws, *BPA_FLAGS)
    create_bucket(aws, "covered-by-account")

    assert check_s3_block_public_access_off(aws) == []


def test_bucket_level_alone_is_enough(aws):
    create_bucket(aws, "protected-bucket")
    set_bucket_bpa(aws, "protected-bucket", *BPA_FLAGS)

    assert check_s3_block_public_access_off(aws) == []


def test_neither_level_set_names_all_four_flags(aws):
    create_bucket(aws, "exposed-bucket")

    findings = check_s3_block_public_access_off(aws)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.check_id == "s3_block_public_access_off"
    assert finding.resource_id == "arn:aws:s3:::exposed-bucket"
    assert finding.region == "us-east-1"
    assert finding.severity is Severity.HIGH
    assert finding.cis_control == "3.1.4"
    assert finding.attack_technique == "T1530"
    assert finding.remediation == (
        "Enable all four Block Public Access settings on this bucket, or at "
        "the account level."
    )
    for flag in BPA_FLAGS:
        assert flag in finding.issue


def test_flags_combine_across_levels(aws):
    """Account has 1 flag, bucket has the other 3: together all 4 are on."""
    set_account_bpa(aws, "BlockPublicAcls")
    create_bucket(aws, "split-protection")
    set_bucket_bpa(aws, "split-protection",
                   "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")

    assert check_s3_block_public_access_off(aws) == []


def test_only_the_missing_flag_is_named(aws):
    create_bucket(aws, "almost-protected")
    set_bucket_bpa(aws, "almost-protected",
                   "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy")

    [finding] = check_s3_block_public_access_off(aws)

    assert finding.issue.endswith("Off: RestrictPublicBuckets.")
    for flag in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy"):
        assert flag not in finding.issue


def test_finding_uses_the_bucket_region(aws):
    create_bucket(aws, "eu-bucket", region="eu-west-1")

    [finding] = check_s3_block_public_access_off(aws)

    assert finding.region == "eu-west-1"


def test_access_denied_on_account_level_is_raised(aws):
    """Can't read the account setting -> stop, don't guess "off" or "on"."""
    s3control = aws.client("s3control")
    stub = Stubber(s3control)
    stub.add_client_error(
        "get_public_access_block",
        service_error_code="AccessDenied",
        http_status_code=403,
    )

    class SessionWithStubbedS3Control:
        def client(self, service_name):
            return s3control if service_name == "s3control" else aws.client(service_name)

    with stub, pytest.raises(s3control.exceptions.ClientError) as error:
        check_s3_block_public_access_off(SessionWithStubbedS3Control())

    assert error.value.response["Error"]["Code"] == "AccessDenied"


# --- Region name quirks -------------------------------------------------------

@pytest.mark.parametrize(
    "location, region",
    [(None, "us-east-1"), ("", "us-east-1"), ("EU", "eu-west-1"),
     ("eu-west-1", "eu-west-1"), ("ap-southeast-2", "ap-southeast-2")],
)
def test_normalize_bucket_region(location, region):
    assert normalize_bucket_region(location) == region
