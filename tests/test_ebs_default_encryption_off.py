"""Tests for the ebs_default_encryption_off check (CIS v7.1.0 6.1.1).

moto starts every region with EBS encryption by default OFF, like a new
AWS account. The setting is stored per region, so turning it on in one
region doesn't affect another.
"""

import pytest
from botocore.stub import Stubber

from checks import Severity
from checks.ebs_default_encryption_off import check_ebs_default_encryption_off

MOTO_ACCOUNT_ID = "123456789012"


def enable_default_encryption(aws, region: str) -> None:
    aws.client("ec2", region_name=region).enable_ebs_encryption_by_default()


def test_default_state_is_one_finding_per_region(aws, two_regions):
    findings = check_ebs_default_encryption_off(aws)

    assert sorted(f.region for f in findings) == ["eu-west-1", "us-east-1"]
    finding = next(f for f in findings if f.region == "us-east-1")
    assert finding.check_id == "ebs_default_encryption_off"
    assert finding.resource_id == (
        f"arn:aws:ec2:us-east-1:{MOTO_ACCOUNT_ID}:ebs-encryption-by-default"
    )
    assert finding.severity is Severity.MEDIUM
    assert finding.cis_control == "6.1.1"
    assert finding.attack_technique is None
    assert finding.issue == (
        "EBS encryption by default is disabled in us-east-1; new volumes will "
        "be created unencrypted."
    )
    assert finding.remediation == (
        "Enable 'Always encrypt new EBS volumes' in this region "
        "(EC2 → Account attributes → Data protection and security)."
    )


def test_enabled_in_one_region_flags_only_the_other(aws, two_regions):
    enable_default_encryption(aws, "us-east-1")

    [finding] = check_ebs_default_encryption_off(aws)

    assert finding.region == "eu-west-1"
    assert finding.resource_id.startswith("arn:aws:ec2:eu-west-1:")
    assert "eu-west-1" in finding.issue


def test_enabled_in_every_region_passes(aws, two_regions):
    enable_default_encryption(aws, "us-east-1")
    enable_default_encryption(aws, "eu-west-1")

    assert check_ebs_default_encryption_off(aws) == []


def test_fresh_account_has_one_finding_per_enabled_region(aws):
    """Runs the real region lookup across every moto region."""
    enabled = [r["RegionName"] for r in aws.client("ec2").describe_regions()["Regions"]]

    findings = check_ebs_default_encryption_off(aws)

    assert len(findings) == len(enabled)
    assert sorted(f.region for f in findings) == sorted(enabled)


# --- Fail closed (botocore Stubber) -----------------------------------------

class _SessionWithStubbedEc2:
    """Returns one stubbed EC2 client for every region; STS stays on moto."""

    def __init__(self, aws, ec2):
        self._aws, self._ec2 = aws, ec2
        self.region_name = "us-east-1"

    def client(self, service_name, region_name=None):
        if service_name == "ec2":
            return self._ec2
        return self._aws.client(service_name)


def test_failure_in_any_region_is_raised(aws):
    """Region 1 is compliant, region 2 can't be read -> raise, don't skip it."""
    ec2 = aws.client("ec2")
    stub = Stubber(ec2)
    stub.add_response("describe_regions", {"Regions": [
        {"RegionName": "us-east-1"}, {"RegionName": "eu-west-1"}]})
    stub.add_response("get_ebs_encryption_by_default", {"EbsEncryptionByDefault": True})
    stub.add_client_error("get_ebs_encryption_by_default",
                          service_error_code="UnauthorizedOperation",
                          http_status_code=403)

    with stub, pytest.raises(ec2.exceptions.ClientError) as error:
        check_ebs_default_encryption_off(_SessionWithStubbedEc2(aws, ec2))

    assert error.value.response["Error"]["Code"] == "UnauthorizedOperation"
