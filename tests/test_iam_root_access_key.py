"""Tests for the iam_root_access_key check (CIS v7.1.0 2.4).

Why Stubber: moto hardcodes AccountAccessKeysPresent to 0 and can't create
root access keys, so moto alone can only test the "no keys" case. A botocore
Stubber scripts the IAM response for the "keys present" and AccessDenied
cases, while STS still goes to moto. Nothing is sent to AWS.

This control is verified by these tests only. Root keys are never created in
the live account.
"""

import pytest
from botocore.stub import Stubber

from checks import Severity
from checks.iam_root_access_key import check_iam_root_access_key


class SessionWithStubbedIam:
    """Stand-in for boto3.Session: IAM comes from the Stubber, STS from moto."""

    def __init__(self, iam, moto_session):
        self._iam = iam
        self._moto_session = moto_session

    def client(self, service_name):
        if service_name == "iam":
            return self._iam
        return self._moto_session.client(service_name)


def test_no_root_keys_in_moto_default_account(aws):
    assert check_iam_root_access_key(aws) == []


def test_root_keys_present_is_flagged(aws):
    iam = aws.client("iam")
    stub = Stubber(iam)
    stub.add_response(
        "get_account_summary",
        {"SummaryMap": {"AccountAccessKeysPresent": 1}},
    )

    with stub:
        findings = check_iam_root_access_key(SessionWithStubbedIam(iam, aws))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.check_id == "iam_root_access_key"
    assert finding.resource_id == "arn:aws:iam::123456789012:root"  # moto's account
    assert finding.region == "global"
    assert finding.issue == "The root user has one or more access keys."
    assert finding.severity is Severity.CRITICAL
    assert finding.cis_control == "2.4"
    assert finding.attack_technique == "T1078.004"
    assert finding.remediation == (
        "Delete the root user's access keys. Use IAM roles or least-privilege "
        "IAM users for programmatic access."
    )


def test_access_denied_is_raised_not_treated_as_no_keys(aws):
    iam = aws.client("iam")
    stub = Stubber(iam)
    stub.add_client_error(
        "get_account_summary",
        service_error_code="AccessDenied",
        http_status_code=403,
    )

    with stub, pytest.raises(iam.exceptions.ClientError) as error:
        check_iam_root_access_key(SessionWithStubbedIam(iam, aws))

    assert error.value.response["Error"]["Code"] == "AccessDenied"
