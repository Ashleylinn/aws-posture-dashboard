"""Tests for the iam_weak_password_policy check (CIS v7.1.0 2.8 and 2.9).

Each test sets up a password policy in moto's fake AWS, runs the check, and
compares which CIS controls failed.
"""

import pytest
from botocore.stub import Stubber

from checks import Severity
from checks.iam_weak_password_policy import check_iam_weak_password_policy

MOTO_ACCOUNT_ID = "123456789012"  # moto's fixed fake account ID
EXPECTED_RESOURCE_ID = f"arn:aws:iam::{MOTO_ACCOUNT_ID}:account-password-policy"


def set_policy(aws, length: int, reuse: int | None = None) -> None:
    """Create a password policy in moto. reuse=None leaves reuse prevention off."""
    params = {"MinimumPasswordLength": length}
    if reuse is not None:
        params["PasswordReusePrevention"] = reuse
    aws.client("iam").update_account_password_policy(**params)


def failed_controls(findings) -> list[str]:
    """The CIS controls that failed, sorted so the comparison doesn't depend on order."""
    return sorted(f.cis_control for f in findings)


# --- The six required scenarios --------------------------------------------

def test_no_policy_fails_both_controls(aws):
    findings = check_iam_weak_password_policy(aws)

    assert failed_controls(findings) == ["2.8", "2.9"]
    # Check the values both findings share, once, here.
    for finding in findings:
        assert finding.check_id == "iam_weak_password_policy"
        assert finding.resource_id == EXPECTED_RESOURCE_ID
        assert finding.region == "global"
        assert finding.severity is Severity.LOW


def test_short_length_and_no_reuse_fails_both(aws):
    set_policy(aws, length=8)

    assert failed_controls(check_iam_weak_password_policy(aws)) == ["2.8", "2.9"]


def test_compliant_policy_has_no_findings(aws):
    set_policy(aws, length=14, reuse=24)

    assert check_iam_weak_password_policy(aws) == []


def test_good_length_but_no_reuse_fails_reuse_only(aws):
    set_policy(aws, length=14)

    assert failed_controls(check_iam_weak_password_policy(aws)) == ["2.9"]


def test_reuse_below_24_fails_reuse_only(aws):
    set_policy(aws, length=20, reuse=5)

    assert failed_controls(check_iam_weak_password_policy(aws)) == ["2.9"]


def test_length_13_is_one_below_the_boundary(aws):
    set_policy(aws, length=13, reuse=24)

    assert failed_controls(check_iam_weak_password_policy(aws)) == ["2.8"]


# --- Each control's specific values ------------------------------------------

def test_each_control_has_its_own_attack_and_remediation(aws):
    findings = {f.cis_control: f for f in check_iam_weak_password_policy(aws)}

    assert findings["2.8"].attack_technique == "T1110"
    assert findings["2.8"].remediation == "Set the minimum password length to 14 or more."
    assert findings["2.9"].attack_technique == "T1110.004"
    assert findings["2.9"].remediation == (
        "Enable password reuse prevention and remember at least 24 passwords."
    )


# --- Errors other than NoSuchEntity must not be swallowed ---------------------

def test_access_denied_is_raised_not_treated_as_no_policy(aws):
    """If we can't read the policy, the scan must fail loudly.

    Treating AccessDenied as "no policy" would report findings that may not
    be real. moto can't simulate a permissions error here, so a botocore
    Stubber makes the IAM call fail; STS still goes to moto.
    """
    iam = aws.client("iam")
    stub = Stubber(iam)
    stub.add_client_error(
        "get_account_password_policy",
        service_error_code="AccessDenied",
        http_status_code=403,
    )

    class SessionWithStubbedIam:
        def client(self, service_name):
            return iam if service_name == "iam" else aws.client(service_name)

    with stub, pytest.raises(iam.exceptions.ClientError) as error:
        check_iam_weak_password_policy(SessionWithStubbedIam())

    assert error.value.response["Error"]["Code"] == "AccessDenied"
