"""Tests for the iam_user_no_mfa check.

The first four tests use the `aws` fixture (moto's in-memory fake AWS, see
conftest.py). The last test uses botocore's Stubber to prove pagination,
because moto returns every IAM user on a single page.
"""

from datetime import datetime, timezone

import boto3
from botocore.stub import Stubber

from checks import Severity
from checks.iam_user_no_mfa import check_iam_user_no_mfa


# --- Helpers that set up fake IAM users inside moto -----------------------

def add_console_password(iam, user_name: str) -> None:
    iam.create_login_profile(UserName=user_name, Password="Fake-test-password-1!")


def add_virtual_mfa(iam, user_name: str) -> None:
    device = iam.create_virtual_mfa_device(VirtualMFADeviceName=f"{user_name}-mfa")
    iam.enable_mfa_device(
        UserName=user_name,
        SerialNumber=device["VirtualMFADevice"]["SerialNumber"],
        AuthenticationCode1="123456",  # moto accepts any codes
        AuthenticationCode2="654321",
    )


# --- The four required scenarios -------------------------------------------

def test_password_without_mfa_is_flagged(aws):
    iam = aws.client("iam")
    user = iam.create_user(UserName="alice")["User"]
    add_console_password(iam, "alice")

    findings = check_iam_user_no_mfa(aws)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.check_id == "iam_user_no_mfa"
    assert finding.resource_id == user["Arn"]
    assert finding.region == "global"
    assert finding.severity is Severity.HIGH
    assert finding.cis_control == "2.10"
    assert finding.attack_technique == "T1078.004"
    assert finding.remediation == (
        "Enable MFA for this user, or remove console access if it isn't needed."
    )


def test_password_with_mfa_is_not_flagged(aws):
    iam = aws.client("iam")
    iam.create_user(UserName="bob")
    add_console_password(iam, "bob")
    add_virtual_mfa(iam, "bob")

    assert check_iam_user_no_mfa(aws) == []


def test_access_keys_only_user_is_not_flagged(aws):
    """A user with no console password can't sign in to the console."""
    iam = aws.client("iam")
    iam.create_user(UserName="ci-bot")
    iam.create_access_key(UserName="ci-bot")

    assert check_iam_user_no_mfa(aws) == []


def test_no_users_returns_empty_list(aws):
    assert check_iam_user_no_mfa(aws) == []


# --- Pagination ------------------------------------------------------------

class _SessionReturning:
    """Minimal stand-in for boto3.Session that hands out one prepared client.

    The check calls `session.client("iam")`; this lets the test give it the
    client that the Stubber controls.
    """

    def __init__(self, client):
        self._client = client

    def client(self, service_name):
        return self._client


def _fake_user(name: str) -> dict:
    return {
        "Path": "/",
        "UserName": name,
        "UserId": f"AIDA{name.upper():0<16}",  # padded to a valid length
        "Arn": f"arn:aws:iam::123456789012:user/{name}",
        "CreateDate": datetime(2026, 1, 1, tzinfo=timezone.utc),
    }


def test_users_on_later_pages_are_checked(isolated_aws_env):
    """Users on page 2 of list_users must still be scanned.

    Stubber replaces the network with a scripted list of responses. Calls
    must happen in exactly this order, and any unexpected call fails the
    test. Nothing is sent to AWS.
    """
    iam = boto3.client("iam", region_name="us-east-1")
    stub = Stubber(iam)

    # Page 1: one user, plus a Marker saying "there's more".
    stub.add_response(
        "list_users",
        {"Users": [_fake_user("page1user")], "IsTruncated": True, "Marker": "next"},
        {},
    )
    stub.add_client_error("get_login_profile", service_error_code="NoSuchEntity")

    # Page 2: the paginator must send the Marker back to get this page.
    stub.add_response(
        "list_users",
        {"Users": [_fake_user("page2user")], "IsTruncated": False},
        {"Marker": "next"},
    )
    stub.add_response(
        "get_login_profile",
        {"LoginProfile": {
            "UserName": "page2user",
            "CreateDate": datetime(2026, 1, 1, tzinfo=timezone.utc),
        }},
    )
    stub.add_response("list_mfa_devices", {"MFADevices": [], "IsTruncated": False})

    with stub:
        findings = check_iam_user_no_mfa(_SessionReturning(iam))

    stub.assert_no_pending_responses()  # every scripted call was made
    assert [f.resource_id for f in findings] == [
        "arn:aws:iam::123456789012:user/page2user"
    ]
