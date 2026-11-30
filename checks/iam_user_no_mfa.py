"""Check: IAM users who can sign in to the console but have no MFA device.

CIS AWS Foundations Benchmark v7.1.0, control 2.10.

A console password alone is one stolen or guessed secret away from account
access. MFA adds a second factor, so a leaked password isn't enough by itself.

Users without a console password (for example, programmatic users with only
access keys) are skipped. They can't sign in to the console, so console MFA
doesn't apply to them; this control is about console access.
"""

from __future__ import annotations

import boto3

from checks.finding import Finding, Severity

CHECK_ID = "iam_user_no_mfa"
CIS_CONTROL = "2.10"
ATTACK_TECHNIQUE = "T1078.004"  # Valid Accounts: Cloud Accounts
REMEDIATION = "Enable MFA for this user, or remove console access if it isn't needed."


def check_iam_user_no_mfa(session: boto3.Session) -> list[Finding]:
    """Return one Finding per IAM user that has a console password but no MFA.

    Uses only read-only IAM calls (ListUsers, GetLoginProfile,
    ListMFADevices), all allowed by the SecurityAudit policy.
    """
    iam = session.client("iam")
    findings: list[Finding] = []

    # A paginator follows AWS's "Marker" tokens for us. Without it, list_users
    # returns at most 100 users and silently ignores the rest, which would
    # make the scan miss users in larger accounts.
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            user_name = user["UserName"]

            # Cheapest way to skip users this control doesn't cover: check
            # for a console password first, and only then look up MFA.
            if not _has_console_password(iam, user_name):
                continue
            if _has_mfa_device(iam, user_name):
                continue

            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    resource_id=user["Arn"],
                    region="global",  # IAM isn't tied to a region
                    issue=f"IAM user '{user_name}' has console access but no MFA device.",
                    severity=Severity.HIGH,
                    cis_control=CIS_CONTROL,
                    remediation=REMEDIATION,
                    attack_technique=ATTACK_TECHNIQUE,
                )
            )

    return findings


def _has_console_password(iam, user_name: str) -> bool:
    """True if the user has a login profile, meaning a console password.

    IAM has no "does this user have a password?" field. Instead,
    GetLoginProfile fails with NoSuchEntity when there is no password, so
    that specific error means False. Any other error (such as AccessDenied)
    is not caught: it should stop the scan rather than look like "no password".
    """
    try:
        iam.get_login_profile(UserName=user_name)
    except iam.exceptions.NoSuchEntityException:
        return False
    return True


def _has_mfa_device(iam, user_name: str) -> bool:
    """True if at least one MFA device (virtual or hardware) is assigned."""
    for page in iam.get_paginator("list_mfa_devices").paginate(UserName=user_name):
        if page["MFADevices"]:
            return True
    return False
