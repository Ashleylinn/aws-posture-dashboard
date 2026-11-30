"""Check: the account's IAM password policy is too weak.

CIS AWS Foundations Benchmark v7.1.0, two controls:
- 2.8: minimum password length must be 14 or more.
- 2.9: password reuse prevention must remember 24 or more passwords.

Following the "one Finding per failed control" rule (CLAUDE.md), each
failed control produces its own Finding, so a policy that fails both
produces two.
"""

from __future__ import annotations

import boto3

from checks.finding import Finding, Severity

CHECK_ID = "iam_weak_password_policy"

# CIS 2.8
MIN_PASSWORD_LENGTH = 14
LENGTH_CIS_CONTROL = "2.8"
LENGTH_ATTACK_TECHNIQUE = "T1110"  # Brute Force
LENGTH_REMEDIATION = "Set the minimum password length to 14 or more."

# CIS 2.9
MIN_REUSE_PREVENTION = 24
REUSE_CIS_CONTROL = "2.9"
REUSE_ATTACK_TECHNIQUE = "T1110.004"  # Brute Force: Credential Stuffing
REUSE_REMEDIATION = (
    "Enable password reuse prevention and remember at least 24 passwords."
)


def check_iam_weak_password_policy(session: boto3.Session) -> list[Finding]:
    """Return one Finding per CIS control the account password policy fails.

    Uses read-only calls only: IAM GetAccountPasswordPolicy and STS
    GetCallerIdentity (to build the resource ID).
    """
    iam = session.client("iam")

    # The password policy has no ARN of its own, so we build a stable,
    # readable identifier that includes the account it belongs to.
    account_id = session.client("sts").get_caller_identity()["Account"]
    resource_id = f"arn:aws:iam::{account_id}:account-password-policy"

    policy = _get_password_policy(iam)
    has_policy = policy is not None
    policy = policy or {}  # no policy = no settings, so both checks below fail

    findings: list[Finding] = []

    # CIS 2.8: minimum length. A missing key counts as 0 (no requirement).
    length = policy.get("MinimumPasswordLength", 0)
    if length < MIN_PASSWORD_LENGTH:
        issue = (
            f"Minimum password length is {length}; CIS requires {MIN_PASSWORD_LENGTH} or more."
            if has_policy
            else "No account password policy is set, so no minimum password length is enforced."
        )
        findings.append(
            _finding(resource_id, issue, LENGTH_CIS_CONTROL,
                     LENGTH_REMEDIATION, LENGTH_ATTACK_TECHNIQUE)
        )

    # CIS 2.9: reuse prevention. AWS leaves this key out entirely when reuse
    # prevention is off, so a missing key means 0 remembered passwords.
    reuse = policy.get("PasswordReusePrevention", 0)
    if reuse < MIN_REUSE_PREVENTION:
        if not has_policy:
            issue = "No account password policy is set, so password reuse is not prevented."
        elif reuse == 0:
            issue = "Password reuse prevention is not enabled."
        else:
            issue = (
                f"Password reuse prevention remembers {reuse} passwords; "
                f"CIS requires {MIN_REUSE_PREVENTION} or more."
            )
        findings.append(
            _finding(resource_id, issue, REUSE_CIS_CONTROL,
                     REUSE_REMEDIATION, REUSE_ATTACK_TECHNIQUE)
        )

    return findings


def _get_password_policy(iam) -> dict | None:
    """Return the account password policy, or None if none is set.

    GetAccountPasswordPolicy raises NoSuchEntity when the account has no
    custom policy, so that specific error means None. Any other error
    (such as AccessDenied) is not caught: it should stop the scan rather
    than be mistaken for "no policy".
    """
    try:
        return iam.get_account_password_policy()["PasswordPolicy"]
    except iam.exceptions.NoSuchEntityException:
        return None


def _finding(
    resource_id: str,
    issue: str,
    cis_control: str,
    remediation: str,
    attack_technique: str,
) -> Finding:
    """Build a Finding with the values shared by both controls."""
    return Finding(
        check_id=CHECK_ID,
        resource_id=resource_id,
        region="global",  # IAM is a global service
        issue=issue,
        severity=Severity.LOW,
        cis_control=cis_control,
        remediation=remediation,
        attack_technique=attack_technique,
    )
