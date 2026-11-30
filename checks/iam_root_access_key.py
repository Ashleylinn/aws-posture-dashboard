"""Check: the root user has access keys.

CIS AWS Foundations Benchmark v7.1.0, control 2.4.

The root user can do anything in the account, and IAM policies can't
restrict it. A root access key is a long-lived secret with that power. If it
leaks (committed to git, left in a script, stolen from a laptop), the
attacker gets full, unrestricted control of the account.

Testing note: moto always reports AccountAccessKeysPresent = 0 and has no way
to create root access keys, so the "keys present" case is tested with a
botocore Stubber instead. This control is verified by tests only. Root keys
are never created in the live account to demonstrate it.
"""

from __future__ import annotations

import boto3

from checks.finding import Finding, Severity

CHECK_ID = "iam_root_access_key"
CIS_CONTROL = "2.4"
ATTACK_TECHNIQUE = "T1078.004"  # Valid Accounts: Cloud Accounts
REMEDIATION = (
    "Delete the root user's access keys. Use IAM roles or least-privilege IAM "
    "users for programmatic access."
)


def check_iam_root_access_key(session: boto3.Session) -> list[Finding]:
    """Return one Finding if the root user has any access keys, else [].

    Read-only calls only: IAM GetAccountSummary and STS GetCallerIdentity.
    """
    iam = session.client("iam")

    # GetAccountSummary returns account-wide counters. AccountAccessKeysPresent
    # is 1 if the root user has any access keys and 0 if it has none. This is
    # the only API that reports on root keys directly. Root isn't an IAM user,
    # so list_access_keys can't be used.
    #
    # Errors (such as AccessDenied) aren't caught, and a missing key raises
    # KeyError. Either way the scan stops instead of quietly reporting
    # "no root keys" when it couldn't actually tell.
    summary = iam.get_account_summary()["SummaryMap"]
    if summary["AccountAccessKeysPresent"] == 0:
        return []

    account_id = session.client("sts").get_caller_identity()["Account"]
    return [
        Finding(
            check_id=CHECK_ID,
            resource_id=f"arn:aws:iam::{account_id}:root",
            region="global",  # IAM is a global service
            issue="The root user has one or more access keys.",
            severity=Severity.CRITICAL,
            cis_control=CIS_CONTROL,
            remediation=REMEDIATION,
            attack_technique=ATTACK_TECHNIQUE,
        )
    ]
