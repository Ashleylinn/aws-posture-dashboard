"""Runs every registered check and records how each one went.

Each check ends in one of three states:
- PASS:     it ran and found nothing.
- FINDINGS: it ran and found at least one issue.
- ERROR:    it crashed (for example AccessDenied), so its result is UNKNOWN.

ERROR is kept separate from PASS on purpose. If a failed check showed as
PASS, the dashboard would report "secure" for something it never actually
checked. This is the dashboard-level version of the fail-closed rule the
individual checks follow.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Callable

import boto3

from checks import iam_admin_policy, iam_root_access_key, iam_user_no_mfa
from checks import iam_weak_password_policy, s3_block_public_access_off
from checks import cloudtrail_logging_gaps, ebs_default_encryption_off
from checks import ec2_sg_open_admin_ports
from checks.finding import Finding
from checks.scan_errors import format_error, hint_for

CheckFunction = Callable[[boto3.Session], list[Finding]]


@dataclass(frozen=True)
class RegisteredCheck:
    """A check the runner knows about, plus the CIS controls it covers."""

    check_id: str
    cis_controls: tuple[str, ...]
    function: CheckFunction


# Every check the dashboard runs. To add a check, add one line here.
# IDs and controls come from each check's own constants, so they can't
# drift out of sync with the check itself.
REGISTERED_CHECKS: tuple[RegisteredCheck, ...] = (
    RegisteredCheck(
        iam_root_access_key.CHECK_ID,
        (iam_root_access_key.CIS_CONTROL,),
        iam_root_access_key.check_iam_root_access_key,
    ),
    RegisteredCheck(
        iam_user_no_mfa.CHECK_ID,
        (iam_user_no_mfa.CIS_CONTROL,),
        iam_user_no_mfa.check_iam_user_no_mfa,
    ),
    RegisteredCheck(
        iam_weak_password_policy.CHECK_ID,
        (iam_weak_password_policy.LENGTH_CIS_CONTROL,
         iam_weak_password_policy.REUSE_CIS_CONTROL),
        iam_weak_password_policy.check_iam_weak_password_policy,
    ),
    RegisteredCheck(
        iam_admin_policy.CHECK_ID,
        (iam_admin_policy.CIS_CONTROL,),
        iam_admin_policy.check_iam_admin_policy,
    ),
    RegisteredCheck(
        s3_block_public_access_off.CHECK_ID,
        (s3_block_public_access_off.CIS_CONTROL,),
        s3_block_public_access_off.check_s3_block_public_access_off,
    ),
    RegisteredCheck(
        ec2_sg_open_admin_ports.CHECK_ID,
        (ec2_sg_open_admin_ports.IPV4_CIS_CONTROL,
         ec2_sg_open_admin_ports.IPV6_CIS_CONTROL),
        ec2_sg_open_admin_ports.check_ec2_sg_open_admin_ports,
    ),
    RegisteredCheck(
        ebs_default_encryption_off.CHECK_ID,
        (ebs_default_encryption_off.CIS_CONTROL,),
        ebs_default_encryption_off.check_ebs_default_encryption_off,
    ),
    RegisteredCheck(
        cloudtrail_logging_gaps.CHECK_ID,
        (cloudtrail_logging_gaps.COVERAGE_CIS_CONTROL,
         cloudtrail_logging_gaps.VALIDATION_CIS_CONTROL),
        cloudtrail_logging_gaps.check_cloudtrail_logging_gaps,
    ),
)


class CheckStatus(Enum):
    PASS = "Pass"
    FINDINGS = "Findings"
    ERROR = "Error"


@dataclass(frozen=True)
class CheckResult:
    """The outcome of running one check."""

    check_id: str
    cis_controls: tuple[str, ...]
    status: CheckStatus
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None  # full error text; set only when status is ERROR
    hint: str | None = None   # what to do about it; set only when status is ERROR


@dataclass(frozen=True)
class ScanResult:
    """Everything one scan produced, plus which account and when."""

    account_id: str
    scanned_at: datetime  # timezone-aware, UTC
    results: list[CheckResult]

    @property
    def findings(self) -> list[Finding]:
        """All findings from every check, in one list."""
        return [f for result in self.results for f in result.findings]

    @property
    def errored(self) -> list[CheckResult]:
        """Checks that crashed. Their results are unknown, not passing."""
        return [r for r in self.results if r.status is CheckStatus.ERROR]


def run_all_checks(
    session: boto3.Session,
    checks: tuple[RegisteredCheck, ...] = REGISTERED_CHECKS,
) -> ScanResult:
    """Run each check, and keep going if one fails.

    `checks` defaults to every registered check. Tests can pass their own
    list (for example, one that's built to fail) without patching anything.

    Raises if the account can't be identified at all (bad or expired
    credentials). A scan we can't tie to an account isn't worth showing.
    """
    account_id = session.client("sts").get_caller_identity()["Account"]
    scanned_at = datetime.now(timezone.utc)

    results = [_run_one(check, session) for check in checks]
    return ScanResult(account_id=account_id, scanned_at=scanned_at, results=results)


def _run_one(check: RegisteredCheck, session: boto3.Session) -> CheckResult:
    """Run a single check and turn its outcome into a CheckResult."""
    try:
        findings = check.function(session)
    except Exception as error:  # noqa: BLE001 -- recorded below, never hidden
        # Catching broadly is deliberate here, and only here: one broken
        # check must not stop the rest of the scan. The error isn't swallowed:
        # it's recorded as ERROR and shown in red on the dashboard.
        return CheckResult(
            check_id=check.check_id,
            cis_controls=check.cis_controls,
            status=CheckStatus.ERROR,
            error=format_error(error),
            hint=hint_for(error),
        )

    status = CheckStatus.FINDINGS if findings else CheckStatus.PASS
    return CheckResult(
        check_id=check.check_id,
        cis_controls=check.cis_controls,
        status=status,
        findings=findings,
    )
