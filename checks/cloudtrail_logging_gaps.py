"""Check: gaps in CloudTrail logging.

CIS AWS Foundations Benchmark v7.1.0:
- 4.1: CloudTrail is enabled in all regions. At least one trail must be
       multi-region, actively logging, and recording ALL management events
       (reads and writes).
- 4.2: CloudTrail log file validation is enabled on every trail.

CloudTrail records API calls: who did what, when, from where. It's the main
evidence source after an incident, which is why attackers try to stop or
weaken it. Without a trail, AWS still keeps 90 days of management events in
CloudTrail Event history, but nothing durable: no long-term copy, nothing
an investigation can rely on later.

Log file validation adds a signed digest file every hour. Without it,
someone who deletes or edits log files in S3 can't be detected.
"""

from __future__ import annotations

import boto3
from botocore.exceptions import ClientError

from checks.finding import Finding, Severity

CHECK_ID = "cloudtrail_logging_gaps"

COVERAGE_CIS_CONTROL = "4.1"
COVERAGE_ATTACK_TECHNIQUE = "T1562.008"  # Impair Defenses: Disable or Modify Cloud Logs
COVERAGE_REMEDIATION = (
    "Create a multi-region trail that logs all read and write management "
    "events, and make sure logging is on."
)

VALIDATION_CIS_CONTROL = "4.2"
VALIDATION_ATTACK_TECHNIQUE = "T1070"  # Indicator Removal
VALIDATION_REMEDIATION = "Enable log file validation on this trail."

# The error for a trail that no longer exists (deleted between list_trails
# and the follow-up calls). A deleted trail neither covers the account nor
# needs validation, so it's skipped. Every other error is raised.
_NOT_FOUND = "TrailNotFoundException"


def check_cloudtrail_logging_gaps(session: boto3.Session) -> list[Finding]:
    """Return a 4.1 Finding if no trail gives full coverage, plus one 4.2
    Finding per trail without log file validation.

    Read-only calls: STS GetCallerIdentity, CloudTrail ListTrails, and for
    each trail (in its home region) GetTrail, GetTrailStatus and
    GetEventSelectors.
    """
    account_id = session.client("sts").get_caller_identity()["Account"]

    described = [_describe_trail(session, listed) for listed in _list_trails(session)]
    trails = [t for t in described if t is not None]  # drop trails deleted mid-scan

    findings: list[Finding] = []

    # 4.1: ONE trail meeting all three conditions covers the whole account.
    # A list, not a dict keyed by name: trails in different regions can
    # share a name.
    shortfalls = [(t["name"], _coverage_shortfalls(t)) for t in trails]
    has_full_coverage = any(reasons == [] for _, reasons in shortfalls)
    if not has_full_coverage:
        findings.append(_coverage_finding(account_id, shortfalls))

    # 4.2: every trail is checked on its own.
    for trail in trails:
        if not trail["log_file_validation"]:
            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    resource_id=trail["arn"],
                    region=trail["home_region"],
                    issue=(
                        f"Log file validation is disabled on trail "
                        f"'{trail['name']}', so deleted or edited log files "
                        f"can't be detected."
                    ),
                    severity=Severity.LOW,
                    cis_control=VALIDATION_CIS_CONTROL,
                    remediation=VALIDATION_REMEDIATION,
                    attack_technique=VALIDATION_ATTACK_TECHNIQUE,
                )
            )
    return findings


def _list_trails(session: boto3.Session) -> list[dict]:
    """Every trail in the account, each with its HomeRegion."""
    cloudtrail = session.client("cloudtrail")
    return [
        trail
        for page in cloudtrail.get_paginator("list_trails").paginate()
        for trail in page["Trails"]
    ]


def _describe_trail(session: boto3.Session, listed: dict) -> dict | None:
    """Collect what the check needs about one trail, or None if it's gone.

    Calls go to the trail's home region, using its ARN so the right trail is
    found even when another region has one with the same name.
    """
    region = listed["HomeRegion"]
    arn = listed["TrailARN"]
    cloudtrail = session.client("cloudtrail", region_name=region)
    try:
        trail = cloudtrail.get_trail(Name=arn)["Trail"]
        status = cloudtrail.get_trail_status(Name=arn)
        selectors = cloudtrail.get_event_selectors(TrailName=arn)
    except ClientError as error:
        if error.response["Error"]["Code"] == _NOT_FOUND:
            return None
        raise

    return {
        "name": trail["Name"],
        "arn": arn,
        "home_region": region,
        # Read with [] (no default): if AWS left a key out, raise rather
        # than guess.
        "multi_region": trail["IsMultiRegionTrail"],
        "logging": status["IsLogging"],
        "log_file_validation": trail["LogFileValidationEnabled"],
        "all_management_events": records_all_management_events(selectors),
    }


def records_all_management_events(selectors: dict) -> bool:
    """True if the trail logs every management event, reads and writes.

    A trail uses one of two formats:
    - Classic EventSelectors: one selector must have
      IncludeManagementEvents true and ReadWriteType "All".
    - AdvancedEventSelectors: one selector must match eventCategory =
      Management with NO readOnly field. A readOnly field limits it to only
      reads or only writes.
    """
    for selector in selectors.get("EventSelectors") or []:
        if selector.get("IncludeManagementEvents") and selector.get("ReadWriteType") == "All":
            return True

    for selector in selectors.get("AdvancedEventSelectors") or []:
        fields = selector.get("FieldSelectors", [])
        is_management = any(
            f["Field"] == "eventCategory" and f.get("Equals") == ["Management"]
            for f in fields
        )
        limits_read_write = any(f["Field"] == "readOnly" for f in fields)
        if is_management and not limits_read_write:
            return True

    return False


def _coverage_shortfalls(trail: dict) -> list[str]:
    """Why this trail doesn't satisfy 4.1. Empty list = it does."""
    reasons = []
    if not trail["multi_region"]:
        reasons.append("is single-region")
    if not trail["logging"]:
        reasons.append("is not logging")
    if not trail["all_management_events"]:
        reasons.append("doesn't record all read and write management events")
    return reasons


def _coverage_finding(account_id: str, shortfalls: list[tuple[str, list[str]]]) -> Finding:
    if shortfalls:
        why = "; ".join(
            f"trail '{name}' {' and '.join(reasons)}"
            for name, reasons in shortfalls
        )
        issue = f"No durable multi-region trail records all management events: {why}."
    else:
        issue = (
            "No CloudTrail trails exist, so there is no durable multi-region "
            "trail. Only the 90-day CloudTrail Event history is available."
        )

    return Finding(
        check_id=CHECK_ID,
        # Not a real AWS ARN: 4.1 is about the account as a whole, which has
        # no single resource. The ARN-style ID names the account and keeps
        # resource IDs consistent across checks.
        resource_id=f"arn:aws:cloudtrail::{account_id}:trail-coverage",
        region="global",
        issue=issue,
        severity=Severity.MEDIUM,
        cis_control=COVERAGE_CIS_CONTROL,
        remediation=COVERAGE_REMEDIATION,
        attack_technique=COVERAGE_ATTACK_TECHNIQUE,
    )
