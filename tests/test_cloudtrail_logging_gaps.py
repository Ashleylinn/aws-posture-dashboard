"""Tests for the cloudtrail_logging_gaps check (CIS v7.1.0 4.1 and 4.2).

moto differs from real AWS in two ways that matter here:
- A new trail isn't logging until StartLogging is called (same as AWS).
- A new trail has EMPTY event selectors. Real AWS gives a new trail a
  default selector that records all management events. So the helper below
  always sets selectors explicitly, to match what a real trail would have.
moto's ListTrails only returns trails visible from the caller's region, so
every test trail lives in us-east-1.
"""

import pytest
from botocore.stub import Stubber

from checks import Severity
from checks.cloudtrail_logging_gaps import (
    check_cloudtrail_logging_gaps,
    records_all_management_events,
)

MOTO_ACCOUNT_ID = "123456789012"
COVERAGE_ID = f"arn:aws:cloudtrail::{MOTO_ACCOUNT_ID}:trail-coverage"

# Event selector formats.
CLASSIC_ALL = {"EventSelectors": [
    {"ReadWriteType": "All", "IncludeManagementEvents": True}]}
CLASSIC_WRITE_ONLY = {"EventSelectors": [
    {"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}]}
ADVANCED_ALL = {"AdvancedEventSelectors": [{"Name": "management", "FieldSelectors": [
    {"Field": "eventCategory", "Equals": ["Management"]}]}]}
ADVANCED_READ_ONLY = {"AdvancedEventSelectors": [{"Name": "management", "FieldSelectors": [
    {"Field": "eventCategory", "Equals": ["Management"]},
    {"Field": "readOnly", "Equals": ["true"]}]}]}


# --- Helpers ----------------------------------------------------------------

def create_trail(aws, name: str = "main-trail", *, multi_region: bool = True,
                 logging: bool = True, selectors: dict = CLASSIC_ALL,
                 validation: bool = True) -> str:
    """Create a trail in us-east-1 and return its ARN."""
    bucket = f"{name}-logs"
    aws.client("s3").create_bucket(Bucket=bucket)
    cloudtrail = aws.client("cloudtrail")
    arn = cloudtrail.create_trail(
        Name=name, S3BucketName=bucket, IsMultiRegionTrail=multi_region,
        EnableLogFileValidation=validation,
    )["TrailARN"]
    cloudtrail.put_event_selectors(TrailName=name, **selectors)
    if logging:
        cloudtrail.start_logging(Name=name)
    return arn


def controls(findings) -> list[str]:
    return sorted(f.cis_control for f in findings)


# --- The required scenarios -------------------------------------------------

def test_no_trails_is_one_coverage_finding(aws):
    [finding] = check_cloudtrail_logging_gaps(aws)

    assert finding.check_id == "cloudtrail_logging_gaps"
    assert finding.cis_control == "4.1"
    assert finding.resource_id == COVERAGE_ID
    assert finding.region == "global"
    assert finding.severity is Severity.MEDIUM
    assert finding.attack_technique == "T1562.008"
    assert finding.remediation == (
        "Create a multi-region trail that logs all read and write management "
        "events, and make sure logging is on."
    )
    assert "No CloudTrail trails exist" in finding.issue
    assert "no durable multi-region trail" in finding.issue
    assert "no logging at all" not in finding.issue  # Event history still exists


def test_fully_compliant_trail_passes(aws):
    create_trail(aws)

    assert check_cloudtrail_logging_gaps(aws) == []


def test_multi_region_trail_not_logging_fails_4_1(aws):
    create_trail(aws, "stopped-trail", logging=False)

    [finding] = check_cloudtrail_logging_gaps(aws)

    assert finding.cis_control == "4.1"
    assert "trail 'stopped-trail' is not logging" in finding.issue


def test_only_single_region_trail_fails_4_1(aws):
    create_trail(aws, "one-region", multi_region=False)

    [finding] = check_cloudtrail_logging_gaps(aws)

    assert finding.cis_control == "4.1"
    assert "trail 'one-region' is single-region" in finding.issue


def test_classic_write_only_selector_fails_4_1(aws):
    create_trail(aws, "writes-only", selectors=CLASSIC_WRITE_ONLY)

    [finding] = check_cloudtrail_logging_gaps(aws)

    assert finding.cis_control == "4.1"
    assert ("trail 'writes-only' doesn't record all read and write "
            "management events") in finding.issue


def test_advanced_selector_for_all_management_events_passes(aws):
    create_trail(aws, selectors=ADVANCED_ALL)

    assert check_cloudtrail_logging_gaps(aws) == []


def test_advanced_selector_with_read_only_field_fails_4_1(aws):
    create_trail(aws, "reads-only", selectors=ADVANCED_READ_ONLY)

    [finding] = check_cloudtrail_logging_gaps(aws)

    assert finding.cis_control == "4.1"
    assert "trail 'reads-only' doesn't record all" in finding.issue


def test_compliant_trail_without_validation_fails_only_4_2(aws):
    arn = create_trail(aws, "no-validation", validation=False)

    [finding] = check_cloudtrail_logging_gaps(aws)

    assert finding.cis_control == "4.2"
    assert finding.resource_id == arn
    assert finding.region == "us-east-1"
    assert finding.severity is Severity.LOW
    assert finding.attack_technique == "T1070"
    assert finding.remediation == "Enable log file validation on this trail."
    assert "'no-validation'" in finding.issue


def test_second_weak_trail_only_fails_4_2(aws):
    """One trail covers 4.1 for the whole account; the other is still
    checked for validation on its own."""
    create_trail(aws, "main-trail")
    second_arn = create_trail(aws, "extra-trail", multi_region=False, validation=False)

    [finding] = check_cloudtrail_logging_gaps(aws)

    assert finding.cis_control == "4.2"
    assert finding.resource_id == second_arn


def test_issue_lists_every_trail_and_reason(aws):
    """Several trails, none qualifying: each one's shortfalls are named."""
    create_trail(aws, "trail-x", multi_region=False)
    create_trail(aws, "trail-y", logging=False, selectors=CLASSIC_WRITE_ONLY)

    [finding] = check_cloudtrail_logging_gaps(aws)

    assert "trail 'trail-x' is single-region" in finding.issue
    assert ("trail 'trail-y' is not logging and doesn't record all read and "
            "write management events") in finding.issue


# --- Event selector formats, directly ---------------------------------------

@pytest.mark.parametrize(
    "selectors, expected",
    [
        (CLASSIC_ALL, True),
        (CLASSIC_WRITE_ONLY, False),
        ({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": False}]}, False),
        (ADVANCED_ALL, True),
        (ADVANCED_READ_ONLY, False),
        ({"AdvancedEventSelectors": [{"Name": "data", "FieldSelectors": [
            {"Field": "eventCategory", "Equals": ["Data"]}]}]}, False),
        ({"EventSelectors": [], "AdvancedEventSelectors": []}, False),
    ],
)
def test_records_all_management_events(selectors, expected):
    assert records_all_management_events(selectors) is expected


# --- Stubber: pagination, fail closed, deleted trail ------------------------

class _SessionWithStubbedCloudTrail:
    """Returns one stubbed CloudTrail client for every region; STS stays on moto."""

    def __init__(self, aws, cloudtrail):
        self._aws, self._cloudtrail = aws, cloudtrail

    def client(self, service_name, region_name=None):
        if service_name == "cloudtrail":
            return self._cloudtrail
        return self._aws.client(service_name)


def _listed(name: str) -> dict:
    return {"Name": name, "HomeRegion": "us-east-1",
            "TrailARN": f"arn:aws:cloudtrail:us-east-1:{MOTO_ACCOUNT_ID}:trail/{name}"}


def _add_trail_responses(stub, name: str, *, multi_region: bool) -> None:
    """Queue GetTrail, GetTrailStatus and GetEventSelectors for one trail."""
    stub.add_response("get_trail", {"Trail": {
        "Name": name, "IsMultiRegionTrail": multi_region,
        "LogFileValidationEnabled": True}})
    stub.add_response("get_trail_status", {"IsLogging": True})
    stub.add_response("get_event_selectors", CLASSIC_ALL)


def test_reads_every_page_of_trails(aws):
    """The only compliant trail is on page 2. If page 2 were skipped, a 4.1
    finding would appear."""
    cloudtrail = aws.client("cloudtrail")
    stub = Stubber(cloudtrail)
    stub.add_response("list_trails", {"Trails": [_listed("page1-trail")], "NextToken": "p2"})
    stub.add_response("list_trails", {"Trails": [_listed("page2-trail")]}, {"NextToken": "p2"})
    _add_trail_responses(stub, "page1-trail", multi_region=False)
    _add_trail_responses(stub, "page2-trail", multi_region=True)

    with stub:
        assert check_cloudtrail_logging_gaps(_SessionWithStubbedCloudTrail(aws, cloudtrail)) == []
    stub.assert_no_pending_responses()


def test_access_denied_on_trail_status_is_raised(aws):
    cloudtrail = aws.client("cloudtrail")
    stub = Stubber(cloudtrail)
    stub.add_response("list_trails", {"Trails": [_listed("main-trail")]})
    stub.add_response("get_trail", {"Trail": {
        "Name": "main-trail", "IsMultiRegionTrail": True, "LogFileValidationEnabled": True}})
    stub.add_client_error("get_trail_status", service_error_code="AccessDeniedException",
                          http_status_code=403)

    with stub, pytest.raises(cloudtrail.exceptions.ClientError) as error:
        check_cloudtrail_logging_gaps(_SessionWithStubbedCloudTrail(aws, cloudtrail))

    assert error.value.response["Error"]["Code"] == "AccessDeniedException"


def test_trail_deleted_mid_scan_is_skipped(aws):
    """TrailNotFoundException is the one expected error: the trail was deleted
    after ListTrails. It can't provide coverage, so 4.1 still fails."""
    cloudtrail = aws.client("cloudtrail")
    stub = Stubber(cloudtrail)
    stub.add_response("list_trails", {"Trails": [_listed("gone-trail")]})
    stub.add_client_error("get_trail", service_error_code="TrailNotFoundException",
                          http_status_code=404)

    with stub:
        [finding] = check_cloudtrail_logging_gaps(_SessionWithStubbedCloudTrail(aws, cloudtrail))

    assert finding.cis_control == "4.1"
    assert "No CloudTrail trails exist" in finding.issue
