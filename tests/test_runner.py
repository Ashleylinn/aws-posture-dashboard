"""Tests for checks/runner.py: running every check and recording its status."""

from datetime import timezone

from checks.runner import (
    REGISTERED_CHECKS,
    CheckStatus,
    RegisteredCheck,
    run_all_checks,
)
from checks.scan_errors import HINT_UNKNOWN


def statuses(scan) -> dict[str, CheckStatus]:
    return {result.check_id: result.status for result in scan.results}


def test_registry_contains_every_check_once():
    ids = [check.check_id for check in REGISTERED_CHECKS]
    assert sorted(ids) == [
        "cloudtrail_logging_gaps",
        "ebs_default_encryption_off",
        "ec2_sg_open_admin_ports",
        "iam_admin_policy",
        "iam_root_access_key",
        "iam_user_no_mfa",
        "iam_weak_password_policy",
        "s3_block_public_access_off",
    ]


def test_all_checks_run_against_moto(aws, two_regions):
    """moto's default account: no users, no password policy, no admin policy
    attached, no root keys, no buckets, only default security groups, EBS
    default encryption off, and no CloudTrail trails. The password policy,
    EBS and CloudTrail checks should fail. Regional checks scan two regions (the two_regions fixture)."""
    scan = run_all_checks(aws)

    assert scan.account_id == "123456789012"
    assert scan.scanned_at.tzinfo == timezone.utc
    assert statuses(scan) == {
        "iam_root_access_key": CheckStatus.PASS,
        "iam_user_no_mfa": CheckStatus.PASS,
        "iam_weak_password_policy": CheckStatus.FINDINGS,
        "iam_admin_policy": CheckStatus.PASS,
        "s3_block_public_access_off": CheckStatus.PASS,
        "ec2_sg_open_admin_ports": CheckStatus.PASS,
        "ebs_default_encryption_off": CheckStatus.FINDINGS,
        "cloudtrail_logging_gaps": CheckStatus.FINDINGS,
    }
    # No password policy fails both 2.8 and 2.9; no trail fails 4.1 (and 4.2
    # has no trail to flag); EBS fails 6.1.1 once per region.
    assert sorted(f.cis_control for f in scan.findings) == [
        "2.8", "2.9", "4.1", "6.1.1", "6.1.1",
    ]
    assert scan.errored == []


def test_cis_controls_are_attached_to_each_result(aws):
    controls = {r.check_id: r.cis_controls for r in run_all_checks(aws).results}

    assert controls["iam_weak_password_policy"] == ("2.8", "2.9")
    assert controls["iam_root_access_key"] == ("2.4",)
    assert controls["ec2_sg_open_admin_ports"] == ("6.3", "6.4")
    assert controls["ebs_default_encryption_off"] == ("6.1.1",)
    assert controls["cloudtrail_logging_gaps"] == ("4.1", "4.2")


def test_crashing_check_is_error_and_others_still_run(aws):
    """The broken check is first, so if it stopped the scan, nothing after
    it would run."""

    def broken_check(session):
        raise RuntimeError("simulated failure")

    checks = (
        RegisteredCheck("broken_check", ("9.9",), broken_check),
        *REGISTERED_CHECKS,
    )

    scan = run_all_checks(aws, checks=checks)

    broken = scan.results[0]
    assert broken.status is CheckStatus.ERROR
    assert broken.status is not CheckStatus.PASS  # the key fail-closed rule
    assert broken.error == "RuntimeError: simulated failure"
    assert broken.hint == HINT_UNKNOWN  # unknown cause: no guessed hint
    assert broken.findings == []
    assert scan.errored == [broken]

    # Every other check still ran and got a real status.
    assert len(scan.results) == len(REGISTERED_CHECKS) + 1
    assert statuses(scan)["iam_weak_password_policy"] is CheckStatus.FINDINGS
    assert statuses(scan)["iam_root_access_key"] is CheckStatus.PASS
