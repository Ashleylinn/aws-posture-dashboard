"""Tests for the shared Finding format and the moto test setup."""

import dataclasses

import pytest

from checks import Finding, Severity


def make_finding(**overrides) -> Finding:
    """Build a valid Finding; pass keyword arguments to change single fields."""
    fields = {
        "check_id": "example_check",
        "resource_id": "arn:aws:s3:::example-bucket",
        "region": "us-east-1",
        "issue": "Example issue",
        "severity": Severity.HIGH,
        "cis_control": "2.1.1",
        "remediation": "Example remediation",
    }
    fields.update(overrides)
    return Finding(**fields)


# --- Valid findings -------------------------------------------------------

def test_attack_technique_defaults_to_none():
    assert make_finding().attack_technique is None


@pytest.mark.parametrize("technique", ["T1530", "T1078.004"])
def test_accepts_valid_attack_technique(technique):
    assert make_finding(attack_technique=technique).attack_technique == technique


def test_global_region_is_allowed():
    assert make_finding(region="global").region == "global"


def test_to_dict_uses_severity_label():
    row = make_finding().to_dict()
    assert row["severity"] == "High"
    assert row["check_id"] == "example_check"
    assert row["attack_technique"] is None


def test_finding_is_read_only():
    finding = make_finding()
    with pytest.raises(dataclasses.FrozenInstanceError):
        finding.severity = Severity.LOW


# --- Invalid findings are rejected ----------------------------------------

@pytest.mark.parametrize("technique", ["1530", "T153", "t1530", "T1078.4", ""])
def test_rejects_malformed_attack_technique(technique):
    with pytest.raises(ValueError):
        make_finding(attack_technique=technique)


@pytest.mark.parametrize("check_id", ["S3PublicBucket", "s3-public", "", "1_check"])
def test_rejects_non_snake_case_check_id(check_id):
    with pytest.raises(ValueError):
        make_finding(check_id=check_id)


@pytest.mark.parametrize("cis_control", ["", "CIS 2.1", "2.", "a.b"])
def test_rejects_malformed_cis_control(cis_control):
    with pytest.raises(ValueError):
        make_finding(cis_control=cis_control)


@pytest.mark.parametrize("field", ["resource_id", "region", "issue", "remediation"])
def test_rejects_empty_text_fields(field):
    with pytest.raises(ValueError):
        make_finding(**{field: "   "})


def test_rejects_severity_as_plain_string():
    with pytest.raises(TypeError):
        make_finding(severity="High")


# --- Severity ordering ----------------------------------------------------

def test_severity_rank_puts_critical_first():
    findings = [
        make_finding(severity=Severity.LOW),
        make_finding(severity=Severity.CRITICAL),
        make_finding(severity=Severity.INFO),
        make_finding(severity=Severity.HIGH),
        make_finding(severity=Severity.MEDIUM),
    ]
    ordered = [f.severity for f in sorted(findings, key=lambda f: f.severity.rank)]
    assert ordered == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]


# --- Test-environment safety ----------------------------------------------

def test_moto_fixture_uses_fake_account(aws):
    """The `aws` fixture must talk to moto, never a real account.

    moto always reports its fixed fake account ID, 123456789012.
    """
    identity = aws.client("sts").get_caller_identity()
    assert identity["Account"] == "123456789012"
