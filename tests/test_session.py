"""Tests for checks/session.py: the scanner must use only the `scanner` profile."""

import boto3
import pytest

from checks.session import ScannerProfileMissing, get_session


def test_missing_profile_gives_clear_setup_message():
    """conftest points boto3 at empty config files, so `scanner` doesn't exist.

    conftest also sets fake credentials in environment variables. Getting an
    error here (instead of a session) shows get_session does not fall back
    to other credentials when the profile is missing.
    """
    with pytest.raises(ScannerProfileMissing) as error:
        get_session()

    message = str(error.value)
    assert "'scanner' was not found" in message
    assert "never falls back" in message
    assert "aws login --profile admin" in message
    assert "source_profile = admin" in message
    assert "SecurityAudit" in message


def test_every_test_runs_under_moto():
    """Safety net for the whole suite: this test asks for no fixtures, yet a
    plain boto3 call must still be answered by moto (its fake account ID),
    not by real AWS."""
    account = boto3.client("sts").get_caller_identity()["Account"]

    assert account == "123456789012"


def test_existing_profile_returns_session_for_that_profile(scanner_profile):
    session = get_session()

    assert session.profile_name == "scanner"
