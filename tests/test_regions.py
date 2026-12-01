"""Tests for checks/regions.py, the region list shared by regional checks."""

import boto3

from checks.regions import FALLBACK_REGION, enabled_regions


def test_returns_every_region_ec2_reports(aws):
    expected = [r["RegionName"] for r in aws.client("ec2").describe_regions()["Regions"]]

    assert enabled_regions(aws) == expected
    assert {"us-east-1", "eu-west-1"} <= set(enabled_regions(aws))


def test_session_without_a_region_uses_the_fallback(monkeypatch):
    """A scanner profile with no default region must still work, instead of
    failing with NoRegionError."""
    monkeypatch.delenv("AWS_DEFAULT_REGION")
    session = boto3.Session()
    assert session.region_name is None

    assert "us-east-1" in enabled_regions(session)
    assert FALLBACK_REGION == "us-east-1"
