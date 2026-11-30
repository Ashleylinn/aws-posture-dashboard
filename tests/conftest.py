"""Shared pytest fixtures.

Goal: tests must never reach real AWS or read real credentials. moto fakes
AWS in memory, and the fixture below makes sure boto3 can't find your real
config even if a test forgets to turn moto on.
"""

import boto3
import pytest
from moto import mock_aws

TEST_REGION = "us-east-1"


@pytest.fixture(autouse=True)
def isolated_aws_env(monkeypatch, tmp_path):
    """Runs before every test (autouse) and is undone after it (monkeypatch).

    - Fake credentials: these "testing" strings are moto's standard dummy
      values. They aren't real keys and can't authenticate anywhere.
    - Credential/config file paths point into an empty temp folder, so boto3
      can't read your real ~/.aws files.
    - AWS_PROFILE is removed so the `scanner` profile is never picked up.
    - A fixed region keeps tests independent of your local config.
    """
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", TEST_REGION)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def aws(isolated_aws_env):
    """Start moto's fake AWS and hand the test a boto3 Session that uses it.

    Check tests should use this:

        def test_something(aws):
            s3 = aws.client("s3")
            ...  # set up fake resources, then run the check on `aws`

    Depending on `isolated_aws_env` guarantees the fake environment is in
    place before moto starts.
    """
    with mock_aws():
        yield boto3.Session(region_name=TEST_REGION)
