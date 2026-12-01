"""Shared pytest fixtures.

Goal: tests must never reach real AWS or read real credentials.

Two layers, both applied to EVERY test automatically:
1. moto is always on, so every AWS call from any test is answered in memory
   and never leaves the machine, even if the code under test is buggy.
2. Credentials are fake and config paths point at an empty temp folder, so
   boto3 can't find your real ~/.aws.

Why moto is always on: an earlier version only turned moto on for tests
that asked for it. A deliberately broken version of get_session (used to
check that the tests catch bugs) then sent one real STS request using the
dummy credentials, which AWS rejected. Turning moto on for every test makes
that impossible.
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
    - moto starts after the environment is set and stops when the test ends,
      so each test begins with a fresh, empty fake account.
    """
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", TEST_REGION)
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)

    with mock_aws():
        yield


@pytest.fixture
def aws(isolated_aws_env):
    """A boto3 Session connected to moto's fake AWS.

    Check tests should use this:

        def test_something(aws):
            s3 = aws.client("s3")
            ...  # set up fake resources, then run the check on `aws`

    moto itself is already running (isolated_aws_env starts it for every
    test). This fixture just provides a ready-made session.
    """
    return boto3.Session(region_name=TEST_REGION)


@pytest.fixture
def scanner_profile(isolated_aws_env, tmp_path):
    """Create a fake `scanner` profile in the temp config files.

    isolated_aws_env already pointed boto3 at tmp_path/no-config and
    tmp_path/no-credentials (which don't exist yet). Writing them here lets
    get_session() find a `scanner` profile, while still never touching your
    real ~/.aws. The keys are moto's dummy "testing" values.
    """
    (tmp_path / "no-config").write_text(
        f"[profile scanner]\nregion = {TEST_REGION}\n"
    )
    (tmp_path / "no-credentials").write_text(
        "[scanner]\n"
        "aws_access_key_id = testing\n"
        "aws_secret_access_key = testing\n"
    )


@pytest.fixture
def two_regions(monkeypatch):
    """Make regional checks scan only us-east-1 and eu-west-1.

    moto has about 38 regions, and scanning them all in every test is slow.
    Checks look up regions through checks.regions.enabled_regions, so
    replacing that one function limits every regional check at once. Tests
    that need the real region lookup simply don't use this fixture.
    """
    from checks import regions

    monkeypatch.setattr(
        regions, "enabled_regions", lambda session: ["us-east-1", "eu-west-1"]
    )
