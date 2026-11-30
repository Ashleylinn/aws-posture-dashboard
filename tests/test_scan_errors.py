"""Tests for checks/scan_errors.py: the right hint for each kind of error."""

import pytest
from botocore.exceptions import (
    ClientError,
    LoginInsufficientPermissions,
    LoginRefreshRequired,
    LoginTokenLoadError,
    MissingDependencyException,
    NoCredentialsError,
)

from checks.scan_errors import (
    HINT_ACCESS_DENIED,
    HINT_LOGIN_AGAIN,
    HINT_LOGIN_PERMISSIONS,
    HINT_MISSING_PACKAGE,
    HINT_NO_CREDENTIALS,
    HINT_UNKNOWN,
    format_error,
    hint_for,
)


def client_error(code: str) -> ClientError:
    """Build the same kind of error boto3 raises when AWS rejects a call."""
    return ClientError({"Error": {"Code": code, "Message": "test"}}, "GetCallerIdentity")


@pytest.mark.parametrize(
    "error, expected_hint",
    [
        # The error that started this: a missing package must not be
        # reported as a credentials problem.
        (MissingDependencyException(msg="botocore[crt] is required"), HINT_MISSING_PACKAGE),
        # Expired or invalid sign-in -> run `aws login` again.
        (LoginRefreshRequired(), HINT_LOGIN_AGAIN),
        (LoginTokenLoadError(error_msg="token file missing"), HINT_LOGIN_AGAIN),
        (client_error("ExpiredToken"), HINT_LOGIN_AGAIN),
        (client_error("ExpiredTokenException"), HINT_LOGIN_AGAIN),
        (client_error("InvalidClientTokenId"), HINT_LOGIN_AGAIN),
        (client_error("UnrecognizedClientException"), HINT_LOGIN_AGAIN),
        # Other specific causes.
        (LoginInsufficientPermissions(), HINT_LOGIN_PERMISSIONS),
        (NoCredentialsError(), HINT_NO_CREDENTIALS),
        (client_error("AccessDenied"), HINT_ACCESS_DENIED),
        # Unknown causes get a neutral hint, never a guess.
        (client_error("Throttling"), HINT_UNKNOWN),
        (RuntimeError("something else"), HINT_UNKNOWN),
    ],
)
def test_hint_matches_error_type(error, expected_hint):
    assert hint_for(error) == expected_hint


def test_login_hint_names_the_login_profile():
    assert "aws login --profile admin" in HINT_LOGIN_AGAIN


def test_format_error_keeps_full_text_and_cause():
    long_message = "x" * 2000  # must not be shortened
    try:
        try:
            raise ValueError(long_message)
        except ValueError as inner:
            raise LoginRefreshRequired() from inner
    except LoginRefreshRequired as outer:
        text = format_error(outer)

    assert text.startswith("LoginRefreshRequired: Your session has expired")
    assert f"Caused by ValueError: {long_message}" in text
