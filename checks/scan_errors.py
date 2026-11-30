"""Turn scan errors into the full error text plus a hint that matches the cause.

The hint is chosen by the error's TYPE (and AWS error code), never by
guessing. A wrong hint is worse than none: an earlier version told the user
"credentials are invalid or expired" when the real problem was a missing
Python package. Errors that don't match a known cause get a neutral hint.
"""

from __future__ import annotations

from botocore.exceptions import (
    ClientError,
    LoginInsufficientPermissions,
    LoginRefreshRequired,
    LoginTokenLoadError,
    MissingDependencyException,
    NoCredentialsError,
)

# The profile you sign in with via `aws login`. The scanner never uses it
# directly: `scanner` assumes scanner-role using it as its source_profile.
LOGIN_PROFILE = "admin"

HINT_MISSING_PACKAGE = (
    "A Python package is missing. Check requirements.txt and reinstall with "
    "`.venv/bin/pip install -r requirements.txt`."
)
HINT_LOGIN_AGAIN = (
    f"Your AWS sign-in has expired or is invalid. Run `aws login --profile "
    f"{LOGIN_PROFILE}` again, then rerun the scan."
)
HINT_LOGIN_PERMISSIONS = (
    f"The `{LOGIN_PROFILE}` identity isn't allowed to refresh its sign-in "
    "session (it needs signin:CreateOAuth2Token)."
)
HINT_NO_CREDENTIALS = (
    f"No credentials were found for the scanner profile. Check that its "
    f"source_profile is `{LOGIN_PROFILE}` and run `aws login --profile {LOGIN_PROFILE}`."
)
HINT_ACCESS_DENIED = (
    "AWS denied the request. Check that scanner-role's trust policy allows "
    f"the `{LOGIN_PROFILE}` identity to assume it, and that the SecurityAudit "
    "policy is attached to scanner-role."
)
HINT_UNKNOWN = "This error doesn't match a known cause. Read the full error above."

# AWS error codes that mean "the credentials are expired or not valid".
_EXPIRED_OR_INVALID_CODES = {
    "ExpiredToken",
    "ExpiredTokenException",
    "InvalidClientTokenId",
    "UnrecognizedClientException",
}
_ACCESS_DENIED_CODES = {"AccessDenied", "AccessDeniedException"}


def hint_for(error: BaseException) -> str:
    """Pick the hint for this error. Order matters: most specific first."""
    if isinstance(error, MissingDependencyException):
        return HINT_MISSING_PACKAGE
    # LoginInsufficientPermissions is a kind of LoginError, so check it
    # before the broader login cases below.
    if isinstance(error, LoginInsufficientPermissions):
        return HINT_LOGIN_PERMISSIONS
    if isinstance(error, (LoginRefreshRequired, LoginTokenLoadError)):
        return HINT_LOGIN_AGAIN
    if isinstance(error, NoCredentialsError):
        return HINT_NO_CREDENTIALS
    if isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code", "")
        if code in _EXPIRED_OR_INVALID_CODES:
            return HINT_LOGIN_AGAIN
        if code in _ACCESS_DENIED_CODES:
            return HINT_ACCESS_DENIED
    # Anything else, including other LoginError types: don't guess.
    return HINT_UNKNOWN


def format_error(error: BaseException) -> str:
    """The complete error text, including what caused it.

    botocore often wraps one error in another (`raise X from Y`). The outer
    message alone can hide the real cause, so the whole chain is included,
    and nothing is shortened.
    """
    lines = [f"{type(error).__name__}: {error}"]
    cause = error.__cause__
    while cause is not None:
        lines.append(f"Caused by {type(cause).__name__}: {cause}")
        cause = cause.__cause__
    return "\n".join(lines)
