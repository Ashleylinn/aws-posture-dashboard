"""The single place where the scanner gets its AWS session.

Every check receives a session from here, so they all use the read-only
`scanner` profile (AWS-managed SecurityAudit policy). boto3 looks up the
profile's credentials itself; this code never opens files in ~/.aws.
"""

from __future__ import annotations

import boto3
from botocore.exceptions import ProfileNotFound

SCANNER_PROFILE = "scanner"

SETUP_INSTRUCTIONS = f"""\
AWS profile '{SCANNER_PROFILE}' was not found, so no scan was run.

The scanner only uses this profile and never falls back to your default
credentials. To set it up:

1. In the AWS console, create an IAM user or role for scanning and attach the
   AWS-managed policy SecurityAudit (read-only). Attach nothing else.
2. Create the local profile with one of:
     aws configure --profile {SCANNER_PROFILE}        (access keys)
     aws configure sso --profile {SCANNER_PROFILE}    (IAM Identity Center)
3. Confirm it works:
     aws sts get-caller-identity --profile {SCANNER_PROFILE}
"""


class ScannerProfileMissing(RuntimeError):
    """The `scanner` profile isn't configured on this machine."""


def get_session(region: str | None = None) -> boto3.Session:
    """Return a boto3 session for the read-only `scanner` profile.

    `region` is optional. When it's None, boto3 uses the region configured
    for the profile.

    Raises ScannerProfileMissing (with setup instructions) when the profile
    doesn't exist. Naming the profile explicitly means boto3 never silently
    uses other credentials, such as a default profile or environment variables.
    """
    try:
        return boto3.Session(profile_name=SCANNER_PROFILE, region_name=region)
    except ProfileNotFound as error:
        # `from error` keeps the original boto3 error attached for debugging.
        raise ScannerProfileMissing(SETUP_INSTRUCTIONS) from error
