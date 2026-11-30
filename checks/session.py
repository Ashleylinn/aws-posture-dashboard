"""The single place where the scanner gets its AWS session.

Every check receives a session from here, so they all use the read-only
`scanner` profile (AWS-managed SecurityAudit policy). boto3 looks up the
profile's credentials itself; this code never opens files in ~/.aws.
"""

from __future__ import annotations

import boto3

SCANNER_PROFILE = "scanner"


def get_session(region: str | None = None) -> boto3.Session:
    """Return a boto3 session for the read-only `scanner` profile.

    `region` is optional. When it's None, boto3 uses the region configured
    for the profile.
    """
    return boto3.Session(profile_name=SCANNER_PROFILE, region_name=region)
