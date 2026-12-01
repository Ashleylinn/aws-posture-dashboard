"""Which AWS regions to scan.

Shared by every check for a regional service (EC2 security groups, EBS
default encryption, ...), so they all scan the same set of regions.
"""

from __future__ import annotations

import boto3

# Region used only to ask EC2 "which regions are enabled?" when the session
# has no default region. Any region can answer. This picks an API endpoint;
# it has nothing to do with credentials.
FALLBACK_REGION = "us-east-1"


def enabled_regions(session: boto3.Session) -> list[str]:
    """Regions enabled for this account.

    DescribeRegions without AllRegions=True returns only enabled regions.
    Opt-in regions the account hasn't turned on are skipped: nothing can run
    there, and calls to them would fail.

    Errors are raised, never swallowed: without the region list a check
    can't know what it would be skipping.
    """
    ec2 = session.client("ec2", region_name=session.region_name or FALLBACK_REGION)
    return [region["RegionName"] for region in ec2.describe_regions()["Regions"]]
