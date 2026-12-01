"""Check: EBS encryption by default is off in a region.

CIS AWS Foundations Benchmark v7.1.0, control 6.1.1.

EBS volumes are the disks attached to EC2 instances. "Encryption by default"
is a per-region account setting: when it's on, every NEW volume (and snapshot
copy) in that region is encrypted automatically, so nobody can forget to tick
the box. It doesn't change volumes that already exist.

Because it's per region, every enabled region must have it on. A region left
off is where an unencrypted volume can quietly appear.
"""

from __future__ import annotations

import boto3

from checks import regions
from checks.finding import Finding, Severity

CHECK_ID = "ebs_default_encryption_off"
CIS_CONTROL = "6.1.1"
REMEDIATION = (
    "Enable 'Always encrypt new EBS volumes' in this region "
    "(EC2 → Account attributes → Data protection and security)."
)


def check_ebs_default_encryption_off(session: boto3.Session) -> list[Finding]:
    """Return one Finding per enabled region where EBS default encryption is off.

    Read-only calls: STS GetCallerIdentity, EC2 DescribeRegions, and EC2
    GetEbsEncryptionByDefault in every enabled region. If any region's call
    fails, the error is raised: a region we couldn't read is not "compliant".
    """
    account_id = session.client("sts").get_caller_identity()["Account"]

    findings: list[Finding] = []
    for region in regions.enabled_regions(session):
        ec2 = session.client("ec2", region_name=region)
        # Read the key directly (no .get default): if AWS ever left it out,
        # this raises instead of guessing "on" or "off".
        if ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
            continue

        findings.append(
            Finding(
                check_id=CHECK_ID,
                # Not a real AWS ARN: this account setting has no ARN. The
                # ARN-style ID names the account and region it applies to and
                # keeps resource IDs consistent across checks.
                resource_id=f"arn:aws:ec2:{region}:{account_id}:ebs-encryption-by-default",
                region=region,
                issue=(
                    f"EBS encryption by default is disabled in {region}; new "
                    f"volumes will be created unencrypted."
                ),
                severity=Severity.MEDIUM,
                cis_control=CIS_CONTROL,
                remediation=REMEDIATION,
                attack_technique=None,  # no ATT&CK technique fits cleanly
            )
        )
    return findings
