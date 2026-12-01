"""Check: security groups open to the whole internet on admin ports.

CIS AWS Foundations Benchmark v7.1.0:
- 6.3: no security group allows ingress from 0.0.0.0/0 (any IPv4 address)
       to remote administration ports.
- 6.4: the same for ::/0 (any IPv6 address).

A security group is a firewall attached to EC2 instances and other network
interfaces. An inbound rule open to 0.0.0.0/0 or ::/0 on SSH (22) or RDP
(3389) lets anyone on the internet try to log in, which invites brute-force
attacks and exploitation of login-service bugs.

Security groups are regional, so every enabled region is scanned. A group is
flagged whether or not it's attached to anything: CIS flags it either way,
because an unused open group is one attachment away from being exposed.
"""

from __future__ import annotations

import boto3

from checks.finding import Finding, Severity

CHECK_ID = "ec2_sg_open_admin_ports"
IPV4_CIS_CONTROL = "6.3"
IPV6_CIS_CONTROL = "6.4"
ATTACK_TECHNIQUE = "T1133"  # External Remote Services
# Each control gets its own remediation naming only the CIDR it's about, so a
# 6.4 (IPv6) finding doesn't tell you to remove an IPv4 rule that isn't there.
IPV4_REMEDIATION = (
    "Remove the 0.0.0.0/0 rule for admin ports. Restrict to known IP ranges, "
    "or use AWS Systems Manager Session Manager instead of open SSH/RDP."
)
IPV6_REMEDIATION = (
    "Remove the ::/0 rule for admin ports. Restrict to known IP ranges, "
    "or use AWS Systems Manager Session Manager instead of open SSH/RDP."
)

# Remote administration ports. Add to this tuple to extend the check.
ADMIN_PORTS = (
    22,    # SSH
    3389,  # RDP
)

# AWS may report a protocol by name or by IP protocol number. Only these
# count; anything else (ICMP "icmp"/"1", ICMPv6 "icmpv6"/"58", ...) has no
# ports and can't reach SSH or RDP.
_PROTOCOLS_THAT_COUNT = {
    "tcp": "tcp", "6": "tcp",
    "udp": "udp", "17": "udp",
    "-1": "all traffic",  # every protocol, every port
}

# One entry per CIS control: (control, where the ranges are, the CIDR key
# inside each range, the "anywhere" CIDR, the remediation).
_CONTROLS = (
    (IPV4_CIS_CONTROL, "IpRanges", "CidrIp", "0.0.0.0/0", IPV4_REMEDIATION),
    (IPV6_CIS_CONTROL, "Ipv6Ranges", "CidrIpv6", "::/0", IPV6_REMEDIATION),
)

# Region used only to ask EC2 "which regions are enabled?". Any region can
# answer. This picks an API endpoint; it has nothing to do with credentials.
_FALLBACK_REGION = "us-east-1"


def check_ec2_sg_open_admin_ports(session: boto3.Session) -> list[Finding]:
    """Return one Finding per security group per failed control (6.3, 6.4).

    Read-only calls: STS GetCallerIdentity, EC2 DescribeRegions, and EC2
    DescribeSecurityGroups in every enabled region. If any region's call
    fails, the error is raised: a region we couldn't read is not "clean".
    """
    account_id = session.client("sts").get_caller_identity()["Account"]

    findings: list[Finding] = []
    for region in _enabled_regions(session):
        ec2 = session.client("ec2", region_name=region)
        for page in ec2.get_paginator("describe_security_groups").paginate():
            for group in page["SecurityGroups"]:
                findings.extend(_findings_for_group(group, region, account_id))
    return findings


def _enabled_regions(session: boto3.Session) -> list[str]:
    """Regions enabled for this account.

    DescribeRegions without AllRegions=True returns only enabled regions.
    Opt-in regions the account hasn't turned on are skipped: nothing can run
    there, and calls to them would fail.
    """
    ec2 = session.client("ec2", region_name=session.region_name or _FALLBACK_REGION)
    return [region["RegionName"] for region in ec2.describe_regions()["Regions"]]


def _findings_for_group(group: dict, region: str, account_id: str) -> list[Finding]:
    """Check one group against each control; one Finding per failed control."""
    findings = []
    for control, ranges_key, cidr_key, anywhere, remediation in _CONTROLS:
        open_rules = [
            describe_rule(rule)
            for rule in group["IpPermissions"]
            if rule_reaches_admin_port(rule)
            and any(r.get(cidr_key) == anywhere for r in rule.get(ranges_key, []))
        ]
        if not open_rules:
            continue

        findings.append(
            Finding(
                check_id=CHECK_ID,
                resource_id=(
                    f"arn:aws:ec2:{region}:{account_id}:security-group/"
                    f"{group['GroupId']}"
                ),
                region=region,
                issue=(
                    f"Security group '{group['GroupName']}' "
                    f"(VPC {group.get('VpcId', 'none')}) allows inbound traffic "
                    f"from {anywhere} to admin ports "
                    f"{'/'.join(str(p) for p in ADMIN_PORTS)}: "
                    f"{', '.join(open_rules)}."
                ),
                severity=Severity.HIGH,
                cis_control=control,
                remediation=remediation,
                attack_technique=ATTACK_TECHNIQUE,
            )
        )
    return findings


def rule_reaches_admin_port(rule: dict) -> bool:
    """True if this inbound rule's protocol and port range include an admin port."""
    protocol = _PROTOCOLS_THAT_COUNT.get(str(rule["IpProtocol"]).lower())
    if protocol is None:
        return False  # ICMP and other port-less protocols
    if protocol == "all traffic":
        return True
    # Fail closed: a TCP/UDP rule without ports is treated as all ports.
    from_port = rule.get("FromPort", 0)
    to_port = rule.get("ToPort", 65535)
    return any(from_port <= port <= to_port for port in ADMIN_PORTS)


def describe_rule(rule: dict) -> str:
    """Human-readable protocol and ports, e.g. 'tcp 22' or 'udp 0-65535'."""
    protocol = _PROTOCOLS_THAT_COUNT[str(rule["IpProtocol"]).lower()]
    if protocol == "all traffic":
        return "all traffic (every protocol and port)"
    from_port = rule.get("FromPort", 0)
    to_port = rule.get("ToPort", 65535)
    ports = str(from_port) if from_port == to_port else f"{from_port}-{to_port}"
    return f"{protocol} {ports}"
