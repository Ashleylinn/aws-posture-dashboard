"""Tests for the ec2_sg_open_admin_ports check (CIS v7.1.0 6.3 and 6.4).

moto gives every region a default VPC with a default security group that has
no internet-facing inbound rules, so a fresh account should pass.

Scanning all of moto's regions takes about a second, so most tests limit the
scan to two regions with the `two_regions` fixture. The first test runs the
real region lookup across every region.
"""

import pytest
from botocore.stub import Stubber

from checks import Severity
from checks import ec2_sg_open_admin_ports as module
from checks.ec2_sg_open_admin_ports import (
    check_ec2_sg_open_admin_ports,
    rule_reaches_admin_port,
)

MOTO_ACCOUNT_ID = "123456789012"

# Written out in full (not imported from the check) so a typo or a swapped
# remediation in the check makes these tests fail.
IPV4_REMEDIATION = (
    "Remove the 0.0.0.0/0 rule for admin ports. Restrict to known IP ranges, "
    "or use AWS Systems Manager Session Manager instead of open SSH/RDP."
)
IPV6_REMEDIATION = (
    "Remove the ::/0 rule for admin ports. Restrict to known IP ranges, "
    "or use AWS Systems Manager Session Manager instead of open SSH/RDP."
)
ANY_IPV4 = {"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
ANY_IPV6 = {"Ipv6Ranges": [{"CidrIpv6": "::/0"}]}


# --- Helpers ----------------------------------------------------------------

@pytest.fixture
def two_regions(monkeypatch):
    """Scan only us-east-1 and eu-west-1, for speed."""
    monkeypatch.setattr(
        module, "_enabled_regions", lambda session: ["us-east-1", "eu-west-1"]
    )


def rule(protocol: str, from_port: int | None, to_port: int | None, **ranges) -> dict:
    """One inbound rule. Ports are left out for protocol -1."""
    permission = {"IpProtocol": protocol, **ranges}
    if from_port is not None:
        permission["FromPort"] = from_port
        permission["ToPort"] = to_port
    return permission


def create_group(aws, *rules: dict, region: str = "us-east-1",
                 name: str = "test-sg") -> str:
    """Create a security group in the region's default VPC, with these rules."""
    ec2 = aws.client("ec2", region_name=region)
    vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    group_id = ec2.create_security_group(
        GroupName=name, Description="test", VpcId=vpc_id
    )["GroupId"]
    if rules:
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=list(rules))
    return group_id


# --- The required scenarios -------------------------------------------------

def test_fresh_account_with_default_groups_passes(aws):
    """Runs the real region lookup across every moto region."""
    assert check_ec2_sg_open_admin_ports(aws) == []


def test_ssh_open_to_ipv4_is_one_finding_for_6_3(aws, two_regions):
    group_id = create_group(aws, rule("tcp", 22, 22, **ANY_IPV4), name="open-ssh")

    [finding] = check_ec2_sg_open_admin_ports(aws)

    assert finding.check_id == "ec2_sg_open_admin_ports"
    assert finding.cis_control == "6.3"
    assert finding.resource_id == (
        f"arn:aws:ec2:us-east-1:{MOTO_ACCOUNT_ID}:security-group/{group_id}"
    )
    assert finding.region == "us-east-1"
    assert finding.severity is Severity.HIGH
    assert finding.attack_technique == "T1133"
    assert finding.remediation == IPV4_REMEDIATION
    assert "::/0" not in finding.remediation
    assert "'open-ssh'" in finding.issue
    assert "VPC vpc-" in finding.issue
    assert "0.0.0.0/0" in finding.issue
    assert "tcp 22" in finding.issue


def test_rdp_open_to_ipv6_is_one_finding_for_6_4(aws, two_regions):
    create_group(aws, rule("tcp", 3389, 3389, **ANY_IPV6))

    [finding] = check_ec2_sg_open_admin_ports(aws)

    assert finding.cis_control == "6.4"
    assert finding.remediation == IPV6_REMEDIATION
    assert "0.0.0.0/0" not in finding.remediation
    assert "::/0" in finding.issue
    assert "tcp 3389" in finding.issue


def test_ipv4_and_ipv6_open_on_one_group_is_two_findings(aws, two_regions):
    create_group(aws, rule("tcp", 22, 22, **ANY_IPV4, **ANY_IPV6))

    findings = check_ec2_sg_open_admin_ports(aws)

    assert sorted(f.cis_control for f in findings) == ["6.3", "6.4"]
    assert len({f.resource_id for f in findings}) == 1  # same group
    # Each finding carries the remediation for its own control.
    remediation_by_control = {f.cis_control: f.remediation for f in findings}
    assert remediation_by_control == {"6.3": IPV4_REMEDIATION, "6.4": IPV6_REMEDIATION}


def test_full_port_range_includes_ssh(aws, two_regions):
    create_group(aws, rule("tcp", 0, 65535, **ANY_IPV4))

    [finding] = check_ec2_sg_open_admin_ports(aws)

    assert "tcp 0-65535" in finding.issue


def test_all_traffic_protocol_is_flagged(aws, two_regions):
    create_group(aws, rule("-1", None, None, **ANY_IPV4))

    [finding] = check_ec2_sg_open_admin_ports(aws)

    assert "all traffic" in finding.issue


def test_udp_on_admin_port_is_flagged(aws, two_regions):
    create_group(aws, rule("udp", 22, 22, **ANY_IPV4))

    [finding] = check_ec2_sg_open_admin_ports(aws)

    assert "udp 22" in finding.issue


def test_private_source_range_passes(aws, two_regions):
    create_group(aws, rule("tcp", 22, 22, IpRanges=[{"CidrIp": "10.0.0.0/16"}]))

    assert check_ec2_sg_open_admin_ports(aws) == []


def test_non_admin_port_open_to_internet_passes(aws, two_regions):
    create_group(aws, rule("tcp", 443, 443, **ANY_IPV4))

    assert check_ec2_sg_open_admin_ports(aws) == []


@pytest.mark.parametrize(
    "from_port, to_port, flagged",
    [
        (20, 21, False),      # stops just below 22
        (23, 3388, False),    # between 22 and 3389, touching neither
        (3389, 3389, True),   # exactly RDP
    ],
)
def test_port_range_boundaries(aws, two_regions, from_port, to_port, flagged):
    create_group(aws, rule("tcp", from_port, to_port, **ANY_IPV4))

    assert len(check_ec2_sg_open_admin_ports(aws)) == (1 if flagged else 0)


def test_icmp_from_internet_passes(aws, two_regions):
    create_group(aws, rule("icmp", -1, -1, **ANY_IPV4))

    assert check_ec2_sg_open_admin_ports(aws) == []


def test_finding_uses_the_group_region(aws, two_regions):
    group_id = create_group(aws, rule("tcp", 22, 22, **ANY_IPV4), region="eu-west-1")

    [finding] = check_ec2_sg_open_admin_ports(aws)

    assert finding.region == "eu-west-1"
    assert finding.resource_id.startswith("arn:aws:ec2:eu-west-1:")
    assert finding.resource_id.endswith(group_id)


# --- Protocol names vs numbers ----------------------------------------------
# moto turns "6" into "tcp" when it stores a rule, so the number forms are
# tested on the rule logic directly.

@pytest.mark.parametrize(
    "protocol, counts",
    [("tcp", True), ("6", True), ("udp", True), ("17", True), ("-1", True),
     ("icmp", False), ("1", False), ("icmpv6", False), ("58", False)],
)
def test_protocol_names_and_numbers(protocol, counts):
    assert rule_reaches_admin_port(
        {"IpProtocol": protocol, "FromPort": 22, "ToPort": 22}
    ) is counts


# --- Pagination and fail-closed (botocore Stubber) --------------------------

class _SessionWithStubbedEc2:
    """Returns one stubbed EC2 client for every region; STS stays on moto."""

    def __init__(self, aws, ec2):
        self._aws, self._ec2 = aws, ec2
        self.region_name = "us-east-1"

    def client(self, service_name, region_name=None):
        if service_name == "ec2":
            return self._ec2
        return self._aws.client(service_name)


def _group(group_id: str, *rules: dict) -> dict:
    return {"GroupId": group_id, "GroupName": group_id, "VpcId": "vpc-1",
            "IpPermissions": list(rules)}


def test_reads_every_page_of_security_groups(aws):
    ec2 = aws.client("ec2")
    stub = Stubber(ec2)
    stub.add_response("describe_regions", {"Regions": [{"RegionName": "us-east-1"}]})
    stub.add_response("describe_security_groups",
                      {"SecurityGroups": [_group("sg-page1")], "NextToken": "page2"})
    stub.add_response("describe_security_groups",
                      {"SecurityGroups": [_group("sg-page2", rule("tcp", 22, 22, **ANY_IPV4))]},
                      {"NextToken": "page2"})

    with stub:
        [finding] = check_ec2_sg_open_admin_ports(_SessionWithStubbedEc2(aws, ec2))

    assert finding.resource_id.endswith("sg-page2")  # only on page 2
    stub.assert_no_pending_responses()


def test_access_denied_in_any_region_is_raised(aws):
    """Region 1 is clean, region 2 can't be read -> raise, don't report clean."""
    ec2 = aws.client("ec2")
    stub = Stubber(ec2)
    stub.add_response("describe_regions", {"Regions": [
        {"RegionName": "us-east-1"}, {"RegionName": "eu-west-1"}]})
    stub.add_response("describe_security_groups", {"SecurityGroups": []})
    stub.add_client_error("describe_security_groups",
                          service_error_code="UnauthorizedOperation",
                          http_status_code=403)

    with stub, pytest.raises(ec2.exceptions.ClientError) as error:
        check_ec2_sg_open_admin_ports(_SessionWithStubbedEc2(aws, ec2))

    assert error.value.response["Error"]["Code"] == "UnauthorizedOperation"
