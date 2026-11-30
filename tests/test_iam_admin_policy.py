"""Tests for the iam_admin_policy check (CIS v7.1.0 2.14).

Each test creates a customer-managed policy in moto, optionally attaches it,
and checks whether it's flagged. moto also loads AWS-managed policies such as
AdministratorAccess, but they start unattached, so OnlyAttached=True filters
them out and they don't affect these tests.
"""

import json

from checks import Severity
from checks.iam_admin_policy import check_iam_admin_policy

ADMIN_STATEMENT = {"Effect": "Allow", "Action": "*", "Resource": "*"}


# --- Helpers ----------------------------------------------------------------

def create_policy(aws, name: str, statement) -> str:
    """Create a managed policy and return its ARN.

    `statement` is used exactly as given, so tests can pass one object or a
    list to cover both shapes IAM allows.
    """
    document = {"Version": "2012-10-17", "Statement": statement}
    response = aws.client("iam").create_policy(
        PolicyName=name, PolicyDocument=json.dumps(document)
    )
    return response["Policy"]["Arn"]


def attach_to_new_group(aws, policy_arn: str, group_name: str = "admins") -> None:
    iam = aws.client("iam")
    iam.create_group(GroupName=group_name)  # empty: no users in it
    iam.attach_group_policy(GroupName=group_name, PolicyArn=policy_arn)


# --- The eight required scenarios -------------------------------------------

def test_admin_policy_attached_to_empty_group_is_flagged(aws):
    arn = create_policy(aws, "full-admin", [ADMIN_STATEMENT])
    attach_to_new_group(aws, arn, "admins")

    findings = check_iam_admin_policy(aws)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.check_id == "iam_admin_policy"
    assert finding.resource_id == arn
    assert finding.region == "global"
    assert finding.severity is Severity.HIGH
    assert finding.cis_control == "2.14"
    assert finding.attack_technique is None
    assert finding.remediation == (
        "Detach this policy and replace it with least-privilege permissions "
        "scoped to the tasks required."
    )
    assert "groups: admins" in finding.issue


def test_unattached_admin_policy_is_not_flagged(aws):
    create_policy(aws, "full-admin", [ADMIN_STATEMENT])

    assert check_iam_admin_policy(aws) == []


def test_service_wildcard_is_not_full_admin(aws):
    arn = create_policy(aws, "s3-admin", [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}])
    attach_to_new_group(aws, arn)

    assert check_iam_admin_policy(aws) == []


def test_deny_all_is_not_flagged(aws):
    arn = create_policy(aws, "deny-all", [{"Effect": "Deny", "Action": "*", "Resource": "*"}])
    attach_to_new_group(aws, arn)

    assert check_iam_admin_policy(aws) == []


def test_all_actions_on_one_resource_is_not_flagged(aws):
    arn = create_policy(
        aws,
        "bucket-admin",
        [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::example-bucket"}],
    )
    attach_to_new_group(aws, arn)

    assert check_iam_admin_policy(aws) == []


def test_action_as_list_containing_star_is_flagged(aws):
    arn = create_policy(
        aws,
        "admin-list-action",
        [{"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": "*"}],
    )
    attach_to_new_group(aws, arn)

    assert [f.resource_id for f in check_iam_admin_policy(aws)] == [arn]


def test_statement_as_single_object_is_flagged(aws):
    arn = create_policy(aws, "admin-single-statement", ADMIN_STATEMENT)  # not a list
    attach_to_new_group(aws, arn)

    assert [f.resource_id for f in check_iam_admin_policy(aws)] == [arn]


def test_only_default_version_counts(aws):
    """Version 1 is admin, but version 2 (restricted) is the default."""
    iam = aws.client("iam")
    arn = create_policy(aws, "was-admin", [ADMIN_STATEMENT])
    restricted = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
    }
    iam.create_policy_version(
        PolicyArn=arn, PolicyDocument=json.dumps(restricted), SetAsDefault=True
    )
    attach_to_new_group(aws, arn)

    # Sanity check: the admin version 1 still exists, it just isn't active.
    assert len(iam.list_policy_versions(PolicyArn=arn)["Versions"]) == 2
    assert check_iam_admin_policy(aws) == []


# --- Extra: the issue text names every kind of attachment ---------------------

def test_issue_names_attached_users_groups_and_roles(aws):
    iam = aws.client("iam")
    arn = create_policy(aws, "full-admin", [ADMIN_STATEMENT])
    attach_to_new_group(aws, arn, "admins")
    iam.create_user(UserName="alice")
    iam.attach_user_policy(UserName="alice", PolicyArn=arn)
    iam.create_role(RoleName="deployer", AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }))
    iam.attach_role_policy(RoleName="deployer", PolicyArn=arn)

    [finding] = check_iam_admin_policy(aws)

    assert "users: alice; groups: admins; roles: deployer" in finding.issue
