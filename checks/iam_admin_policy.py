"""Check: attached managed IAM policies that grant full administrator access.

CIS AWS Foundations Benchmark v7.1.0, control 2.14.

A policy grants full admin when one of its statements has
"Effect": "Allow", "Action": "*" and "Resource": "*". Anyone with that
policy can do anything in the account, including granting themselves more
access or deleting audit logs. Least privilege means giving each identity
only the actions it needs.

Only an exact "*" counts. "s3:*" or "iam:*" is broad but limited to one
service, so it doesn't fall under this control.

Out of scope (see README Limitations): inline policies and statements that
use NotAction or NotResource.
"""

from __future__ import annotations

import boto3

from checks.finding import Finding, Severity

CHECK_ID = "iam_admin_policy"
CIS_CONTROL = "2.14"
REMEDIATION = (
    "Detach this policy and replace it with least-privilege permissions "
    "scoped to the tasks required."
)


def check_iam_admin_policy(session: boto3.Session) -> list[Finding]:
    """Return one Finding per attached managed policy that grants full admin.

    Read-only IAM calls only: ListPolicies, GetPolicy, GetPolicyVersion,
    ListEntitiesForPolicy.
    """
    iam = session.client("iam")
    findings: list[Finding] = []

    # Scope="All" covers both customer-managed policies and AWS-managed ones
    # (such as AdministratorAccess). OnlyAttached=True skips unused policies,
    # since an unattached policy grants nothing to anyone.
    pages = iam.get_paginator("list_policies").paginate(Scope="All", OnlyAttached=True)
    for page in pages:
        for policy in page["Policies"]:
            document = _default_version_document(iam, policy["Arn"])
            if not grants_full_admin(document):
                continue

            attached_to = _describe_attachments(iam, policy["Arn"])
            findings.append(
                Finding(
                    check_id=CHECK_ID,
                    resource_id=policy["Arn"],
                    region="global",  # IAM is a global service
                    issue=(
                        f"Policy '{policy['PolicyName']}' grants full administrator "
                        f"access (Action '*' on Resource '*') and is attached to "
                        f"{attached_to}."
                    ),
                    severity=Severity.HIGH,
                    cis_control=CIS_CONTROL,
                    remediation=REMEDIATION,
                    # None on purpose: an over-permissive policy is a weakness
                    # an attacker could use, not an ATT&CK technique itself.
                    attack_technique=None,
                )
            )

    return findings


def grants_full_admin(document: dict) -> bool:
    """True if any statement allows Action "*" on Resource "*".

    IAM lets each of these be written two ways, and we must handle both:
    - "Statement" can be one object or a list of objects.
    - "Action" and "Resource" can be one string or a list of strings.
    `_as_list` turns every "one thing" into a one-item list, so the logic
    below only has to handle lists.
    """
    for statement in _as_list(document.get("Statement", [])):
        if statement.get("Effect") != "Allow":
            continue
        # A statement using NotAction or NotResource has no "Action" or
        # "Resource" key, so these come back empty and the statement isn't
        # flagged (a documented limitation).
        actions = _as_list(statement.get("Action", []))
        resources = _as_list(statement.get("Resource", []))
        if "*" in actions and "*" in resources:
            return True
    return False


def _as_list(value) -> list:
    """Wrap a single value in a list; leave lists unchanged."""
    return value if isinstance(value, list) else [value]


def _default_version_document(iam, policy_arn: str) -> dict:
    """Return the policy document of the policy's default (active) version.

    A managed policy keeps up to five versions, but only the default one is
    in effect. Older versions grant nothing, so we ignore them.

    botocore already decodes the document from URL-encoded JSON into a dict.
    """
    version_id = iam.get_policy(PolicyArn=policy_arn)["Policy"]["DefaultVersionId"]
    version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=version_id)
    return version["PolicyVersion"]["Document"]


def _describe_attachments(iam, policy_arn: str) -> str:
    """Name everything the policy is attached to, e.g. "groups: admins; roles: ci".

    Paginated, because a widely used policy can be attached to many entities.
    """
    names = {"users": [], "groups": [], "roles": []}
    pages = iam.get_paginator("list_entities_for_policy").paginate(PolicyArn=policy_arn)
    for page in pages:
        names["users"] += [u["UserName"] for u in page["PolicyUsers"]]
        names["groups"] += [g["GroupName"] for g in page["PolicyGroups"]]
        names["roles"] += [r["RoleName"] for r in page["PolicyRoles"]]

    parts = [
        f"{kind}: {', '.join(sorted(entity_names))}"
        for kind, entity_names in names.items()
        if entity_names
    ]
    return "; ".join(parts)
