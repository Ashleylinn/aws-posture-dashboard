"""The shared Finding format that every security check returns.

Keeping one format means the dashboard, the tests, and any future export
(CSV, JSON) only have to understand a single shape of data.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from enum import Enum

# Control numbers are renumbered between CIS benchmark releases, so we pin the
# version every `cis_control` value refers to. Keep in sync with CLAUDE.md
# and README.md.
CIS_BENCHMARK_VERSION = "CIS Amazon Web Services Foundations Benchmark v7.1.0"

# A MITRE ATT&CK technique ID: "T" + 4 digits, optionally a sub-technique
# ".###". Examples: "T1530", "T1078.004".
_ATTACK_ID_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")

# A CIS control number such as "1.4" or "2.1.1".
_CIS_CONTROL_PATTERN = re.compile(r"^\d+(\.\d+)*$")

# A snake_case check identifier such as "s3_public_bucket".
_CHECK_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")


class Severity(Enum):
    """How serious a finding is.

    Members are listed from most to least severe. `rank` relies on that
    order, so keep it when adding or moving members.
    """

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    @property
    def rank(self) -> int:
        """Sort key: 0 for CRITICAL, rising as severity drops.

        Use it like `sorted(findings, key=lambda f: f.severity.rank)` to list
        Critical findings first.
        """
        return list(Severity).index(self)


@dataclass(frozen=True)
class Finding:
    """One security issue found on one AWS resource.

    `frozen=True` makes a Finding read-only after creation, so nothing
    downstream (like the dashboard) can quietly change what a check reported.
    """

    check_id: str          # which check produced this, e.g. "s3_public_bucket"
    resource_id: str       # ARN or resource name, e.g. "arn:aws:s3:::my-bucket"
    region: str            # e.g. "us-east-1", or "global" for IAM and similar
    issue: str             # plain-language description of the problem
    severity: Severity
    cis_control: str       # control number in CIS_BENCHMARK_VERSION, e.g. "2.1.1"
    remediation: str       # how to fix it
    # Optional: some misconfigurations don't map cleanly to an ATT&CK
    # technique, and a forced mapping would be misleading. Fields with
    # defaults must come last in a dataclass, which is why this is at the end.
    attack_technique: str | None = None

    def __post_init__(self) -> None:
        """Reject malformed findings when they're created, not later in the UI."""
        if not _CHECK_ID_PATTERN.match(self.check_id):
            raise ValueError(f"check_id must be snake_case, got {self.check_id!r}")

        for name in ("resource_id", "region", "issue", "remediation"):
            if not getattr(self, name).strip():
                raise ValueError(f"{name} must not be empty")

        if not isinstance(self.severity, Severity):
            raise TypeError(f"severity must be a Severity, got {self.severity!r}")

        if not _CIS_CONTROL_PATTERN.match(self.cis_control):
            raise ValueError(
                f"cis_control must look like '2.1.1', got {self.cis_control!r}"
            )

        # Only validate the ATT&CK format when a value is actually given.
        if self.attack_technique is not None and not _ATTACK_ID_PATTERN.match(
            self.attack_technique
        ):
            raise ValueError(
                "attack_technique must look like 'T1530' or 'T1078.004', "
                f"got {self.attack_technique!r}"
            )

    def to_dict(self) -> dict:
        """Flatten to plain values, one row for a table in the dashboard."""
        row = asdict(self)
        row["severity"] = self.severity.value  # "High" instead of Severity.HIGH
        return row
