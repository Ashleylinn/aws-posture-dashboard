"""Streamlit dashboard for the AWS security posture scanner.

PLACEHOLDER: shows hardcoded demo findings and makes no AWS calls. Once real
checks exist, `load_findings()` will run them with `checks.session.get_session()`.

Run with:  streamlit run app.py
"""

import pandas as pd
import streamlit as st

from checks import CIS_BENCHMARK_VERSION, Finding, Severity


def load_findings() -> list[Finding]:
    """Return demo findings so the UI can be built before any check exists.

    The resources are made up. The CIS control numbers are real
    CIS AWS Foundations Benchmark v7.1.0 controls for each issue.
    """
    return [
        Finding(
            check_id="demo_s3_public_bucket",
            resource_id="arn:aws:s3:::demo-public-bucket",
            region="us-east-1",
            issue="Bucket does not have Block Public Access enabled.",
            severity=Severity.HIGH,
            cis_control="3.1.4",
            remediation="Enable all four S3 Block Public Access settings on the bucket.",
            attack_technique="T1530",  # Data from Cloud Storage
        ),
        Finding(
            check_id="demo_root_access_key",
            resource_id="arn:aws:iam::123456789012:root",
            region="global",
            issue="Root user has an active access key.",
            severity=Severity.CRITICAL,
            cis_control="2.4",
            remediation="Delete the root user's access keys; use IAM roles instead.",
            attack_technique="T1078.004",  # Valid Accounts: Cloud Accounts
        ),
        Finding(
            check_id="demo_ebs_unencrypted",
            resource_id="vol-0demo1234567890",
            region="us-west-2",
            issue="EBS volume is not encrypted.",
            severity=Severity.MEDIUM,
            cis_control="6.1.1",
            remediation="Enable EBS encryption by default and migrate to an encrypted copy.",
            attack_technique=None,  # no clean ATT&CK mapping
        ),
    ]


def findings_table(findings: list[Finding]) -> pd.DataFrame:
    """Turn findings into a table sorted Critical-first."""
    ordered = sorted(findings, key=lambda f: f.severity.rank)
    table = pd.DataFrame([f.to_dict() for f in ordered])
    # Show "—" instead of an empty cell when no ATT&CK technique applies.
    table["attack_technique"] = table["attack_technique"].fillna("—")
    return table


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

st.set_page_config(page_title="AWS Posture Dashboard", layout="wide")
st.title("AWS Security Posture Dashboard")
st.caption(f"Controls reference: {CIS_BENCHMARK_VERSION}")
st.warning("Demo data only. No AWS account has been scanned.")

findings = load_findings()

# Sidebar filter: which severities to show. The options list Critical first
# because Severity's members are declared in that order.
selected = st.sidebar.multiselect(
    "Severity",
    options=list(Severity),
    default=list(Severity),
    format_func=lambda s: s.value,
)
visible = [f for f in findings if f.severity in selected]

# One count per severity level, Critical on the left.
columns = st.columns(len(Severity))
for column, severity in zip(columns, Severity):
    count = sum(1 for f in visible if f.severity is severity)
    column.metric(severity.value, count)

if not visible:
    st.info("No findings match the current filter.")
else:
    tab_all, tab_by_check = st.tabs(["All findings", "By check"])

    with tab_all:
        st.dataframe(findings_table(visible), hide_index=True, width="stretch")

    with tab_by_check:
        # Group findings by the check that produced them.
        for check_id in sorted({f.check_id for f in visible}):
            group = [f for f in visible if f.check_id == check_id]
            with st.expander(f"{check_id} ({len(group)})"):
                st.dataframe(findings_table(group), hide_index=True, width="stretch")
