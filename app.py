"""Streamlit dashboard for the AWS security posture scanner.

Two modes, chosen in the sidebar:
- Demo data (default): made-up findings, no AWS calls.
- Scan AWS: runs every registered check with the read-only `scanner`
  profile, but only when you click "Run scan", never on page load.

Run with:  streamlit run app.py
"""

from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from checks import CIS_BENCHMARK_VERSION, Finding, Severity
from checks.runner import CheckResult, CheckStatus, ScanResult, run_all_checks
from checks.scan_errors import format_error, hint_for
from checks.session import ScannerProfileMissing, get_session

DEMO_MODE = "Demo data"
SCAN_MODE = "Scan AWS (scanner profile)"

# Colored labels using Streamlit's built-in :color[text] markdown.
STATUS_LABELS = {
    CheckStatus.PASS: ":green[Pass]",
    CheckStatus.FINDINGS: ":orange[Findings]",
    CheckStatus.ERROR: ":red[Error]",
}


# ---------------------------------------------------------------------------
# Data sources
# ---------------------------------------------------------------------------

def demo_scan() -> ScanResult:
    """Made-up results so the dashboard can be explored without AWS.

    Resources are fake; CIS numbers are real v7.1.0 controls. Includes one
    Pass and one Error example so every status can be seen.
    """
    demo_findings = [
        Finding(
            check_id="demo_root_access_key",
            resource_id="arn:aws:iam::000000000000:root",
            region="global",
            issue="Root user has an active access key.",
            severity=Severity.CRITICAL,
            cis_control="2.4",
            remediation="Delete the root user's access keys; use IAM roles instead.",
            attack_technique="T1078.004",  # Valid Accounts: Cloud Accounts
        ),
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
    results = [
        CheckResult(f.check_id, (f.cis_control,), CheckStatus.FINDINGS, [f])
        for f in demo_findings
    ]
    results.append(CheckResult("demo_passing_check", (), CheckStatus.PASS))
    results.append(
        CheckResult(
            "demo_failed_check",
            (),
            CheckStatus.ERROR,
            error="ClientError: AccessDenied (demo example of how a failed check is shown)",
            hint="Demo only. A real error shows a hint chosen by the error's type.",
        )
    )
    return ScanResult(
        account_id="demo",
        scanned_at=datetime.now(timezone.utc),
        results=results,
    )


def run_scan() -> None:
    """Run a real scan and store the outcome in session state.

    Session state keeps results across Streamlit reruns (every click reruns
    the whole script), so the scan only happens when this is called.
    """
    # Clear the previous outcome first, so a failed scan can never leave an
    # older scan (possibly of a different account) on screen.
    st.session_state.pop("scan", None)
    st.session_state.pop("scan_error", None)

    try:
        session = get_session()  # raises if the profile is missing; no fallback
        with st.spinner("Scanning..."):
            st.session_state["scan"] = run_all_checks(session)
    except ScannerProfileMissing as error:
        st.session_state["scan_error"] = (
            "The `scanner` profile isn't set up.",
            str(error),
            None,  # the message already contains the setup steps
        )
    except Exception as error:  # noqa: BLE001 -- shown to the user below
        # Reaching here means the account couldn't even be identified
        # (individual check errors are handled inside run_all_checks).
        st.session_state["scan_error"] = (
            "The scan failed before any check could run.",
            format_error(error),  # complete text, including the cause
            hint_for(error),      # chosen by error type, not guessed
        )


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------

def findings_table(findings: list[Finding]) -> pd.DataFrame:
    """Turn findings into a table sorted Critical-first."""
    ordered = sorted(findings, key=lambda f: f.severity.rank)
    table = pd.DataFrame([f.to_dict() for f in ordered])
    # Show "—" instead of an empty cell when no ATT&CK technique applies.
    table["attack_technique"] = table["attack_technique"].fillna("—")
    return table


def render_scan(scan: ScanResult, is_demo: bool) -> None:
    # --- Which account and when: always at the top --------------------------
    if is_demo:
        st.warning("Demo data only. No AWS account has been scanned.")
    else:
        scanned = scan.scanned_at.strftime("%Y-%m-%d %H:%M:%S UTC")
        st.info(f"**Account:** `{scan.account_id}`  ·  **Scanned:** {scanned}")

    # --- Failed checks: red and impossible to miss --------------------------
    if scan.errored:
        names = ", ".join(r.check_id for r in scan.errored)
        st.error(
            f"**Scan incomplete:** {len(scan.errored)} of {len(scan.results)} checks "
            f"failed to run ({names}). Their results are unknown, not passing. "
            "See the By check tab for details."
        )

    # --- Severity filter and counts ------------------------------------------
    selected = st.sidebar.multiselect(
        "Severity",
        options=list(Severity),
        default=list(Severity),
        format_func=lambda s: s.value,
    )
    visible = [f for f in scan.findings if f.severity in selected]

    columns = st.columns(len(Severity))
    for column, severity in zip(columns, Severity):
        count = sum(1 for f in visible if f.severity is severity)
        column.metric(severity.value, count)

    tab_all, tab_by_check = st.tabs(["All findings", "By check"])

    with tab_all:
        if visible:
            st.dataframe(findings_table(visible), hide_index=True, width="stretch")
        else:
            st.info("No findings match the current filter.")

    with tab_by_check:
        for result in scan.results:
            controls = ", ".join(result.cis_controls) or "—"
            label = f"{STATUS_LABELS[result.status]}  {result.check_id}  ·  CIS {controls}"
            # Errored checks open automatically so the message is visible.
            with st.expander(label, expanded=result.status is CheckStatus.ERROR):
                if result.status is CheckStatus.ERROR:
                    st.error("This check did not complete, so its result is unknown.")
                    st.code(result.error, language=None, wrap_lines=True)
                    if result.hint:
                        st.info(f"**Hint:** {result.hint}")
                elif result.status is CheckStatus.PASS:
                    st.success("Ran successfully with no findings.")
                else:
                    shown = [f for f in result.findings if f.severity in selected]
                    if shown:
                        st.dataframe(findings_table(shown), hide_index=True, width="stretch")
                    else:
                        st.caption("Findings are hidden by the severity filter.")


# ---------------------------------------------------------------------------
# Page layout
# ---------------------------------------------------------------------------

st.set_page_config(page_title="AWS Posture Dashboard", layout="wide")
st.title("AWS Security Posture Dashboard")
st.caption(f"Controls reference: {CIS_BENCHMARK_VERSION}")

mode = st.sidebar.radio("Data source", [DEMO_MODE, SCAN_MODE], index=0)

if mode == DEMO_MODE:
    render_scan(demo_scan(), is_demo=True)
else:
    # st.button returns True only on the rerun caused by clicking it, so a
    # scan never starts just from loading or refreshing the page.
    if st.sidebar.button("Run scan", type="primary"):
        run_scan()

    if "scan_error" in st.session_state:
        title, details, hint = st.session_state["scan_error"]
        st.error(title)
        # wrap_lines: long errors wrap instead of running off the screen.
        st.code(details, language=None, wrap_lines=True)
        if hint:
            st.info(f"**Hint:** {hint}")
    elif "scan" in st.session_state:
        render_scan(st.session_state["scan"], is_demo=False)
    else:
        st.info(
            "Nothing has been scanned yet. Click **Run scan** in the sidebar to "
            "scan the account behind the `scanner` profile."
        )
