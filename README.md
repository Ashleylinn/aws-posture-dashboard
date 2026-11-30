# AWS Security Posture Dashboard

A read-only scanner that checks an AWS account for common security
misconfigurations and shows the results in a Streamlit dashboard. Each finding
is mapped to a CIS AWS Foundations Benchmark control and, where one fits
cleanly, a MITRE ATT&CK technique.

> **Status:** scaffold only. The dashboard shows demo data; no checks are
> implemented yet.

## Problem

<!-- TODO: What problem does this solve? Why do cloud misconfigurations
matter (breach examples, how often they happen)? Who would use this? -->

## Architecture

<!-- TODO: Add a diagram once checks exist. -->

```
AWS account ──(read-only "scanner" profile, SecurityAudit policy)──► checks/*
                                                                     │
                                                            list[Finding]
                                                                     ▼
                                                           app.py (Streamlit)
```

- **`checks/finding.py`**: the shared `Finding` format (check ID, resource
  ID, region, issue, severity, CIS control, optional ATT&CK technique,
  remediation).
- **`checks/session.py`**: builds every boto3 session from the read-only
  `scanner` profile.
- **`app.py`**: the dashboard: severity filter, counts, findings table,
  grouping by check.

**Benchmark version:** all CIS control numbers refer to the
**CIS Amazon Web Services Foundations Benchmark v7.1.0**. Control numbers
change between versions.

## Testing Method

<!-- TODO: Describe the moto-based tests for each check. -->

Tests use [moto](https://github.com/getmoto/moto) to fake AWS in memory, so
they never touch a real account. `tests/conftest.py` also replaces credentials
with dummy values and points boto3 away from `~/.aws`, as a safety net.

Where moto can't reproduce a situation, tests use botocore's `Stubber`,
which replays scripted API responses. It also runs entirely offline. It's used
for:

- **Pagination** (`iam_user_no_mfa`): moto returns every IAM user on one
  page, so Stubber provides two pages to prove later pages are scanned.
- **Permission errors** (`AccessDenied`): checks must raise them, not treat
  them as "nothing found".
- **Root access keys** (`iam_root_access_key`): moto always reports
  `AccountAccessKeysPresent = 0` and can't create root access keys, so the
  "keys present" case uses Stubber. **This control is verified by tests only:
  root access keys are never created in the live account to demonstrate it.**

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/pytest
```

Run the dashboard:

```bash
.venv/bin/streamlit run app.py
```

## Findings

<!-- TODO: For each check: what it detects, why it matters, CIS control,
ATT&CK technique (if any), and an example finding. -->

| Check ID | What it detects | Severity | CIS control | ATT&CK |
|----------|-----------------|----------|-------------|--------|
| `iam_user_no_mfa` | IAM users with a console password but no MFA device | High | 2.10 | T1078.004 |
| `iam_weak_password_policy` | Minimum password length below 14 | Low | 2.8 | T1110 |
| `iam_weak_password_policy` | Password reuse prevention below 24, or off | Low | 2.9 | T1110.004 |
| `iam_admin_policy` | Attached managed policies allowing `Action: "*"` on `Resource: "*"` | High | 2.14 | — |
| `iam_root_access_key` | Root user has access keys | Critical | 2.4 | T1078.004 |

## Limitations

<!-- TODO: Expand as checks are added. -->

- Read-only: the scanner reports issues but never fixes them.
- Covers only the checks listed above, not the full CIS benchmark.
- moto emulates AWS behavior and may differ from real AWS in edge cases.
- ATT&CK mappings are only given where one fits cleanly; some
  misconfigurations intentionally have none.
- Local use only: `.streamlit/config.toml` binds the dashboard to
  `localhost`, so other devices on the network can't reach it. Findings
  describe weaknesses in a real account, so they shouldn't be exposed. The
  dashboard has no login, so it isn't designed to be hosted.
- `iam_admin_policy` checks managed policies only. **Inline policies**
  (embedded directly in a user, group or role) aren't scanned.
- `iam_admin_policy` doesn't evaluate **`NotAction` / `NotResource`**
  statements. For example, `"NotAction": "iam:*"` with `"Resource": "*"`
  allows almost everything but isn't flagged. It also matches only an exact
  `"*"`, so broad wildcards like `"s3:*"` or `"*:*"` aren't flagged, and it
  doesn't account for conditions or permissions boundaries that may narrow an
  admin statement.
