# AWS Security Posture Dashboard

A read-only scanner that checks an AWS account for common security
misconfigurations and shows the results in a Streamlit dashboard. Each finding
is mapped to a CIS AWS Foundations Benchmark control and, where one fits
cleanly, a MITRE ATT&CK technique.

> **Status:** four IAM checks are implemented. The dashboard shows demo data
> by default and scans a real account only when you choose "Scan AWS" and
> click "Run scan".

## Problem

<!-- TODO: What problem does this solve? Why do cloud misconfigurations
matter (breach examples, how often they happen)? Who would use this? -->

## Architecture

<!-- TODO: Add a diagram once checks exist. -->

```
AWS account ──(read-only "scanner" profile, SecurityAudit policy)
     │
     ▼
checks/session.py   get_session(): scanner profile only, no fallback
     │
     ▼
checks/runner.py    run_all_checks(): runs each registered check
     │                PASS / FINDINGS / ERROR per check
     ▼
checks/<check>.py   each returns list[Finding]
     │
     ▼
app.py (Streamlit)  account + scan time, status per check, findings table
```

- **`checks/finding.py`**: the shared `Finding` format (check ID, resource
  ID, region, issue, severity, CIS control, optional ATT&CK technique,
  remediation).
- **`checks/session.py`**: builds every boto3 session from the read-only
  `scanner` profile. If the profile is missing, it raises with setup
  instructions and never falls back to other credentials.
- **`checks/runner.py`**: runs every registered check. A check that crashes
  is recorded as **ERROR** with its message, never as PASS, and the
  remaining checks still run.
- **`app.py`**: the dashboard. Demo mode is the default. Scan mode runs only
  on "Run scan", shows the account ID and scan time at the top, lists each
  check's status with its CIS controls, and shows errors in red.

**Benchmark version:** all CIS control numbers refer to the
**CIS Amazon Web Services Foundations Benchmark v7.1.0**. Control numbers
change between versions.

## AWS setup

The scanner uses **no long-term access keys**. You sign in with `aws login`,
which issues short-lived credentials that refresh automatically. The scanner
then assumes a separate read-only role.

```
aws login ──► admin profile (short-lived) ──assumes──► scanner-role (SecurityAudit) ──► scan
```

1. **Sign in** with AWS CLI 2.32.0 or newer (the version that introduced `aws login`):

   ```bash
   aws login --profile admin
   ```

2. **Create `scanner-role`** in IAM. Attach the AWS-managed policy
   **SecurityAudit** and nothing else. Its trust policy must allow your admin
   identity to assume it, for example:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Principal": { "AWS": "arn:aws:iam::111122223333:root" },
       "Action": "sts:AssumeRole"
     }]
   }
   ```

   `111122223333` is a placeholder; use your own account ID. The `:root`
   principal means "IAM identities in this account that are also allowed
   `sts:AssumeRole`". You can narrow it to the ARN of your admin identity.

3. **Add the `scanner` profile** to your AWS config file. It assumes
   `scanner-role` using `admin` as its source:

   ```ini
   [profile scanner]
   role_arn = arn:aws:iam::111122223333:role/scanner-role
   source_profile = admin
   region = us-east-1
   ```

4. **Verify.** The ARN in the output should contain `assumed-role/scanner-role`:

   ```bash
   aws sts get-caller-identity --profile scanner
   ```

5. **Python dependencies:** `aws login` credentials need `botocore[crt]`
   and `awscrt>=0.30.0` (both in `requirements.txt`). Without them, boto3
   raises `MissingDependencyException`.

**Why this design:** no long-lived secret exists that could leak. The
scanner's permissions (read-only SecurityAudit) are separate from your admin
sign-in, and every scan shows up in CloudTrail as `scanner-role`, so scanner
activity is easy to tell apart from your own.

If a scan fails, the dashboard shows the full error and a hint chosen by the
error type. For example, an expired sign-in says to run
`aws login --profile admin` again, and a missing package points to
`requirements.txt`.

## Testing Method

<!-- TODO: Describe the moto-based tests for each check. -->

Tests use [moto](https://github.com/getmoto/moto) to fake AWS in memory.
`tests/conftest.py` turns moto on for **every** test and also replaces
credentials with dummy values and points boto3 away from `~/.aws`. A
dedicated test confirms that even a test with no fixtures gets moto's fake
account.

Layers tested:

- **Checks**: one test file per check, covering compliant and non-compliant
  resources.
- **Runner** (`test_runner.py`): all four checks run against moto, and a
  check forced to crash is recorded as ERROR while the others still run.
- **Session** (`test_session.py`): a missing `scanner` profile raises a clear
  setup message, even when other credentials are present in the environment.
- **Dashboard** (`test_app.py`): Streamlit's `AppTest` runs `app.py`
  without a browser. It checks that demo mode is the default, that switching
  to scan mode doesn't start a scan, the missing-profile message, and a full
  scan against moto.

Tests are also checked by **mutation testing**: each key rule (pagination,
default policy version, boundaries, fail closed, no credential fallback, no
scan on load) was deliberately broken to confirm a test fails.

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
