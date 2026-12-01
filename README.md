# AWS Security Posture Dashboard

A read-only scanner that checks an AWS account for common security
misconfigurations and shows the results in a Streamlit dashboard. Each finding
is mapped to a CIS AWS Foundations Benchmark control and, where one fits
cleanly, a MITRE ATT&CK technique.

> **Status:** eight checks are implemented (four IAM, one S3, two EC2, one
> CloudTrail). The dashboard shows demo data by default and scans a real
> account only when you choose "Scan AWS" and click "Run scan".

## Highlights

- **8 checks covering 11 CIS v7.1.0 controls** across IAM, S3, EC2, EBS and
  CloudTrail.
- **Tested live against a real account:** planted misconfigurations were
  detected, then cleaned up.
- **3 real fixes in my own account:** the IAM password policy, account-level
  S3 Block Public Access, and EBS default encryption in all 17 enabled
  regions.
- **Simulated an attacker stopping CloudTrail** (ATT&CK T1562.008) and
  detected it.
- **Read-only role with no long-term access keys:** scans run as
  `scanner-role` (SecurityAudit) using short-lived `aws login` credentials.
- **142 automated tests** with moto, plus mutation testing.

![Dashboard after the EBS fix: 0 Medium findings and ebs_default_encryption_off showing Pass](docs/screenshots/12-ebs-after.png)

## Quick start

Requires Python 3 (developed on 3.14).

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Run the tests. They use moto, so nothing contacts AWS:

```bash
.venv/bin/pytest
```

Start the dashboard. It opens in demo mode, on `localhost` only:

```bash
.venv/bin/streamlit run app.py
```

To scan a real account, complete [AWS setup](#aws-setup) first, then choose
"Scan AWS" in the sidebar and click "Run scan".

## Problem

Cloud breaches often come from misconfigurations, such as an open port, a
public bucket or an unmonitored account, rather than from exotic exploits.
Small and personal AWS accounts rarely run commercial cloud security posture
management (CSPM) tools, so these gaps can go unnoticed. This project is a
read-only, explainable scanner that checks an account against the CIS AWS
Foundations Benchmark v7.1.0 and maps each finding to MITRE ATT&CK where a
technique fits. It fails closed: a check that can't read what it needs is
reported as an error, never as a pass.

## Architecture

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

Tests use [moto](https://github.com/getmoto/moto) to fake AWS in memory.
`tests/conftest.py` turns moto on for **every** test and also replaces
credentials with dummy values and points boto3 away from `~/.aws`. A
dedicated test confirms that even a test with no fixtures gets moto's fake
account.

Layers tested:

- **Checks**: one test file per check, covering compliant and non-compliant
  resources.
- **Runner** (`test_runner.py`): all eight checks run against moto, and a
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

To run the tests, see [Quick start](#quick-start).

## Findings

| Check ID | What it detects | Severity | CIS control | ATT&CK |
|----------|-----------------|----------|-------------|--------|
| `iam_user_no_mfa` | IAM users with a console password but no MFA device | High | 2.10 | T1078.004 |
| `iam_weak_password_policy` | Minimum password length below 14 | Low | 2.8 | T1110 |
| `iam_weak_password_policy` | Password reuse prevention below 24, or off | Low | 2.9 | T1110.004 |
| `iam_admin_policy` | Attached managed policies allowing `Action: "*"` on `Resource: "*"` | High | 2.14 | — |
| `iam_root_access_key` | Root user has access keys | Critical | 2.4 | T1078.004 |
| `s3_block_public_access_off` | Buckets where the account and bucket Block Public Access settings combined leave any of the four flags off | High | 3.1.4 | T1530 |
| `ec2_sg_open_admin_ports` | Security groups allowing inbound SSH (22) or RDP (3389) from `0.0.0.0/0`, via TCP, UDP or all traffic, in any enabled region | High | 6.3 | T1133 |
| `ec2_sg_open_admin_ports` | The same, from `::/0` (IPv6) | High | 6.4 | T1133 |
| `ebs_default_encryption_off` | Enabled regions where EBS encryption by default is off | Medium | 6.1.1 | — |
| `cloudtrail_logging_gaps` | No trail that is multi-region, logging, and recording all read and write management events (one account-level finding) | Medium | 4.1 | T1562.008 |
| `cloudtrail_logging_gaps` | Trails without log file validation (one finding per trail) | Low | 4.2 | T1070 |

## Results

The scanner was run four times against a live personal AWS account: once as
a baseline, once after a fix, once with deliberately planted
misconfigurations, and once after removing them.

> These four scans were run with the four IAM checks, **before** the S3, EC2
> and CloudTrail checks were added. The S3, EC2 security group, EBS and
> CloudTrail checks were each tested live separately; see "S3 live test",
> "Security group live test", "EBS live test" and "CloudTrail live test"
> below.

| # | Scan | Critical | High | Low | What it showed |
|---|------|:--------:|:----:|:---:|----------------|
| 1 | **Baseline** | 0 | 1 | 2 | High: `AdministratorAccess` attached (CIS 2.14, accepted risk, see below). Low: no account password policy, failing CIS 2.8 (length) and 2.9 (reuse). |
| 2 | **After fixing the password policy** | 0 | 1 | 0 | Both password policy findings resolved. Only the accepted `AdministratorAccess` finding remains. |
| 3 | **Planted misconfigurations** | 0 | 3 | 0 | Both planted issues detected: IAM user `test-no-mfa` with a console password and no MFA (CIS 2.10), and custom `*:*` policy `test-full-admin` attached to an empty group (CIS 2.14). Plus the accepted finding. |
| 4 | **After cleanup** | 0 | 1 | 0 | Planted resources removed. Back to the accepted `AdministratorAccess` finding only. |

**Check status (after cleanup).** The By check tab for scan 4 showed every
check completed, with no Error status:

| Check | CIS | Status |
|-------|-----|--------|
| `iam_root_access_key` | 2.4 | Pass |
| `iam_user_no_mfa` | 2.10 | Pass |
| `iam_weak_password_policy` | 2.8, 2.9 | Pass |
| `iam_admin_policy` | 2.14 | Findings (the accepted `AdministratorAccess` finding) |

Per-check statuses were recorded for this scan only.

**Accepted risk: `AdministratorAccess` (CIS 2.14).** The account needs one
administrator, so this finding is accepted rather than fixed:

- `alin` is the only identity with admin rights, and it is protected by MFA.
- CLI access uses `aws login`, which issues short-lived credentials. No
  long-term access keys exist.
- The scanner itself never uses admin rights. It runs as the read-only
  `scanner-role` (SecurityAudit only).

**Not planted: root access keys (CIS 2.4).** Creating root access keys to
demonstrate the check would create the exact risk the check exists to catch.
The "keys present" case is verified by automated tests only (see Testing
Method). In the live after-cleanup scan, the check ran and showed Pass.

### S3 live test

This test checks `s3_block_public_access_off` (CIS 3.1.4) against the live
account, including the rule that a bucket is protected if **either** the
account or the bucket enables each Block Public Access flag.

| Step | Action | Result |
|------|--------|--------|
| 1 | Planted bucket `ashley-bpa-test-1130` with bucket-level BPA off | **Flagged High (CIS 3.1.4).** This also showed that account-level BPA was not fully enabled. Otherwise the account setting would have covered the bucket. |
| 2 | Enabled all four **account-level** BPA settings, without changing the bucket | **Finding cleared:** `s3_block_public_access_off` showed **Pass**. The account level alone protected the bucket, confirming the account-OR-bucket logic live. |
| 3 | Deleted the test bucket | Test resources removed. |

The fix in step 2 is the better long-term setup: account-level BPA protects
every bucket, including ones created later.

### Security group live test

This test checks `ec2_sg_open_admin_ports` (CIS 6.3 and 6.4), including the
rule that IPv4 and IPv6 exposure are separate controls with separate
findings.

| Step | Action | Result |
|------|--------|--------|
| 1 | Planted security group `test-open-ssh` in the default VPC (us-east-1), **not attached** to anything, with SSH (22) open to both `0.0.0.0/0` and `::/0` | **2 High findings:** one for CIS 6.3 (IPv4) and one for CIS 6.4 (IPv6), both mapped to ATT&CK T1133 (External Remote Services). The group was flagged even though it was unattached, as CIS requires. |
| 2 | Checked the By check tab | All six checks completed with no Error status, including the scan of every enabled region. |
| 3 | Deleted the group | `ec2_sg_open_admin_ports` returned to **Pass**. |

### EBS live test

This test checks `ebs_default_encryption_off` (CIS 6.1.1), which looks at
the EBS encryption-by-default setting in every enabled region.

| Step | Action | Result |
|------|--------|--------|
| 1 | **Before:** scanned the account as it was | **17 Medium findings (CIS 6.1.1)**, one for each of the account's 17 enabled regions. The setting is off by default in every region, so this is what an untouched account looks like. |
| 2 | **Fix:** enabled EBS encryption by default in all 17 regions with one AWS CLI loop (below), run with the `admin` profile | All 17 regions returned `True`. The scanner couldn't make this change itself: it runs as the read-only `scanner-role`. |
| 3 | **After:** scanned again | **0 Medium findings.** `ebs_default_encryption_off` showed **Pass**. |

The fix, run once with the `admin` profile. It lists the account's enabled
regions, turns the setting on in each one, and prints each region with the
new value:

```bash
for region in $(aws ec2 describe-regions --query "Regions[].RegionName" --output text --profile admin); do
  echo -n "$region: "
  aws ec2 enable-ebs-encryption-by-default --region "$region" --profile admin --query EbsEncryptionByDefault --output text
done
```

The setting only affects **new** volumes. Turning it on doesn't encrypt
volumes that already exist (see Limitations).

### CloudTrail live test

This test checks `cloudtrail_logging_gaps` (CIS 4.1 and 4.2) against the
account's existing trail, `default`, and simulates an attacker turning
logging off (ATT&CK T1562.008, Impair Defenses: Disable or Modify Cloud
Logs).

| Step | Action | Result |
|------|--------|--------|
| 1 | **Baseline:** scanned with the existing trail `default` (home region us-west-2, multi-region, logging, log file validation enabled) | `cloudtrail_logging_gaps` showed **Pass**. The trail's settings were confirmed independently in the CloudTrail console. |
| 2 | **Attacker simulation:** stopped logging on `default` | **Flagged 1 Medium (CIS 4.1).** The issue text named trail `default` as not logging. |
| 3 | Restarted logging on `default` | `cloudtrail_logging_gaps` returned to **Pass**. |

Step 2 is why the check reads the trail's live status (`GetTrailStatus`), not
just its configuration: a stopped trail still looks correct in its settings.

### Screenshots

<details>
<summary>All 14 screenshots</summary>

**1. Baseline**
![Scan 1: baseline](docs/screenshots/01-baseline.png)

**2. After fixing the password policy**
![Scan 2: after fixing the password policy](docs/screenshots/02-after-password-fix.png)

**3. Planted misconfigurations detected**
![Scan 3: planted misconfigurations detected](docs/screenshots/03-planted.png)

**4. Check status after cleanup (By check tab)**
![Scan 4: status of each check in the By check tab](docs/screenshots/05-by-check.png)

**5. S3 test: planted bucket flagged**
![S3 test: planted bucket flagged for CIS 3.1.4](docs/screenshots/06-s3-planted.png)

**6. S3 test: account-level BPA clears the finding**
![S3 test: finding cleared after enabling account-level BPA](docs/screenshots/07-s3-account-fix.png)

**7. Security group test: planted group flagged**
![Security group test: two High findings for CIS 6.3 and 6.4, mapped to T1133](docs/screenshots/08-sg-planted.png)

**8. Security group test: By check tab**
![Security group test: all six checks completed with no errors](docs/screenshots/09-sg-by-check.png)

**9. EBS test: before, one finding per region**
![EBS test: 17 Medium findings for CIS 6.1.1, one per enabled region](docs/screenshots/10-ebs-before.png)

**10. EBS test: before (By check tab)**
![EBS test: ebs_default_encryption_off showing Findings in the By check tab](docs/screenshots/11-ebs-before-by-check.png)

**11. EBS test: after enabling default encryption**
![EBS test: 0 Medium findings and ebs_default_encryption_off showing Pass](docs/screenshots/12-ebs-after.png)

**12. CloudTrail test: trail settings in the CloudTrail console**
![CloudTrail test: trail default in the console, multi-region, logging, with log file validation enabled](docs/screenshots/13-cloudtrail-console.png)

**13. CloudTrail test: logging stopped and flagged**
![CloudTrail test: 1 Medium finding for CIS 4.1 naming trail default as not logging](docs/screenshots/14-cloudtrail-stopped.png)

**14. CloudTrail test: logging restarted**
![CloudTrail test: cloudtrail_logging_gaps back to Pass](docs/screenshots/15-cloudtrail-restored.png)

</details>

## Limitations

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
- `s3_block_public_access_off` checks the Block Public Access settings only.
  It doesn't read bucket policies or ACLs, so a flagged bucket isn't
  necessarily public; it's just missing the safety switch. It also doesn't
  check S3 Access Points, which have their own Block Public Access settings.
- `ec2_sg_open_admin_ports` flags a group whether or not it's attached to
  an instance or network interface. CIS flags it either way, so the finding
  doesn't mean anything is reachable right now.
- `ec2_sg_open_admin_ports` reads only CIDR ranges in a rule. Rules that
  use a **managed prefix list** aren't expanded, so a prefix list containing
  `0.0.0.0/0` isn't flagged.
- **Network ACLs** (CIS 6.2) aren't checked. A group can be open while a
  network ACL still blocks the traffic, or the reverse.
- `ebs_default_encryption_off` checks only the per-region setting, which
  affects **new** volumes. Existing unencrypted volumes aren't checked, and
  turning the setting on doesn't encrypt them.
- `ebs_default_encryption_off` doesn't check **which KMS key** is used for
  default encryption (the AWS-managed key or a customer-managed key).
- `cloudtrail_logging_gaps` and **Event history**: an account with no trail
  still has the last 90 days of management events in CloudTrail Event
  history. That's why a 4.1 finding says "no durable multi-region trail",
  not "no logging at all". Event history can't be kept longer than 90 days.
- `cloudtrail_logging_gaps` checks **management events** only. Data events
  (such as S3 object reads or Lambda invocations) aren't checked.
- `cloudtrail_logging_gaps` doesn't check S3 access logging on the trail's
  bucket (CIS 4.4) or KMS encryption of the logs (CIS 4.5).
- **Seen in the live test, not checked:** the CloudTrail console showed that
  the account's trail `default` doesn't use SSE-KMS encryption (CIS 4.5).
  This scanner doesn't check that, so it isn't a finding here. It's a
  candidate for a future check.
- `cloudtrail_logging_gaps` treats an advanced event selector as complete if
  it matches management events with no `readOnly` field. Other narrowing
  fields, such as excluding an `eventSource`, aren't evaluated. Classic
  selectors' `ExcludeManagementEventSources` isn't evaluated either.
- **Organization trails** aren't handled as a special case. A trail created
  in an AWS Organizations management account may look different, or be
  unreadable, from a member account.
