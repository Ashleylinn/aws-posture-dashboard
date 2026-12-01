# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Project

AWS cloud security posture dashboard. A portfolio project for cybersecurity
internship applications. This is the owner's own work: explain what you write
and why, and keep the code readable over clever.

Stack: Python, boto3, Streamlit, pytest + moto.

## Hard rules

1. **Read-only AWS access only.** The scanner uses the AWS profile named
   `scanner`, which has the AWS-managed `SecurityAudit` policy. All sessions
   are created through `checks/session.py:get_session()`. Do not create a
   session any other way.
2. **Never read, print, or modify anything in `~/.aws`.** Let boto3 resolve
   credentials itself. Don't `cat`, open, or edit those files, and don't
   print environment variables that may hold credentials.
3. **Never hardcode credentials.** The only exception is moto's dummy values
   (`"testing"`) in `tests/conftest.py`, which aren't real credentials.
4. **Don't run any command that creates or changes AWS resources.** No
   `aws ... create/put/delete/update/attach/modify` commands, no Terraform or
   CloudFormation applies. Tests use moto, which never contacts AWS.
   `tests/conftest.py` turns moto on for **every** test, so no test can
   reach AWS even when the code under test is broken. Keep it that way.
   Never write a test that runs without moto.
5. **Checks are built one at a time, only when the owner specs them.** Don't
   add security checks that weren't asked for.
6. **Never commit.** The owner makes all commits.
7. **The dashboard binds to localhost only.** `.streamlit/config.toml` sets
   `server.address = "localhost"` so findings aren't reachable from other
   devices on the network. Don't change it or override it with
   `--server.address`.
8. **Fail closed, at every level.** A check that can't read something raises
   rather than reporting it as safe. The runner records a crashed check as
   ERROR (never PASS) and keeps running the others. The dashboard shows
   errors in red, never hides them, and never falls back to credentials
   other than the `scanner` profile.
9. **Scans run only when the owner clicks "Run scan"**, never on page load.
10. **Probe and exploratory scripts get the same isolation as the tests.**
    Prefer writing an experiment as a pytest test, because `tests/conftest.py`
    isolates every test automatically. A standalone script must, before it
    imports boto3: set dummy credentials (`"testing"`), point
    `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` at paths that don't
    exist, and unset `AWS_PROFILE`. It must make every AWS call inside
    `mock_aws()`. Dummy credentials alone are **not** enough: unless those
    two paths are overridden, botocore still opens and parses `~/.aws/config`
    and `~/.aws/credentials` when it builds a client.

## CIS benchmark version

Findings reference the **CIS Amazon Web Services Foundations Benchmark
v7.1.0**. Control numbers change between benchmark versions, so every
`cis_control` value must come from this version. The version is also stored in
`checks/finding.py` as `CIS_BENCHMARK_VERSION`. If it changes, update it there,
here, and in the README, and re-check every existing control number.

## Conventions

- Each check is a function that takes a `boto3.Session` and returns
  `list[Finding]` (see `checks/finding.py`).
- `check_id` is snake_case and unique per check (e.g. `s3_public_bucket`).
- `region` is the AWS region of the resource, or `"global"` for global
  services such as IAM.
- `attack_technique` is optional. Use `None` when no MITRE ATT&CK technique
  fits cleanly. Never invent a mapping.
- **One Finding per failed control.** A check that covers more than one CIS
  control emits a separate Finding for each control the resource fails, each
  with its own `cis_control`. Never combine several controls into one Finding.
- Each check lives in its own module, `checks/<check_id>.py`, with a function
  named `check_<check_id>`. Register every new check in `REGISTERED_CHECKS`
  in `checks/runner.py`, or the dashboard won't run it.
- Every check needs a moto-backed test in `tests/` that covers both a
  compliant and a non-compliant resource. Use pagination (paginators) for
  every list API. moto often returns a single page, so prove pagination with
  a botocore `Stubber` test where that matters.
- Run tests with: `.venv/bin/pytest`
