"""End-to-end tests for app.py using Streamlit's AppTest.

AppTest runs the real script in-process, with no browser, and lets tests
click widgets and read what was rendered. Scans go to moto, never real AWS.
"""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import checks.session

SCAN_MODE = "Scan AWS (scanner profile)"
APP_PATH = str(Path(__file__).parent.parent / "app.py")  # project root


@pytest.fixture
def app():
    # The first Streamlit run in a process is slow, hence the long timeout.
    return AppTest.from_file(APP_PATH, default_timeout=30)


def all_text(at) -> str:
    """Every info/error/warning/success message and markdown block, joined."""
    parts = [e.value for e in (*at.info, *at.error, *at.warning, *at.success, *at.markdown)]
    parts += [c.value for c in at.code]
    return "\n".join(str(p) for p in parts)


def switch_to_scan_mode(at):
    at.sidebar.radio[0].set_value(SCAN_MODE).run()


def test_demo_mode_is_default_and_renders(app):
    at = app.run()

    assert not at.exception
    assert at.sidebar.radio[0].value == "Demo data"
    assert "Demo data only" in all_text(at)
    # The demo includes one failed check, which must be shown in red.
    assert any("Scan incomplete" in e.value for e in at.error)


def test_scan_mode_does_not_scan_on_load(app, monkeypatch):
    """Switching modes alone must never start a scan."""
    calls = []
    monkeypatch.setattr(checks.session, "get_session", lambda *a, **k: calls.append(1))

    at = app.run()
    switch_to_scan_mode(at)

    assert not at.exception
    assert calls == []
    assert "Nothing has been scanned yet" in all_text(at)


def test_missing_profile_shows_setup_instructions(app):
    """conftest leaves no `scanner` profile, and fake credentials sit in the
    environment. The app must show setup steps, not scan with those."""
    at = app.run()
    switch_to_scan_mode(at)
    at.sidebar.button[0].click().run()

    assert not at.exception
    text = all_text(at)
    assert "isn't set up" in text
    assert "aws login --profile admin" in text
    assert "Account:" not in text  # no scan results shown


def test_missing_package_error_gets_matching_hint_and_full_text(app, monkeypatch):
    """The real failure that prompted this: MissingDependencyException was
    shown with a hint about expired credentials. It must get the package
    hint, and its full message must be shown without being shortened."""
    import checks.runner
    from botocore.exceptions import MissingDependencyException

    long_detail = "botocore[crt] is required for the login credential provider. " * 20

    def raise_missing_dependency(session):
        raise MissingDependencyException(msg=long_detail)

    monkeypatch.setattr(checks.session, "get_session", lambda *a, **k: object())
    monkeypatch.setattr(checks.runner, "run_all_checks", raise_missing_dependency)

    at = app.run()
    switch_to_scan_mode(at)
    at.sidebar.button[0].click().run()

    assert not at.exception
    text = all_text(at)
    assert "A Python package is missing" in text
    assert "invalid or expired" not in text
    assert any(long_detail.strip() in c.value for c in at.code)  # full, not cut


def test_scan_against_moto_shows_account_and_statuses(app, scanner_profile, aws):
    at = app.run()
    switch_to_scan_mode(at)
    at.sidebar.button[0].click().run()

    assert not at.exception
    text = all_text(at)
    assert "`123456789012`" in text  # moto's account ID, at the top
    assert "Scanned:" in text
    assert not at.error  # every check ran

    labels = [e.label for e in at.expander]
    assert any("Findings" in l and "iam_weak_password_policy" in l and "2.8, 2.9" in l
               for l in labels)
    assert any("Pass" in l and "iam_root_access_key" in l and "CIS 2.4" in l
               for l in labels)
