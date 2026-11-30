"""Security checks for the AWS posture dashboard.

Each check is a function that takes a boto3 Session and returns a list of
Finding objects. No checks are implemented yet; they are added one at a time.
"""

from checks.finding import CIS_BENCHMARK_VERSION, Finding, Severity

__all__ = ["CIS_BENCHMARK_VERSION", "Finding", "Severity"]
