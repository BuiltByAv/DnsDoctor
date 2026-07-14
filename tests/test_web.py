"""Tests for TLS cert evaluation and hostname matching (no network)."""

from datetime import datetime, timedelta, timezone

from dnsdoctor.checks import web
from dnsdoctor.checks.web import CertInfo
from dnsdoctor.models import Severity

NOW = datetime(2026, 7, 14, tzinfo=timezone.utc)


def _cert(not_after, host="example.com", subject="example.com", sans=("example.com",)):
    return CertInfo(
        not_after=not_after,
        not_before=NOW - timedelta(days=30),
        issuer="Test CA",
        subject=subject,
        sans=list(sans),
        hostname_matches=web._hostname_matches(host, subject, list(sans)),
    )


def test_expired_cert_is_fail():
    cert = _cert(NOW - timedelta(days=1))
    findings = web._evaluate_cert("example.com", cert, NOW)
    assert any(f.severity == Severity.FAIL and "expired" in f.title for f in findings)


def test_cert_expiring_soon_is_warn():
    cert = _cert(NOW + timedelta(days=5))
    findings = web._evaluate_cert("example.com", cert, NOW)
    assert any(f.severity == Severity.WARN and "expires soon" in f.title for f in findings)


def test_healthy_cert_has_no_findings():
    cert = _cert(NOW + timedelta(days=90))
    findings = web._evaluate_cert("example.com", cert, NOW)
    assert findings == []


def test_hostname_mismatch_is_fail():
    cert = _cert(NOW + timedelta(days=90), host="example.com", subject="other.com", sans=("other.com",))
    findings = web._evaluate_cert("example.com", cert, NOW)
    assert any(f.severity == Severity.FAIL and "does not match" in f.title for f in findings)


def test_wildcard_hostname_matches():
    assert web._hostname_matches("api.example.com", "*.example.com", ["*.example.com"]) is True
    # Wildcard matches only one label deep.
    assert web._hostname_matches("a.b.example.com", "*.example.com", ["*.example.com"]) is False


def test_no_hosts_returns_empty():
    assert web.run([], now=NOW) == []
