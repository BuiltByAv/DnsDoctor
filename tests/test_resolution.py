"""Tests for resolution comparison logic. Network calls are monkeypatched."""

import pytest

from dnsdoctor.checks import resolution
from dnsdoctor.models import Record, Severity


class _FakeResolver:
    pass


@pytest.fixture(autouse=True)
def _no_real_resolver(monkeypatch):
    monkeypatch.setattr(resolution, "_make_resolver", lambda: _FakeResolver())


def _patch_answers(monkeypatch, answers):
    """answers: dict[(name, type)] -> (values, error)."""

    def fake_resolve(_resolver, name, rtype):
        return answers.get((name.rstrip("."), rtype), ([], None))

    monkeypatch.setattr(resolution, "_resolve", fake_resolve)


def test_nxdomain_produces_fail(monkeypatch):
    _patch_answers(monkeypatch, {("example.com", "A"): ([], "NXDOMAIN")})
    result = resolution.run("example.com", [], zone_found=False)
    assert any(f.severity == Severity.FAIL and "does not resolve" in f.title for f in result.findings)
    assert result.web_targets == []


def test_resolves_creates_web_target(monkeypatch):
    _patch_answers(monkeypatch, {("example.com", "A"): (["1.2.3.4"], None)})
    result = resolution.run("example.com", [], zone_found=False)
    assert len(result.web_targets) == 1
    assert result.web_targets[0].ips == ["1.2.3.4"]


def test_ns_delegation_mismatch(monkeypatch):
    records = [Record(name="example.com", type="NS", ttl=172800, values=["ns-1.awsdns.com"])]
    _patch_answers(
        monkeypatch,
        {
            ("example.com", "A"): (["1.2.3.4"], None),
            ("example.com", "NS"): (["ns-99.otherns.com"], None),
        },
    )
    result = resolution.run("example.com", records, zone_found=True)
    assert any("NS delegation does not match" in f.title for f in result.findings)


def test_ns_delegation_match_no_finding(monkeypatch):
    records = [Record(name="example.com", type="NS", ttl=172800, values=["ns-1.awsdns.com"])]
    _patch_answers(
        monkeypatch,
        {
            ("example.com", "A"): (["1.2.3.4"], None),
            ("example.com", "NS"): (["ns-1.awsdns.com"], None),
        },
    )
    result = resolution.run("example.com", records, zone_found=True)
    assert not any("NS delegation does not match" in f.title for f in result.findings)


def test_a_record_value_mismatch_is_warn(monkeypatch):
    records = [Record(name="www.example.com", type="A", ttl=300, values=["1.2.3.4"])]
    _patch_answers(
        monkeypatch,
        {
            ("example.com", "A"): (["1.2.3.4"], None),
            ("www.example.com", "A"): (["9.9.9.9"], None),
        },
    )
    result = resolution.run("example.com", records, zone_found=True)
    assert any(
        f.severity == Severity.WARN and "differs from Route 53" in f.title for f in result.findings
    )


def test_record_values_helper():
    records = [
        Record(name="example.com", type="A", values=["1.2.3.4"]),
        Record(name="example.com", type="MX", values=["10 mail.example.com"]),
    ]
    assert resolution._record_values(records, "example.com", "A") == ["1.2.3.4"]
    assert resolution._record_values(records, "example.com", "TXT") == []
