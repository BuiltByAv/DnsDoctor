"""Tests for the pure diagnosis ordering engine (no network)."""

from dnsdoctor import diagnosis
from dnsdoctor.aws.route53 import Route53Result
from dnsdoctor.checks.resolution import ResolutionResult
from dnsdoctor.models import Finding, Severity


def _r53(findings=None, zone=False, records=None):
    return Route53Result(zone, None, None, records or [], findings or [])


def _res(findings=None):
    return ResolutionResult(findings=findings or [], web_targets=[])


def test_findings_sorted_by_severity_descending():
    web = [
        Finding(severity=Severity.OK, source="web", title="ok thing"),
        Finding(severity=Severity.FAIL, source="web", title="broken thing"),
        Finding(severity=Severity.WARN, source="web", title="warn thing"),
    ]
    report = diagnosis.build("example.com", _r53(), _res(), web, [])
    severities = [f.severity for f in report.findings]
    assert severities == sorted(severities, reverse=True)
    assert report.findings[0].title == "broken thing"


def test_root_cause_floats_above_same_severity_symptom():
    resolution_findings = [
        Finding(
            severity=Severity.FAIL,
            source="resolution",
            title="NS delegation does not match Route 53",
        )
    ]
    web = [Finding(severity=Severity.FAIL, source="web", title="example.com is not reachable")]
    report = diagnosis.build("example.com", _r53(zone=True), _res(resolution_findings), web, [])
    # Both are FAIL, but the NS root cause must come first.
    assert "NS delegation" in report.findings[0].title


def test_worst_severity_and_health_flags():
    warn = [Finding(severity=Severity.WARN, source="web", title="cert expiring")]
    report = diagnosis.build("example.com", _r53(), _res(), warn, [])
    assert report.worst_severity == Severity.WARN
    assert report.healthy is False

    ok = [Finding(severity=Severity.OK, source="web", title="fine")]
    healthy = diagnosis.build("example.com", _r53(), _res(), ok, [])
    assert healthy.healthy is True


def test_domain_normalized_and_records_passed_through():
    from dnsdoctor.models import Record

    recs = [Record(name="example.com", type="A", ttl=300, values=["1.2.3.4"])]
    report = diagnosis.build("Example.com.", _r53(zone=True, records=recs), _res(), [], [])
    assert report.domain == "example.com"
    assert report.route53_zone_found is True
    assert report.records[0].values == ["1.2.3.4"]
