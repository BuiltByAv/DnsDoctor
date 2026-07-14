"""Diagnosis engine: assemble raw check findings into a prioritized report.

Ordering rules:
  1. By severity (fail > warn > info > ok).
  2. Root causes float above their symptoms: a broken NS delegation or NXDOMAIN explains
     downstream web/TLS failures, so we tag those as root causes and rank them first.

This module is pure — it takes already-collected findings and returns a DiagnosisReport — so
both the CLI and a future monitoring server can share it.
"""

from __future__ import annotations

from .aws.route53 import Route53Result
from .checks.resolution import ResolutionResult
from .models import DiagnosisReport, Finding, Severity

# Finding titles (prefixes) that, when present as failures, explain other failures and so
# should be surfaced first.
_ROOT_CAUSE_MARKERS = (
    "does not resolve",  # NXDOMAIN
    "NS delegation does not match",
)


def _is_root_cause(finding: Finding) -> bool:
    if finding.severity < Severity.FAIL:
        return False
    return any(marker in finding.title for marker in _ROOT_CAUSE_MARKERS)


def _sort_key(finding: Finding) -> tuple:
    # Higher severity first; root causes ahead of same-severity symptoms; then by source order.
    source_rank = {"route53": 0, "resolution": 1, "web": 2, "email": 3}.get(finding.source, 9)
    return (
        -int(finding.severity),
        0 if _is_root_cause(finding) else 1,
        source_rank,
        finding.title,
    )


def build(
    domain: str,
    route53: Route53Result,
    resolution: ResolutionResult,
    web_findings: list[Finding],
    email_findings: list[Finding],
    intake_hints: dict | None = None,
) -> DiagnosisReport:
    """Combine all check outputs into one ordered :class:`DiagnosisReport`."""
    findings: list[Finding] = []
    findings.extend(route53.findings)
    findings.extend(resolution.findings)
    findings.extend(web_findings)
    findings.extend(email_findings)

    findings.sort(key=_sort_key)

    return DiagnosisReport(
        domain=domain.rstrip(".").lower(),
        route53_zone_found=route53.zone_found,
        records=route53.records,
        findings=findings,
        intake_hints=intake_hints or {},
    )
