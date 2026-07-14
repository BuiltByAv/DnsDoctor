"""Orchestration: run every check for a domain and return a DiagnosisReport.

This is the reusable entry point (CLI today, monitoring server tomorrow). It performs the
network I/O; :mod:`dnsdoctor.diagnosis` does the pure ordering/prioritization.
"""

from __future__ import annotations

from typing import Optional

from . import diagnosis
from .aws import route53
from .checks import email, resolution, web
from .models import DiagnosisReport


def diagnose(
    domain: str,
    profile: Optional[str] = None,
    intake_hints: Optional[dict] = None,
) -> DiagnosisReport:
    """Run the full diagnostic pipeline for ``domain`` and return an ordered report."""
    intake_hints = intake_hints or {}

    r53 = route53.load(domain, profile=profile)
    res = resolution.run(domain, r53.records, zone_found=r53.zone_found)

    web_hosts = [t.host for t in res.web_targets]
    web_findings = web.run(web_hosts)

    email_findings = email.run(domain, email_expected=bool(intake_hints.get("email_expected")))

    return diagnosis.build(
        domain=domain,
        route53=r53,
        resolution=res,
        web_findings=web_findings,
        email_findings=email_findings,
        intake_hints=intake_hints,
    )
