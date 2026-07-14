"""Core data models shared across DnsDoctor.

These are deliberately pure (no I/O) so that the future monitoring server can reuse the
check engine and serialize results without pulling in CLI concerns.
"""

from __future__ import annotations

from enum import IntEnum
from typing import Optional

from pydantic import BaseModel, Field


class Severity(IntEnum):
    """Ordered so higher == more urgent; enables sorting findings by importance."""

    OK = 0
    INFO = 1
    WARN = 2
    FAIL = 3

    @property
    def label(self) -> str:
        return {
            Severity.OK: "ok",
            Severity.INFO: "info",
            Severity.WARN: "warn",
            Severity.FAIL: "fail",
        }[self]


class Record(BaseModel):
    """A DNS record as published in Route 53 (a resource record set)."""

    name: str
    type: str
    ttl: Optional[int] = None
    values: list[str] = Field(default_factory=list)
    # True when this is an alias (AWS-specific) record, which has no TTL/values.
    alias_target: Optional[str] = None

    @property
    def is_alias(self) -> bool:
        return self.alias_target is not None


class Finding(BaseModel):
    """A single diagnostic result with an actionable remediation hint."""

    severity: Severity
    # Which check produced it, e.g. "route53", "resolution", "web", "email".
    source: str
    title: str
    detail: str = ""
    remediation: str = ""
    # Free-form context (target host, resolved IPs, cert expiry, etc.) for --json output.
    context: dict = Field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.severity <= Severity.INFO


class DiagnosisReport(BaseModel):
    """The full result of a `dnsdoctor check` run."""

    domain: str
    # True when a Route 53 hosted zone was found and read for this domain.
    route53_zone_found: bool = False
    records: list[Record] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    intake_hints: dict = Field(default_factory=dict)

    @property
    def worst_severity(self) -> Severity:
        if not self.findings:
            return Severity.OK
        return max(f.severity for f in self.findings)

    @property
    def healthy(self) -> bool:
        return self.worst_severity < Severity.WARN
