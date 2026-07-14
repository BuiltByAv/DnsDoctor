"""Email presence checks (v1 = basic presence only).

v1 intentionally checks only *presence* of the core mail records:
  - MX exists and resolves
  - SPF (a TXT record starting with "v=spf1")
  - DMARC (a TXT record at _dmarc.<domain>)

TODO (roadmap): validate SPF syntax + includes, look up DKIM selectors, parse DMARC policy
(p=none/quarantine/reject), and flag common misconfigurations.
"""

from __future__ import annotations

from ..models import Finding, Severity
from .resolution import PUBLIC_RESOLVERS


def _make_resolver():
    import dns.resolver

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_RESOLVERS)
    resolver.lifetime = 5.0
    resolver.timeout = 3.0
    return resolver


def _txt_values(resolver, name: str) -> list[str]:
    try:
        import dns.resolver

        answer = resolver.resolve(name, "TXT", raise_on_no_answer=False)
        if answer.rrset is None:
            return []
        # TXT records come quoted and possibly chunked; strip quotes and join.
        out = []
        for r in answer:
            out.append("".join(part.decode() for part in r.strings))
        return out
    except Exception:  # noqa: BLE001 - absence/errors both mean "not found" for presence check
        return []


def run(domain: str, email_expected: bool = False) -> list[Finding]:
    """Presence checks for mail records. ``email_expected`` (from intake) raises severity."""
    domain = domain.rstrip(".").lower()
    findings: list[Finding] = []

    try:
        resolver = _make_resolver()
        import dns.resolver
    except ImportError:  # pragma: no cover - dependency declared
        return [
            Finding(
                severity=Severity.INFO,
                source="email",
                title="dnspython not installed",
                remediation="Install dependencies: python -m pip install -e .",
            )
        ]

    # --- MX ---
    try:
        mx = resolver.resolve(domain, "MX", raise_on_no_answer=False)
        mx_hosts = [r.exchange.to_text().rstrip(".") for r in mx] if mx.rrset else []
    except Exception:  # noqa: BLE001
        mx_hosts = []

    if not mx_hosts:
        findings.append(
            Finding(
                severity=Severity.FAIL if email_expected else Severity.INFO,
                source="email",
                title="No MX record found",
                detail=f"{domain} has no MX record, so it cannot receive email.",
                remediation=(
                    "If this domain should receive email, add MX records pointing at your mail "
                    "provider (e.g. Google Workspace, Microsoft 365, or Amazon WorkMail/SES)."
                ),
                context={"domain": domain},
            )
        )
    else:
        findings.append(
            Finding(
                severity=Severity.OK,
                source="email",
                title="MX record present",
                detail=f"Mail is directed to: {', '.join(mx_hosts)}.",
                context={"mx": mx_hosts},
            )
        )

        # SPF / DMARC only matter when mail is configured.
        txts = _txt_values(resolver, domain)
        has_spf = any(t.lower().startswith("v=spf1") for t in txts)
        if not has_spf:
            findings.append(
                Finding(
                    severity=Severity.WARN,
                    source="email",
                    title="No SPF record found",
                    detail="No TXT record starting with 'v=spf1'.",
                    remediation="Add an SPF TXT record authorizing your mail senders to improve deliverability.",
                    context={"domain": domain},
                )
            )

        dmarc = _txt_values(resolver, f"_dmarc.{domain}")
        has_dmarc = any(t.lower().startswith("v=dmarc1") for t in dmarc)
        if not has_dmarc:
            findings.append(
                Finding(
                    severity=Severity.WARN,
                    source="email",
                    title="No DMARC record found",
                    detail=f"No 'v=DMARC1' TXT record at _dmarc.{domain}.",
                    remediation="Add a DMARC policy (start with p=none) to monitor and protect your domain.",
                    context={"domain": domain},
                )
            )

    return findings
