"""DNS resolution checks: does public DNS agree with what Route 53 publishes?

Uses dnspython against public resolvers. Compares live resolution to the Route 53 record set
to catch: broken NS delegation, propagation lag, and registrar-vs-Route53 mismatches.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..models import Finding, Record, Severity

# Public resolvers to query so we don't depend on the local machine's DNS config.
PUBLIC_RESOLVERS = ["1.1.1.1", "8.8.8.8"]

# Record types we compare between Route 53 and live resolution for web/mail health.
COMPARABLE_TYPES = {"A", "AAAA", "CNAME", "MX", "NS"}


@dataclass
class WebTarget:
    """A hostname (+ its resolved IPs) that the web check should probe."""

    host: str
    ips: list[str] = field(default_factory=list)


@dataclass
class ResolutionResult:
    findings: list[Finding]
    # Hosts the web check should probe, derived from resolution.
    web_targets: list[WebTarget]


def _normalize(name: str) -> str:
    return name.rstrip(".").lower()


def _resolve(resolver, name: str, rtype: str) -> tuple[list[str], Optional[str]]:
    """Return (values, error). Empty values + None error means NXDOMAIN/empty answer."""
    try:
        import dns.resolver

        answer = resolver.resolve(name, rtype, raise_on_no_answer=False)
        if answer.rrset is None:
            return [], None
        return [r.to_text().rstrip(".") for r in answer], None
    except dns.resolver.NXDOMAIN:
        return [], "NXDOMAIN"
    except dns.resolver.NoNameservers as exc:
        return [], f"no nameservers could answer: {exc}"
    except dns.resolver.LifetimeTimeout:
        return [], "timeout"
    except Exception as exc:  # noqa: BLE001 - resolution errors become findings
        return [], str(exc)


def _make_resolver():
    import dns.resolver

    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(PUBLIC_RESOLVERS)
    resolver.lifetime = 5.0
    resolver.timeout = 3.0
    return resolver


def run(domain: str, records: list[Record], zone_found: bool) -> ResolutionResult:
    """Compare live public resolution against Route 53 records for ``domain``.

    When ``zone_found`` is False (no Route 53 data), we still resolve the domain publicly so
    the web check has targets — we just can't compare against an authoritative source.
    """
    domain_n = _normalize(domain)
    findings: list[Finding] = []
    web_targets: list[WebTarget] = []

    try:
        resolver = _make_resolver()
    except ImportError:  # pragma: no cover - dependency declared
        return ResolutionResult(
            [
                Finding(
                    severity=Severity.INFO,
                    source="resolution",
                    title="dnspython not installed",
                    remediation="Install dependencies: python -m pip install -e .",
                )
            ],
            [],
        )

    # --- Resolve the apex/target A + AAAA for web probing ---
    a_values, a_err = _resolve(resolver, domain_n, "A")
    aaaa_values, _ = _resolve(resolver, domain_n, "AAAA")
    cname_values, _ = _resolve(resolver, domain_n, "CNAME")

    resolved_ips = sorted(set(a_values) | set(aaaa_values))
    if resolved_ips or cname_values:
        web_targets.append(WebTarget(host=domain_n, ips=resolved_ips))
    if a_err == "NXDOMAIN" and not resolved_ips and not cname_values:
        findings.append(
            Finding(
                severity=Severity.FAIL,
                source="resolution",
                title=f"{domain_n} does not resolve (NXDOMAIN)",
                detail="No A/AAAA/CNAME record could be resolved on public DNS.",
                remediation=(
                    "Confirm the domain is registered and its nameservers point at the DNS host "
                    "that actually holds the records (Route 53 zone NS vs. registrar NS)."
                ),
                context={"resolver": PUBLIC_RESOLVERS},
            )
        )

    # --- NS delegation: do the registrar-visible NS match the Route 53 zone NS? ---
    live_ns, _ = _resolve(resolver, domain_n, "NS")
    if zone_found:
        r53_ns = _record_values(records, domain_n, "NS")
        if r53_ns:
            live_set = {_normalize(v) for v in live_ns}
            r53_set = {_normalize(v) for v in r53_ns}
            if live_set and live_set != r53_set:
                findings.append(
                    Finding(
                        severity=Severity.FAIL,
                        source="resolution",
                        title="NS delegation does not match Route 53",
                        detail=(
                            f"Public NS {sorted(live_set)} differ from the Route 53 zone NS "
                            f"{sorted(r53_set)}. Route 53 is likely not authoritative for this domain."
                        ),
                        remediation=(
                            "Update the domain's nameservers at your registrar to the four NS "
                            "records listed on the Route 53 hosted zone."
                        ),
                        context={"live_ns": sorted(live_set), "route53_ns": sorted(r53_set)},
                    )
                )
            elif not live_set:
                findings.append(
                    Finding(
                        severity=Severity.WARN,
                        source="resolution",
                        title="Could not read public NS delegation",
                        detail="No NS records returned from public resolvers for this domain.",
                        remediation="Check the domain is registered and delegated at the registrar.",
                    )
                )

    # --- Compare A/AAAA/CNAME/MX values: Route 53 vs. live resolution ---
    if zone_found:
        findings.extend(_compare_records(resolver, domain_n, records))

    if not findings:
        findings.append(
            Finding(
                severity=Severity.OK,
                source="resolution",
                title="Public DNS resolution looks consistent",
                detail=f"Resolved {domain_n} to {resolved_ips or cname_values or 'no address'}.",
                context={"ips": resolved_ips, "cname": cname_values},
            )
        )

    return ResolutionResult(findings=findings, web_targets=web_targets)


def _record_values(records: list[Record], name: str, rtype: str) -> list[str]:
    name_n = _normalize(name)
    for rec in records:
        if _normalize(rec.name) == name_n and rec.type == rtype:
            return rec.values
    return []


def _compare_records(resolver, domain_n: str, records: list[Record]) -> list[Finding]:
    """For each comparable Route 53 record, resolve it live and flag mismatches."""
    findings: list[Finding] = []
    for rec in records:
        if rec.type not in COMPARABLE_TYPES or rec.type == "NS":
            continue
        if rec.is_alias:
            # Alias records resolve to AWS-managed targets; skip strict value comparison in v1.
            continue
        live, err = _resolve(resolver, rec.name, rec.type)
        if err and err != "NXDOMAIN":
            continue  # transient/resolver issue, not a config mismatch
        published = {_normalize(v) for v in rec.values}
        live_set = {_normalize(v) for v in live}
        if published and live_set and not (published & live_set):
            findings.append(
                Finding(
                    severity=Severity.WARN,
                    source="resolution",
                    title=f"{rec.type} for {rec.name} differs from Route 53",
                    detail=(
                        f"Route 53 publishes {sorted(published)} but public DNS returns "
                        f"{sorted(live_set)}."
                    ),
                    remediation=(
                        "If you just changed this record, it may be DNS propagation (wait for TTL "
                        f"{rec.ttl or 'default'}s). Otherwise another DNS provider may be authoritative."
                    ),
                    context={
                        "record": rec.name,
                        "type": rec.type,
                        "route53": sorted(published),
                        "live": sorted(live_set),
                    },
                )
            )
    return findings
