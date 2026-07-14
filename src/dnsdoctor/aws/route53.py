"""Read a domain's configuration from AWS Route 53.

Uses the default boto3 credential chain (env vars, shared config/credentials, IAM role).
Only read-only operations are used. All failures are turned into a Finding rather than an
exception so the rest of the diagnosis can still run without Route 53 access.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ..models import Finding, Record, Severity


@dataclass
class Route53Result:
    """Outcome of trying to read a domain's hosted zone."""

    zone_found: bool
    zone_id: Optional[str]
    zone_name: Optional[str]
    records: list[Record]
    findings: list[Finding]


def _normalize(name: str) -> str:
    """Route 53 stores zone/record names with a trailing dot; normalize for comparison."""
    return name.rstrip(".").lower()


def _select_zone(domain: str, zones: list[dict]) -> Optional[dict]:
    """Pick the most specific public hosted zone whose name is a suffix of ``domain``.

    e.g. for ``api.example.com`` prefer a zone ``api.example.com`` over ``example.com``.
    Private hosted zones are skipped — they don't describe public resolution.
    """
    domain_n = _normalize(domain)
    candidates = []
    for zone in zones:
        if zone.get("Config", {}).get("PrivateZone"):
            continue
        zone_n = _normalize(zone["Name"])
        if domain_n == zone_n or domain_n.endswith("." + zone_n):
            candidates.append((len(zone_n), zone))
    if not candidates:
        return None
    # Longest matching zone name == most specific.
    candidates.sort(key=lambda c: c[0], reverse=True)
    return candidates[0][1]


def _record_from_rrset(rrset: dict) -> Record:
    """Convert a Route 53 ResourceRecordSet dict into our Record model."""
    alias = rrset.get("AliasTarget")
    if alias:
        return Record(
            name=_normalize(rrset["Name"]),
            type=rrset["Type"],
            ttl=None,
            values=[],
            alias_target=_normalize(alias["DNSName"]),
        )
    return Record(
        name=_normalize(rrset["Name"]),
        type=rrset["Type"],
        ttl=rrset.get("TTL"),
        values=[rr["Value"] for rr in rrset.get("ResourceRecords", [])],
    )


def load(domain: str, profile: Optional[str] = None) -> Route53Result:
    """Load the Route 53 hosted zone + records for ``domain``.

    Returns a :class:`Route53Result`; on any credential/permission/lookup problem it returns
    ``zone_found=False`` with an explanatory Finding rather than raising.
    """
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
    except ImportError:  # pragma: no cover - dependency is declared, defensive only
        return Route53Result(
            False,
            None,
            None,
            [],
            [
                Finding(
                    severity=Severity.INFO,
                    source="route53",
                    title="boto3 not installed",
                    detail="The AWS SDK (boto3) is not available.",
                    remediation="Install DnsDoctor's dependencies: python -m pip install -e .",
                )
            ],
        )

    try:
        session = boto3.Session(profile_name=profile) if profile else boto3.Session()
        client = session.client("route53")
    except Exception as exc:  # noqa: BLE001 - surface any session/profile error as a Finding
        return Route53Result(
            False,
            None,
            None,
            [],
            [
                Finding(
                    severity=Severity.WARN,
                    source="route53",
                    title="Could not initialize AWS session",
                    detail=str(exc),
                    remediation="Check your AWS profile/credentials configuration.",
                )
            ],
        )

    # 1) Find the hosted zone.
    try:
        zones: list[dict] = []
        paginator = client.get_paginator("list_hosted_zones")
        for page in paginator.paginate():
            zones.extend(page.get("HostedZones", []))
    except NoCredentialsError:
        return Route53Result(
            False,
            None,
            None,
            [],
            [
                Finding(
                    severity=Severity.WARN,
                    source="route53",
                    title="No AWS credentials found",
                    detail="Route 53 could not be read; continuing with public DNS + web checks only.",
                    remediation=(
                        "Configure AWS credentials (env vars, `aws configure`, or an IAM role) "
                        "with read access to Route 53, then re-run."
                    ),
                )
            ],
        )
    except (ClientError, BotoCoreError) as exc:
        return Route53Result(
            False,
            None,
            None,
            [],
            [
                Finding(
                    severity=Severity.WARN,
                    source="route53",
                    title="Failed to list Route 53 hosted zones",
                    detail=str(exc),
                    remediation="Verify the credentials have route53:ListHostedZones permission.",
                )
            ],
        )

    zone = _select_zone(domain, zones)
    if zone is None:
        return Route53Result(
            False,
            None,
            None,
            [],
            [
                Finding(
                    severity=Severity.INFO,
                    source="route53",
                    title="No Route 53 hosted zone for this domain",
                    detail=(
                        f"No public hosted zone in this AWS account covers {domain}. "
                        "Continuing with public DNS + web checks only."
                    ),
                    remediation=(
                        "If this domain should be managed here, confirm you're using the right AWS "
                        "account/profile, or that the domain's DNS is hosted in Route 53 at all."
                    ),
                )
            ],
        )

    # 2) Read the record sets.
    try:
        records: list[Record] = []
        rr_paginator = client.get_paginator("list_resource_record_sets")
        for page in rr_paginator.paginate(HostedZoneId=zone["Id"]):
            for rrset in page.get("ResourceRecordSets", []):
                records.append(_record_from_rrset(rrset))
    except (ClientError, BotoCoreError) as exc:
        return Route53Result(
            False,
            zone["Id"],
            _normalize(zone["Name"]),
            [],
            [
                Finding(
                    severity=Severity.WARN,
                    source="route53",
                    title="Found hosted zone but could not read records",
                    detail=str(exc),
                    remediation="Verify route53:ListResourceRecordSets permission for this zone.",
                )
            ],
        )

    return Route53Result(
        zone_found=True,
        zone_id=zone["Id"],
        zone_name=_normalize(zone["Name"]),
        records=records,
        findings=[
            Finding(
                severity=Severity.OK,
                source="route53",
                title="Route 53 hosted zone found",
                detail=f"Read {len(records)} records from zone {_normalize(zone['Name'])}.",
            )
        ],
    )
