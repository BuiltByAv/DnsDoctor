"""Web/HTTP health checks — the primary focus of DnsDoctor v1.

For each target host: probe HTTP and HTTPS reachability, capture status + redirects, and
inspect the TLS certificate (expired / expiring soon / hostname mismatch).

TLS inspection uses the stdlib ``ssl``/``socket`` to fetch the leaf certificate and
``cryptography`` to parse it — this works even when the cert is invalid (expired / wrong host),
which a normal validating HTTPS request would refuse to complete.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from ..models import Finding, Severity

HTTP_TIMEOUT = 8.0
TLS_TIMEOUT = 8.0
# Warn when a certificate expires within this many days.
CERT_EXPIRY_WARN_DAYS = 14


@dataclass
class CertInfo:
    not_after: datetime
    not_before: datetime
    issuer: str
    subject: str
    sans: list[str]
    hostname_matches: bool


def run(hosts: list[str], now: Optional[datetime] = None) -> list[Finding]:
    """Probe web health for each host. ``now`` is injectable for deterministic tests."""
    now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    if not hosts:
        return findings

    for host in hosts:
        findings.extend(_probe_host(host, now))
    return findings


def _probe_host(host: str, now: datetime) -> list[Finding]:
    findings: list[Finding] = []

    http = _http_request(f"http://{host}/")
    https = _http_request(f"https://{host}/")

    # --- Reachability ---
    if https.get("error") and http.get("error"):
        findings.append(
            Finding(
                severity=Severity.FAIL,
                source="web",
                title=f"{host} is not reachable over HTTP or HTTPS",
                detail=f"HTTPS: {https['error']}; HTTP: {http['error']}",
                remediation=(
                    "The DNS resolves but no web server answered. Check the server/instance is "
                    "running and that its security group / firewall allows ports 80 and 443."
                ),
                context={"host": host},
            )
        )
        # Still try TLS inspection below in case the port is open but returns errors.
    else:
        if https.get("error"):
            findings.append(
                Finding(
                    severity=Severity.WARN,
                    source="web",
                    title=f"{host} serves HTTP but HTTPS failed",
                    detail=f"HTTPS error: {https['error']}",
                    remediation=(
                        "Traffic is not secured. Check the TLS certificate and that the server "
                        "listens on 443 (see the TLS finding below if present)."
                    ),
                    context={"host": host, "http_status": http.get("status")},
                )
            )
        else:
            findings.append(
                Finding(
                    severity=Severity.OK,
                    source="web",
                    title=f"{host} responds over HTTPS",
                    detail=_describe_response(https),
                    context={
                        "host": host,
                        "status": https.get("status"),
                        "final_url": https.get("final_url"),
                    },
                )
            )
        # Flag server-error status codes even when the connection succeeded.
        status = https.get("status") or http.get("status")
        if status and status >= 500:
            findings.append(
                Finding(
                    severity=Severity.WARN,
                    source="web",
                    title=f"{host} returned HTTP {status}",
                    detail="The web server responded but with a server-error status.",
                    remediation="Check the application/server logs behind this host.",
                    context={"host": host, "status": status},
                )
            )

    # --- TLS certificate inspection ---
    cert, cert_err = _inspect_certificate(host)
    if cert_err:
        # Only worth reporting if the host looked HTTPS-capable or nothing else answered.
        if not https.get("error") or (https.get("error") and http.get("error")):
            findings.append(
                Finding(
                    severity=Severity.WARN,
                    source="web",
                    title=f"Could not read TLS certificate for {host}",
                    detail=cert_err,
                    remediation="Confirm the server presents a certificate on port 443.",
                    context={"host": host},
                )
            )
    elif cert:
        findings.extend(_evaluate_cert(host, cert, now))

    return findings


def _http_request(url: str) -> dict:
    """Perform a GET, following redirects. Returns a dict with status/final_url or error."""
    try:
        import httpx

        with httpx.Client(
            follow_redirects=True,
            timeout=HTTP_TIMEOUT,
            headers={"User-Agent": "DnsDoctor/0.1"},
        ) as client:
            resp = client.get(url)
            return {
                "status": resp.status_code,
                "final_url": str(resp.url),
                "redirected": str(resp.url) != url,
            }
    except ImportError:  # pragma: no cover - dependency declared
        return {"error": "httpx not installed"}
    except Exception as exc:  # noqa: BLE001 - connection errors are expected outcomes
        return {"error": f"{type(exc).__name__}: {exc}"}


def _describe_response(resp: dict) -> str:
    parts = [f"HTTP {resp.get('status')}"]
    if resp.get("redirected"):
        parts.append(f"-> {resp.get('final_url')}")
    return " ".join(parts)


def _inspect_certificate(host: str, port: int = 443) -> tuple[Optional[CertInfo], Optional[str]]:
    """Fetch the leaf certificate from ``host:port`` without validating it.

    We disable verification so we can still inspect expired / hostname-mismatched certs — the
    whole point is to *diagnose* a bad cert, which a validating handshake would abort.
    """
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID, NameOID
    except ImportError:  # pragma: no cover - dependency declared
        return None, "cryptography not installed"

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, port), timeout=TLS_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
    except Exception as exc:  # noqa: BLE001 - connect/handshake failures become findings
        return None, f"{type(exc).__name__}: {exc}"

    if not der:
        return None, "no certificate presented"

    try:
        cert = x509.load_der_x509_certificate(der)
        sans: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            sans = ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass

        def _cn(name) -> str:
            attrs = name.get_attributes_for_oid(NameOID.COMMON_NAME)
            return attrs[0].value if attrs else name.rfc4514_string()

        # cryptography >= 42 exposes tz-aware *_utc; fall back for older versions.
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(
            tzinfo=timezone.utc
        )
        not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(
            tzinfo=timezone.utc
        )

        info = CertInfo(
            not_after=not_after,
            not_before=not_before,
            issuer=_cn(cert.issuer),
            subject=_cn(cert.subject),
            sans=sans,
            hostname_matches=_hostname_matches(host, _cn(cert.subject), sans),
        )
        return info, None
    except Exception as exc:  # noqa: BLE001 - parse failure
        return None, f"failed to parse certificate: {exc}"


def _hostname_matches(host: str, subject_cn: str, sans: list[str]) -> bool:
    names = list(sans) + ([subject_cn] if subject_cn else [])
    host = host.lower()
    for name in names:
        name = name.lower()
        if name == host:
            return True
        if name.startswith("*."):
            # Wildcard matches exactly one left-most label.
            suffix = name[1:]  # ".example.com"
            if host.endswith(suffix) and host.count(".") == name.count("."):
                return True
    return False


def _evaluate_cert(host: str, cert: CertInfo, now: datetime) -> list[Finding]:
    findings: list[Finding] = []
    context = {
        "host": host,
        "issuer": cert.issuer,
        "subject": cert.subject,
        "sans": cert.sans,
        "not_after": cert.not_after.isoformat(),
    }

    if cert.not_after < now:
        findings.append(
            Finding(
                severity=Severity.FAIL,
                source="web",
                title=f"TLS certificate for {host} has expired",
                detail=f"Expired on {cert.not_after.date().isoformat()}.",
                remediation="Renew/re-issue the certificate (or check auto-renewal, e.g. ACM/Let's Encrypt).",
                context=context,
            )
        )
    else:
        days_left = (cert.not_after - now).days
        if days_left <= CERT_EXPIRY_WARN_DAYS:
            findings.append(
                Finding(
                    severity=Severity.WARN,
                    source="web",
                    title=f"TLS certificate for {host} expires soon",
                    detail=f"Expires in {days_left} day(s) on {cert.not_after.date().isoformat()}.",
                    remediation="Renew the certificate before it expires to avoid an outage.",
                    context={**context, "days_left": days_left},
                )
            )

    if not cert.hostname_matches:
        findings.append(
            Finding(
                severity=Severity.FAIL,
                source="web",
                title=f"TLS certificate does not match {host}",
                detail=f"Certificate is for '{cert.subject}' (SANs: {cert.sans or 'none'}).",
                remediation="Issue a certificate that includes this hostname in its subject/SAN.",
                context=context,
            )
        )

    return findings
