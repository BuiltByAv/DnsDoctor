"""DnsDoctor command-line interface."""

from __future__ import annotations

import sys
from typing import Optional

import typer

# Defensive: on legacy Windows consoles stdout defaults to cp1252, which raises
# UnicodeEncodeError on any non-mappable char (e.g. an internationalized domain in a record
# value). Prefer UTF-8 and never crash on an un-encodable glyph.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    except (AttributeError, ValueError):  # pragma: no cover - non-reconfigurable stream
        pass

from . import __version__, intake, report
from .engine import diagnose
from .models import Severity

app = typer.Typer(
    help="Diagnose why a domain, website, or email isn't working.",
    add_completion=False,
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"dnsdoctor {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    _version: Optional[bool] = typer.Option(
        None, "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """DnsDoctor — read Route 53, verify DNS, probe web health, prescribe fixes."""


@app.command()
def check(
    domain: str = typer.Argument(..., help="The domain to diagnose, e.g. example.com"),
    interactive: bool = typer.Option(
        True, "--interactive/--no-interactive", help="Ask focusing questions before checking."
    ),
    as_json: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    profile: Optional[str] = typer.Option(
        None, "--profile", help="AWS profile name (defaults to the standard credential chain)."
    ),
) -> None:
    """Run a full diagnosis for DOMAIN.

    Exit code is 0 when healthy, 1 when warnings, 2 when failures — handy for scripts/CI.
    """
    domain = domain.strip().rstrip(".").lower()
    if not domain or "." not in domain:
        typer.secho(f"'{domain}' does not look like a domain name.", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2)

    # JSON mode is non-interactive by design (no prompts to pollute stdout).
    hints = intake.run(interactive=interactive and not as_json)

    report_obj = diagnose(domain, profile=profile, intake_hints=hints)
    report.render(report_obj, as_json=as_json)

    worst = report_obj.worst_severity
    if worst >= Severity.FAIL:
        raise typer.Exit(code=2)
    if worst >= Severity.WARN:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
