"""Optional interactive intake — a few up-front questions to focus the diagnosis.

Returns a dict of "hints" that raise the severity of relevant findings (e.g. if the user says
email should be working, a missing MX becomes a failure rather than an informational note).
Skipped entirely with ``--no-interactive``.
"""

from __future__ import annotations

import typer


def run(interactive: bool = True) -> dict:
    """Ask the user a few yes/no questions. Returns hint flags for the diagnosis engine."""
    if not interactive:
        return {}

    typer.secho(
        "A few quick questions to focus the diagnosis (press Enter to skip any):",
        fg=typer.colors.CYAN,
    )
    hints: dict = {}
    hints["website_expected"] = _ask("Should this domain serve a website?", default=True)
    hints["email_expected"] = _ask("Should this domain send/receive email?", default=False)
    return hints


def _ask(question: str, default: bool) -> bool:
    try:
        return typer.confirm(question, default=default)
    except typer.Abort:
        # User hit Ctrl-C during intake — treat as "use default" rather than aborting the run.
        return default
