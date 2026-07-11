from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

console = Console()


def write_report(directory: Path, prefix: str, payload: dict[str, Any]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    path = directory / f"{prefix}-{stamp}.json"
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def print_chaos_summary(report: dict[str, Any]) -> None:
    table = Table(title="NoTears chaos — session")
    table.add_column("Action")
    table.add_column("Target")
    table.add_column("OK")
    table.add_column("Detail")
    for action in report.get("actions", []):
        table.add_row(
            action.get("action", ""),
            action.get("target", ""),
            "yes" if action.get("ok") else "NO",
            (action.get("error") or action.get("detail") or "")[:80],
        )
    console.print(table)
    console.print(
        f"dry_run={report.get('dry_run')}  "
        f"ok={report.get('ok_count')}  fail={report.get('fail_count')}"
    )


def print_validation_summary(report: dict[str, Any]) -> None:
    table = Table(title="NoTears detect — results")
    table.add_column("Scenario")
    table.add_column("Passed")
    table.add_column("Expectations")
    for result in report.get("results", []):
        exps = result.get("expectations", [])
        hits = sum(1 for e in exps if e.get("detected"))
        table.add_row(
            result.get("scenario_id", ""),
            "PASS" if result.get("passed") else "FAIL",
            f"{hits}/{len(exps)} detected",
        )
    console.print(table)
    console.print(
        f"dry_run={report.get('dry_run')}  "
        f"passed={report.get('passed')}  failed={report.get('failed')}"
    )
