from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from notears import __version__
from notears.chaos.engine import ChaosEngine
from notears.config import load_config
from notears.detection.validator import DetectionValidator
from notears.recover import recover_lab
from notears.report import print_chaos_summary, print_validation_summary, write_report
from notears.safety import SafetyGate

app = typer.Typer(
    name="notears",
    help="NoTears — chaos engineering + detection validation for homelabs",
    no_args_is_help=True,
    add_completion=False,
)
chaos_app = typer.Typer(help="Chaos — inject faults (dry-run by default)")
detect_app = typer.Typer(help="Detect — prove monitoring saw the fault")
app.add_typer(chaos_app, name="chaos")
app.add_typer(detect_app, name="detect")

console = Console()


def _die_safety(exc: Exception) -> None:
    console.print(f"[red]Safety block:[/] {exc}")
    raise typer.Exit(1) from exc


def _load(ctx: typer.Context) -> tuple:
    config_path: Path = ctx.obj["config"]
    if not config_path.exists():
        console.print(f"[red]Missing config:[/] {config_path}")
        console.print("Copy config.example.yaml -> config.yaml and edit.")
        raise typer.Exit(1)
    try:
        cfg = load_config(config_path)
        live = bool(ctx.obj["live"])
        gate = SafetyGate(cfg, live=live)
        if live:
            gate.require_live_confirmation(ctx.obj.get("confirm"))
        engine = ChaosEngine(cfg, gate, config_path.parent)
        return cfg, gate, engine, config_path.parent
    except PermissionError as exc:
        _die_safety(exc)
        raise  # unreachable
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Config/load error:[/] {exc}")
        raise typer.Exit(1) from exc


@app.callback()
def main(
    ctx: typer.Context,
    config: Path = typer.Option(
        Path("config.yaml"),
        "--config",
        "-c",
        exists=False,
        help="Path to config.yaml",
    ),
    live: bool = typer.Option(
        False,
        "--live",
        help="Actually mutate the lab (default is dry-run / no changes)",
    ),
    confirm: Optional[str] = typer.Option(
        None,
        "--confirm",
        help="Must match safety.confirm_phrase when using --live",
    ),
) -> None:
    ctx.ensure_object(dict)
    ctx.obj["config"] = config
    ctx.obj["live"] = live
    ctx.obj["confirm"] = confirm
    if live and not confirm:
        console.print(
            "[red]Refusing --live without --confirm.[/] "
            "Homelab will not be modified."
        )
        raise typer.Exit(1)


@app.command("version")
def version() -> None:
    console.print(__version__)


@app.command("doctor")
def doctor(ctx: typer.Context) -> None:
    """Check config, Docker, SSH keys, Prometheus, Alertmanager, safety posture."""
    cfg, gate, engine, config_dir = _load(ctx)
    table = Table(title="Doctor")
    table.add_column("Check")
    table.add_column("Status")

    table.add_row("config", f"ok ({ctx.obj['config']})")
    table.add_row("mode", "DRY-RUN (safe)" if gate.dry_run else "[red]LIVE[/]")
    table.add_row("protect_control_plane", str(cfg.safety.protect_control_plane))
    table.add_row("deny_containers", ", ".join(cfg.safety.deny_containers) or "(none)")
    table.add_row("deny_hosts", ", ".join(cfg.safety.deny_hosts) or "(none)")
    table.add_row(
        "duration_clamp",
        f"{cfg.safety.min_duration_seconds}-{cfg.safety.max_duration_seconds}s",
    )
    table.add_row("containers", str(len(cfg.targets.containers)))
    table.add_row("hosts", str(len(cfg.targets.hosts)))
    table.add_row("actions", ", ".join(engine.list_actions()))

    safe_c = [c.name for c in cfg.targets.containers if gate.container_is_safe(c)]
    table.add_row("eligible_kill_targets", ", ".join(safe_c) or "(none)")

    try:
        from notears.executil import docker

        ps = docker("ps", "--format", "{{.Names}}", check=True)
        names = {n.strip() for n in ps.stdout.splitlines() if n.strip()}
        for c in cfg.targets.containers:
            table.add_row(f"docker:{c.name}", "up" if c.name in names else "MISSING")
    except Exception as exc:  # noqa: BLE001
        table.add_row("docker", f"error: {exc}")

    from notears.config import resolve_path

    for h in cfg.targets.hosts:
        key = resolve_path(config_dir, h.ssh_key)
        table.add_row(
            f"ssh_key:{h.name}",
            "ok" if key and key.exists() else f"missing ({h.ssh_key})",
        )

    from notears.detection.probes import AlertmanagerProbe, PrometheusProbe

    prom = PrometheusProbe(cfg.monitoring.prometheus_url)
    am = AlertmanagerProbe(cfg.monitoring.alertmanager_api)
    table.add_row(
        "prometheus",
        "ok" if prom.health() else f"down ({cfg.monitoring.prometheus_url})",
    )
    table.add_row(
        "alertmanager",
        "ok" if am.health() else f"down/unreachable ({cfg.monitoring.alertmanager_api})",
    )

    from notears.detection.scenarios import load_scenarios

    scenarios = load_scenarios(config_dir / cfg.detection.scenarios_dir)
    table.add_row("scenarios", str(len(scenarios)))

    # Optional companion: sneaky-boi secret scan on sibling lab + this config dir.
    table.add_row("sneaky-boi", _doctor_sneaky_boi(config_dir))

    console.print(table)


def _doctor_sneaky_boi(config_dir: Path) -> str:
    """Run sneaky-boi if installed; never fail doctor hard — report status only."""
    import shutil
    import subprocess

    lab = (config_dir / "../small-homelab-boi").resolve()
    targets: list[str] = [str(config_dir)]
    if lab.is_dir():
        for sub in ("ansible", "docker"):
            p = lab / sub
            if p.is_dir():
                targets.append(str(p))

    exe = shutil.which("sneaky-boi")
    cmd: list[str]
    if exe:
        cmd = [exe, *targets, "--only", "env,compose,ansible,k8s,generic", "--no-fail", "-q"]
    else:
        try:
            import sneaky_boi  # noqa: F401
        except ImportError:
            return "not installed (optional — https://github.com/thearrowoftime/sneaky-boi)"
        cmd = [
            sys.executable,
            "-m",
            "sneaky_boi",
            *targets,
            "--only",
            "env,compose,ansible,k8s,generic",
            "--no-fail",
            "-q",
        ]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except OSError as exc:
        return f"error: {exc}"

    # With --no-fail, exit 0 always when the tool ran; parse stderr for findings count.
    combined = (result.stderr or "") + (result.stdout or "")
    if result.returncode == 2:
        return f"error (exit 2): {combined.strip()[:120] or 'see sneaky-boi output'}"
    if "Found " in combined and "potential secret" in combined:
        # Extract first line that mentions findings.
        for line in combined.splitlines():
            if "potential secret" in line:
                return f"[yellow]{line.strip()}[/]"
        return "[yellow]findings present — run sneaky-boi manually[/]"
    if "No secrets detected" in combined or result.returncode == 0:
        return "ok (no secrets detected)"
    return f"ran (exit {result.returncode})"


@app.command("recover")
def recover_cmd(ctx: typer.Context) -> None:
    """Best-effort heal after interrupted chaos (start containers, DNS, ifaces, iptables)."""
    cfg, gate, _, config_dir = _load(ctx)
    console.print(
        "[yellow]recover[/] mode="
        + ("DRY-RUN" if gate.dry_run else "LIVE")
    )
    steps = recover_lab(cfg, config_dir, dry_run=gate.dry_run)
    console.print(f"Completed {len(steps)} recover step(s).")
    if gate.dry_run:
        console.print(
            "Re-run with --live --confirm '...' to actually apply recover actions."
        )


@chaos_app.command("list-actions")
def chaos_list_actions(ctx: typer.Context) -> None:
    _, _, engine, _ = _load(ctx)
    for name in engine.list_actions():
        console.print(f"- {name}")


@chaos_app.command("once")
def chaos_once(
    ctx: typer.Context,
    action: Optional[str] = typer.Option(None, "--action", "-a", help="Action name"),
    target: Optional[str] = typer.Option(
        None, "--target", "-t", help="Container, host, host:service, host:iface, ..."
    ),
    duration: Optional[int] = typer.Option(None, "--duration", "-d", help="Seconds (clamped)"),
) -> None:
    """Run a single chaos event (random if --action omitted). Default: dry-run."""
    cfg, _, engine, config_dir = _load(ctx)
    try:
        result = engine.run_once(action, target=target, duration=duration)
    except PermissionError as exc:
        _die_safety(exc)
        return
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Chaos error:[/] {exc}")
        raise typer.Exit(2) from exc

    payload = {
        "started_at": result.started_at,
        "ended_at": result.ended_at,
        "dry_run": result.dry_run,
        "ok_count": 1 if result.ok else 0,
        "fail_count": 0 if result.ok else 1,
        "actions": [result.to_dict()],
    }
    path = write_report(config_dir / cfg.detection.reports_dir, "chaos-once", payload)
    print_chaos_summary(payload)
    console.print(f"Report: {path}")
    if not result.ok:
        raise typer.Exit(2)


@chaos_app.command("run")
def chaos_run(
    ctx: typer.Context,
    count: int = typer.Option(5, "--count", "-n", help="Number of random events"),
    action: Optional[str] = typer.Option(None, "--action", "-a"),
    duration: Optional[int] = typer.Option(None, "--duration", "-d"),
) -> None:
    """Run a chaos session with multiple random (or fixed) events. Default: dry-run."""
    cfg, _, engine, config_dir = _load(ctx)
    try:
        report = engine.run_session(count=count, action_name=action, duration=duration)
    except PermissionError as exc:
        _die_safety(exc)
        return
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Chaos error:[/] {exc}")
        raise typer.Exit(2) from exc

    payload = report.to_dict()
    path = write_report(config_dir / cfg.detection.reports_dir, "chaos-session", payload)
    print_chaos_summary(payload)
    console.print(f"Report: {path}")
    if payload["fail_count"]:
        raise typer.Exit(2)


@detect_app.command("list")
def detect_list(ctx: typer.Context) -> None:
    cfg, gate, engine, config_dir = _load(ctx)
    validator = DetectionValidator(cfg, gate, engine, config_dir)
    table = Table(title="Detection scenarios")
    table.add_column("ID")
    table.add_column("Name")
    table.add_column("Action")
    table.add_column("Expectations")
    for s in validator.load_all():
        table.add_row(s.id, s.name, s.action, str(len(s.expectations)))
    console.print(table)


@detect_app.command("run")
def detect_run(
    ctx: typer.Context,
    scenario: Optional[list[str]] = typer.Option(
        None, "--scenario", "-s", help="Scenario id (repeatable). Default: all."
    ),
) -> None:
    """Inject faults and verify Prometheus / Alertmanager detected them."""
    cfg, gate, engine, config_dir = _load(ctx)
    validator = DetectionValidator(cfg, gate, engine, config_dir)
    try:
        report = validator.run_all(scenario)
    except PermissionError as exc:
        _die_safety(exc)
        return
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]Detect error:[/] {exc}")
        raise typer.Exit(2) from exc

    payload = report.to_dict()
    path = write_report(config_dir / cfg.detection.reports_dir, "detection", payload)
    print_validation_summary(payload)
    console.print(f"Report: {path}")
    if report.failed:
        raise typer.Exit(2)


if __name__ == "__main__":
    app()
