from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console

from notears.chaos.engine import ChaosEngine
from notears.config import AppConfig
from notears.detection.probes import AlertmanagerProbe, PrometheusProbe
from notears.detection.scenarios import Expectation, Scenario, load_scenarios
from notears.safety import SafetyGate

console = Console()


@dataclass
class ExpectationResult:
    expectation: Expectation
    detected: bool
    first_seen_at: str | None = None
    latency_seconds: float | None = None
    detail: str = ""
    samples: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.expectation.kind,
            "description": self.expectation.description
            or self.expectation.alertname
            or self.expectation.promql,
            "detected": self.detected,
            "first_seen_at": self.first_seen_at,
            "latency_seconds": self.latency_seconds,
            "detail": self.detail,
        }


@dataclass
class ScenarioRunResult:
    scenario_id: str
    scenario_name: str
    started_at: str
    ended_at: str | None = None
    chaos_ok: bool = False
    chaos_detail: str = ""
    expectations: list[ExpectationResult] = field(default_factory=list)
    passed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "scenario_id": self.scenario_id,
            "scenario_name": self.scenario_name,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "chaos_ok": self.chaos_ok,
            "chaos_detail": self.chaos_detail,
            "passed": self.passed,
            "expectations": [e.to_dict() for e in self.expectations],
        }


@dataclass
class ValidationReport:
    started_at: str
    ended_at: str | None = None
    dry_run: bool = True
    results: list[ScenarioRunResult] = field(default_factory=list)

    @property
    def passed(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if not r.passed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "dry_run": self.dry_run,
            "passed": self.passed,
            "failed": self.failed,
            "results": [r.to_dict() for r in self.results],
        }


class DetectionValidator:
    """Detection Validation Monkey - inject fault, assert monitoring saw it."""

    def __init__(
        self,
        config: AppConfig,
        gate: SafetyGate,
        engine: ChaosEngine,
        config_dir: Path,
    ):
        self.config = config
        self.gate = gate
        self.engine = engine
        self.config_dir = config_dir
        self.prom = PrometheusProbe(
            config.monitoring.prometheus_url,
            timeout=config.monitoring.query_timeout_seconds,
        )
        self.am = AlertmanagerProbe(
            config.monitoring.alertmanager_api,
            timeout=config.monitoring.query_timeout_seconds,
        )

    def load_all(self) -> list[Scenario]:
        scenarios_dir = self.config_dir / self.config.detection.scenarios_dir
        return load_scenarios(scenarios_dir)

    def run_scenario(self, scenario: Scenario) -> ScenarioRunResult:
        started = datetime.now(timezone.utc)
        result = ScenarioRunResult(
            scenario_id=scenario.id,
            scenario_name=scenario.name,
            started_at=started.isoformat(),
        )
        console.rule(f"Scenario: {scenario.id} - {scenario.name}")
        console.print(scenario.description or "")

        # 1) Inject chaos (action.run already sleeps duration then restores).
        #    For detection we need to poll DURING the fault window, so we
        #    inject manually with a shorter internal sleep handled here.
        action = self.engine.build_action(
            scenario.action,
            target=scenario.target,
            duration=scenario.duration_seconds,
        )
        self.gate.acquire_slot(action.action_id)
        injected = False
        try:
            if self.gate.dry_run:
                result.chaos_ok = True
                result.chaos_detail = (
                    f"(dry-run) would run {scenario.action} on {action.target_label}"
                )
                console.print(f"[cyan]{result.chaos_detail}[/]")
                for exp in scenario.expectations:
                    er = self._check_once(exp)
                    er.detail = f"(dry-run probe) {er.detail}"
                    result.expectations.append(er)
                result.passed = True
                return result

            self.gate.assert_can_mutate()
            console.print(
                f"[bold red]INJECT[/] {action.name} -> {action.target_label}"
            )
            inject_detail = action.inject()
            injected = True
            result.chaos_ok = True
            result.chaos_detail = inject_detail
            inject_time = time.monotonic()

            timeout = (
                scenario.detection_timeout_seconds
                or self.config.monitoring.detection_timeout_seconds
            )
            # Never hold a fault longer than the safety ceiling.
            from notears.config import clamp_duration

            hold_for = clamp_duration(scenario.duration_seconds, self.config.safety)
            poll = self.config.monitoring.poll_interval_seconds
            pending = list(scenario.expectations)
            found: dict[int, ExpectationResult] = {}

            deadline = inject_time + min(timeout, hold_for)
            while pending and time.monotonic() < deadline:
                still: list[Expectation] = []
                for exp in pending:
                    er = self._check_once(exp)
                    if er.detected:
                        er.latency_seconds = round(time.monotonic() - inject_time, 1)
                        er.first_seen_at = datetime.now(timezone.utc).isoformat()
                        found[id(exp)] = er
                        console.print(
                            f"[green]DETECTED[/] {er.to_dict()['description']} "
                            f"in {er.latency_seconds}s"
                        )
                    else:
                        still.append(exp)
                pending = still
                if pending:
                    time.sleep(poll)

            for exp in scenario.expectations:
                if id(exp) in found:
                    result.expectations.append(found[id(exp)])
                else:
                    miss = ExpectationResult(
                        expectation=exp,
                        detected=False,
                        detail="not observed before timeout",
                    )
                    result.expectations.append(miss)
                    console.print(f"[red]MISS[/] {miss.to_dict()['description']}")

            elapsed = time.monotonic() - inject_time
            remaining = max(0, hold_for - elapsed)
            if remaining:
                console.print(
                    f"[dim]holding fault {remaining:.0f}s more, then restore...[/]"
                )
                time.sleep(remaining)

            result.passed = bool(scenario.expectations) and all(
                e.detected for e in result.expectations
            )
        except Exception as exc:  # noqa: BLE001
            result.chaos_ok = False
            result.chaos_detail = str(exc)
            result.passed = False
            console.print(f"[red]Scenario error:[/] {exc}")
        finally:
            if injected:
                try:
                    restore_detail = action.restore_with_retry()
                    result.chaos_detail = (
                        f"{result.chaos_detail} | {restore_detail}"
                        if result.chaos_detail
                        else restore_detail
                    )
                except Exception as restore_exc:  # noqa: BLE001
                    console.print(f"[red]RESTORE FAILED:[/] {restore_exc}")
                    result.chaos_detail = f"{result.chaos_detail} | restore failed: {restore_exc}"
                    result.passed = False
            self.gate.release_slot(action.action_id)
            result.ended_at = datetime.now(timezone.utc).isoformat()
        return result

    def run_all(self, scenario_ids: list[str] | None = None) -> ValidationReport:
        report = ValidationReport(
            started_at=datetime.now(timezone.utc).isoformat(),
            dry_run=self.gate.dry_run,
        )
        scenarios = self.load_all()
        if scenario_ids:
            wanted = set(scenario_ids)
            scenarios = [s for s in scenarios if s.id in wanted]
            missing = wanted - {s.id for s in scenarios}
            if missing:
                raise ValueError(f"Unknown scenario ids: {sorted(missing)}")
        if not scenarios:
            raise RuntimeError("No scenarios found - add YAML files under scenarios/")

        for scenario in scenarios:
            report.results.append(self.run_scenario(scenario))
        report.ended_at = datetime.now(timezone.utc).isoformat()
        return report

    def _check_once(self, exp: Expectation) -> ExpectationResult:
        if exp.kind == "prometheus":
            return self._check_prometheus(exp)
        if exp.kind == "alertmanager":
            return self._check_alertmanager(exp)
        return ExpectationResult(
            expectation=exp, detected=False, detail=f"unknown kind {exp.kind}"
        )

    def _check_prometheus(self, exp: Expectation) -> ExpectationResult:
        if not exp.promql:
            return ExpectationResult(
                expectation=exp, detected=False, detail="missing promql"
            )
        try:
            results = self.prom.query(exp.promql)
            if not results:
                return ExpectationResult(
                    expectation=exp, detected=False, detail="no series", samples=[]
                )
            if exp.min_value is not None:
                value = float(results[0]["value"][1])
                ok = value >= exp.min_value
                return ExpectationResult(
                    expectation=exp,
                    detected=ok,
                    detail=f"value={value} min={exp.min_value}",
                    samples=results[:5],
                )
            return ExpectationResult(
                expectation=exp,
                detected=True,
                detail=f"{len(results)} series",
                samples=results[:5],
            )
        except Exception as exc:  # noqa: BLE001
            return ExpectationResult(
                expectation=exp, detected=False, detail=f"prom error: {exc}"
            )

    def _check_alertmanager(self, exp: Expectation) -> ExpectationResult:
        try:
            matches = self.am.find_alerts(alertname=exp.alertname, labels=exp.labels)
            if matches:
                names = [m.get("labels", {}).get("alertname") for m in matches]
                return ExpectationResult(
                    expectation=exp,
                    detected=True,
                    detail=f"alerts={names}",
                    samples=matches[:5],
                )
            return ExpectationResult(
                expectation=exp, detected=False, detail="no matching alerts"
            )
        except Exception as exc:  # noqa: BLE001
            return ExpectationResult(
                expectation=exp, detected=False, detail=f"am error: {exc}"
            )
