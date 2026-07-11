from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console

from notears.chaos.actions import (
    BreakDnsAction,
    DisableInterfaceAction,
    IsolateHostAction,
    KillContainerAction,
    RestartServiceAction,
)
from notears.chaos.base import ActionResult, ChaosAction
from notears.config import AppConfig, HostTarget, clamp_duration, resolve_path
from notears.safety import SafetyGate

console = Console()


@dataclass
class ChaosSessionReport:
    started_at: str
    ended_at: str | None = None
    dry_run: bool = True
    actions: list[ActionResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "dry_run": self.dry_run,
            "action_count": len(self.actions),
            "ok_count": sum(1 for a in self.actions if a.ok),
            "fail_count": sum(1 for a in self.actions if not a.ok),
            "actions": [a.to_dict() for a in self.actions],
        }


class ChaosEngine:
    """NoTears chaos engine — picks and runs fault injections inside a test window."""

    def __init__(self, config: AppConfig, gate: SafetyGate, config_dir: Path):
        self.config = config
        self.gate = gate
        self.config_dir = config_dir

    def list_actions(self) -> list[str]:
        return list(self.config.chaos.action_weights.keys())

    def build_action(
        self,
        action_name: str,
        *,
        target: str | None = None,
        duration: int | None = None,
    ) -> ChaosAction:
        raw = duration if duration is not None else self.config.safety.default_duration_seconds
        duration = clamp_duration(raw, self.config.safety)
        builders = {
            "kill_container": self._build_kill_container,
            "restart_service": self._build_restart_service,
            "disable_interface": self._build_disable_interface,
            "break_dns": self._build_break_dns,
            "isolate_host": self._build_isolate_host,
        }
        if action_name not in builders:
            raise ValueError(f"Unknown action: {action_name}")
        return builders[action_name](target=target, duration=duration)

    def run_once(
        self,
        action_name: str | None = None,
        *,
        target: str | None = None,
        duration: int | None = None,
    ) -> ActionResult:
        self.gate.assert_window()
        if not self.gate.dry_run:
            self.gate.assert_can_mutate()
        name = action_name or self._pick_action_name()
        action = self.build_action(name, target=target, duration=duration)
        self.gate.acquire_slot(action.action_id)
        try:
            console.print(
                f"[bold]Chaos[/] {action.name} -> [yellow]{action.target_label}[/] "
                f"({action.duration_seconds}s)"
            )
            return action.run(dry_run=self.gate.dry_run)
        finally:
            self.gate.release_slot(action.action_id)

    def run_session(
        self,
        *,
        count: int = 5,
        action_name: str | None = None,
        duration: int | None = None,
    ) -> ChaosSessionReport:
        self.gate.assert_window()
        report = ChaosSessionReport(
            started_at=datetime.now(timezone.utc).isoformat(),
            dry_run=self.gate.dry_run,
        )
        for i in range(count):
            console.rule(f"Chaos event {i + 1}/{count}")
            result = self.run_once(action_name, duration=duration)
            report.actions.append(result)
            if i < count - 1:
                pause = random.randint(
                    self.config.chaos.interval_seconds_min,
                    self.config.chaos.interval_seconds_max,
                )
                if self.gate.dry_run:
                    pause = min(pause, 2)
                console.print(f"[dim]sleeping {pause}s before next event...[/]")
                time.sleep(pause)
        report.ended_at = datetime.now(timezone.utc).isoformat()
        return report

    def _pick_action_name(self) -> str:
        weights = self.config.chaos.action_weights
        names = list(weights.keys())
        w = [max(0.0, float(weights[n])) for n in names]
        if sum(w) <= 0:
            raise RuntimeError("All action weights are zero")
        return random.choices(names, weights=w, k=1)[0]

    def _weighted_choice(self, items: list[Any], weight_attr: str = "chaos_weight") -> Any:
        weights = [max(0.0, float(getattr(i, weight_attr, 1.0))) for i in items]
        if not items or sum(weights) <= 0:
            raise RuntimeError("No eligible targets with positive weight")
        return random.choices(items, weights=weights, k=1)[0]

    def _host_key(self, host: HostTarget) -> Path | None:
        return resolve_path(self.config_dir, host.ssh_key)

    def _eligible_hosts(self, action: str) -> list[HostTarget]:
        return [h for h in self.config.targets.hosts if self.gate.host_is_safe(h, action)]

    def _pick_host(self, action: str, target: str | None) -> HostTarget:
        hosts = self._eligible_hosts(action)
        if target:
            for h in hosts:
                if h.name == target:
                    return h
            # Explicit target requested but blocked — fail closed, never bypass.
            raise PermissionError(
                f"Host '{target}' not eligible for {action} "
                f"(deny-list / protect_control_plane / allow_actions)"
            )
        if not hosts:
            raise RuntimeError(f"No eligible hosts for action {action}")
        return self._weighted_choice(hosts)

    def _build_kill_container(self, target: str | None, duration: int) -> ChaosAction:
        containers = [c for c in self.config.targets.containers if self.gate.container_is_safe(c)]
        if target:
            chosen = next((c for c in containers if c.name == target), None)
            if not chosen:
                raise PermissionError(
                    f"Container '{target}' not eligible "
                    "(deny-list / protect_control_plane / zero weight)"
                )
        else:
            if not containers:
                raise RuntimeError("No eligible containers for kill_container")
            chosen = self._weighted_choice(containers)
        return KillContainerAction(chosen.name, duration_seconds=duration)

    def _build_restart_service(self, target: str | None, duration: int) -> ChaosAction:
        host_name = None
        service = None
        if target and ":" in target:
            host_name, service = target.split(":", 1)
        elif target:
            host_name = target
        host = self._pick_host("restart_service", host_name)
        if not host.services:
            raise RuntimeError(f"Host {host.name} has no services configured")
        if service:
            if service not in host.services:
                raise ValueError(f"Service '{service}' not listed for {host.name}")
            self.gate.assert_service_allowed(service)
        else:
            candidates = [s for s in host.services if s not in self.config.safety.deny_services]
            if not candidates:
                raise RuntimeError(f"No allowed services on {host.name}")
            service = random.choice(candidates)
        return RestartServiceAction(
            host, service, self._host_key(host), duration_seconds=min(duration, 30)
        )

    def _build_disable_interface(self, target: str | None, duration: int) -> ChaosAction:
        host_name = None
        iface = None
        if target and ":" in target:
            host_name, iface = target.split(":", 1)
        elif target:
            host_name = target
        host = self._pick_host("disable_interface", host_name)
        if not host.interfaces:
            raise RuntimeError(f"Host {host.name} has no interfaces configured")
        iface = iface or random.choice(host.interfaces)
        return DisableInterfaceAction(
            host, iface, self._host_key(host), duration_seconds=duration
        )

    def _build_break_dns(self, target: str | None, duration: int) -> ChaosAction:
        host = self._pick_host("break_dns", target)
        return BreakDnsAction(host, self._host_key(host), duration_seconds=duration)

    def _build_isolate_host(self, target: str | None, duration: int) -> ChaosAction:
        executors = self._eligible_hosts("isolate_host")
        isolate_targets = [
            t
            for t in self.config.targets.isolate_targets
            if t.lower() not in {d.lower() for d in self.config.safety.deny_isolate_targets}
        ]
        if not isolate_targets:
            raise RuntimeError("No allowed isolate_targets configured")
        if target and ":" in target:
            exec_name, iso = target.split(":", 1)
            self.gate.assert_isolate_target_allowed(iso)
            executor = self._pick_host("isolate_host", exec_name)
            isolate = iso
        elif target:
            self.gate.assert_isolate_target_allowed(target)
            isolate = target
            candidates = [h for h in executors if h.name != target]
            if not (candidates or executors):
                raise RuntimeError("No eligible executors for isolate_host")
            executor = self._weighted_choice(candidates or executors)
        else:
            if not executors:
                raise RuntimeError("No eligible executors for isolate_host")
            executor = self._weighted_choice(executors)
            choices = [t for t in isolate_targets if t != executor.name]
            isolate = random.choice(choices or isolate_targets)
            self.gate.assert_isolate_target_allowed(isolate)
        return IsolateHostAction(
            executor, isolate, self._host_key(executor), duration_seconds=duration
        )
