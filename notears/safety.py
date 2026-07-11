from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from rich.console import Console

from notears.config import AppConfig, ContainerTarget, HostTarget

console = Console(stderr=True)

CONTROL_PLANE_ROLES = {"server", "control-plane", "control_plane"}


@dataclass
class SafetyGate:
    """Central blast-radius and dry-run enforcement."""

    config: AppConfig
    live: bool = False
    confirmed: bool = False
    _active: list[str] = field(default_factory=list)

    @property
    def dry_run(self) -> bool:
        # Mutations only happen with explicit --live (plus confirm phrase).
        return not self.live

    def assert_window(self, when: datetime | None = None) -> None:
        windows = self.config.safety.allowed_windows
        if not windows:
            return
        when = when or datetime.now()
        if any(w.contains(when) for w in windows):
            return
        raise PermissionError(
            f"Outside allowed chaos window at {when.strftime('%a %H:%M')}. "
            "Adjust safety.allowed_windows or wait."
        )

    def require_live_confirmation(self, phrase: str | None) -> None:
        if self.dry_run:
            return
        expected = self.config.safety.confirm_phrase
        if not phrase or phrase != expected:
            raise PermissionError(
                f"Live mode requires --confirm '{expected}'. "
                "Refusing to mutate the homelab."
            )
        self.confirmed = True

    def assert_can_mutate(self) -> None:
        """Call immediately before any real inject."""
        if self.dry_run:
            raise PermissionError("Refusing mutate in dry-run mode")
        if not self.confirmed:
            raise PermissionError("Live confirmation missing — refuse mutate")

    def assert_container_allowed(self, name: str, *, role: str | None = None) -> None:
        if name in self.config.safety.deny_containers:
            raise PermissionError(f"Container '{name}' is deny-listed")
        if self.config.safety.protect_control_plane and role in CONTROL_PLANE_ROLES:
            raise PermissionError(
                f"Container '{name}' is control-plane (role={role}); "
                "protect_control_plane=true"
            )

    def assert_host_allowed(self, name: str, *, role: str | None = None) -> None:
        if name in self.config.safety.deny_hosts:
            raise PermissionError(f"Host '{name}' is deny-listed")
        if self.config.safety.protect_control_plane and role in CONTROL_PLANE_ROLES:
            raise PermissionError(
                f"Host '{name}' is control-plane (role={role}); "
                "protect_control_plane=true"
            )

    def assert_service_allowed(self, name: str) -> None:
        if name in self.config.safety.deny_services:
            raise PermissionError(f"Service '{name}' is deny-listed")

    def assert_isolate_target_allowed(self, target: str) -> None:
        denied = {t.lower() for t in self.config.safety.deny_isolate_targets}
        if target.lower() in denied:
            raise PermissionError(f"Isolate target '{target}' is deny-listed")
        # Block obvious self/host loopbacks and control-plane names.
        if self.config.safety.protect_control_plane:
            if target.lower() in {"master", "homelab-master"}:
                raise PermissionError(
                    f"Refusing to isolate control-plane target '{target}'"
                )

    def container_is_safe(self, container: ContainerTarget) -> bool:
        try:
            self.assert_container_allowed(container.name, role=container.role)
            return container.chaos_weight > 0
        except PermissionError:
            return False

    def host_is_safe(self, host: HostTarget, action: str) -> bool:
        try:
            # Control-plane hosts may still allow a narrow allow_actions list
            # (e.g. restart_service on non-k3s), but network faults stay blocked
            # when protect_control_plane is on.
            if (
                self.config.safety.protect_control_plane
                and host.role in CONTROL_PLANE_ROLES
                and action in {"disable_interface", "break_dns", "isolate_host", "kill_container"}
            ):
                return False
            if host.name in self.config.safety.deny_hosts and action != "restart_service":
                # deny_hosts blocks everything including restart unless removed from list
                return False
            if host.name in self.config.safety.deny_hosts:
                return False
            if host.allow_actions is not None and action not in host.allow_actions:
                return False
            return host.chaos_weight > 0
        except PermissionError:
            return False

    def acquire_slot(self, action_id: str) -> None:
        limit = self.config.safety.max_concurrent_actions
        if len(self._active) >= limit:
            raise PermissionError(
                f"Max concurrent actions ({limit}) reached; active={self._active}"
            )
        self._active.append(action_id)

    def release_slot(self, action_id: str) -> None:
        if action_id in self._active:
            self._active.remove(action_id)

    def run_or_simulate(self, description: str, mutate: Callable[[], None]) -> str:
        mode = "DRY-RUN" if self.dry_run else "LIVE"
        console.print(f"[bold cyan][{mode}][/] {description}")
        if self.dry_run:
            return f"simulated: {description}"
        self.assert_can_mutate()
        mutate()
        return f"executed: {description}"
