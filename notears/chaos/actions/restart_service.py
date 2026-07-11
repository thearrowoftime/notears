from __future__ import annotations

from pathlib import Path

from notears.chaos.base import ChaosAction
from notears.config import HostTarget
from notears.executil import shell_quote, ssh_exec


class RestartServiceAction(ChaosAction):
    """systemctl restart a service on a lab host (via SSH)."""

    name = "restart_service"

    def __init__(
        self,
        host: HostTarget,
        service: str,
        key: Path | None,
        duration_seconds: int = 30,
    ):
        super().__init__(duration_seconds)
        self.host = host
        self.service = service
        self.key = key

    @property
    def target_label(self) -> str:
        return f"{self.host.name}:{self.service}"

    def _ssh(self, remote: str) -> str:
        result = ssh_exec(
            host=self.host.ssh_host,
            port=self.host.ssh_port,
            user=self.host.ssh_user,
            key=self.key,
            remote_command=remote,
        )
        return (result.stdout or result.stderr).strip()

    def inject(self) -> str:
        svc = shell_quote(self.service)
        out = self._ssh(f"sudo systemctl restart {svc} && systemctl is-active {svc}")
        return f"restarted {self.service} on {self.host.name}: {out}"

    def restore(self) -> str:
        # Restart is already a pulse; ensure service is active afterwards.
        svc = shell_quote(self.service)
        out = self._ssh(f"sudo systemctl start {svc} && systemctl is-active {svc}")
        return f"ensured {self.service} active on {self.host.name}: {out}"
