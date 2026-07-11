from __future__ import annotations

from pathlib import Path

from notears.chaos.base import ChaosAction
from notears.config import HostTarget
from notears.executil import shell_quote, ssh_exec


class DisableInterfaceAction(ChaosAction):
    """Bring a network interface down, then back up."""

    name = "disable_interface"

    def __init__(
        self,
        host: HostTarget,
        interface: str,
        key: Path | None,
        duration_seconds: int = 60,
    ):
        super().__init__(duration_seconds)
        self.host = host
        self.interface = interface
        self.key = key

    @property
    def target_label(self) -> str:
        return f"{self.host.name}:{self.interface}"

    def _ssh(self, remote: str) -> str:
        result = ssh_exec(
            host=self.host.ssh_host,
            port=self.host.ssh_port,
            user=self.host.ssh_user,
            key=self.key,
            remote_command=remote,
            timeout=90,
        )
        return (result.stdout or result.stderr).strip()

    def inject(self) -> str:
        iface = shell_quote(self.interface)
        # Schedule auto-restore via `at`/`sleep` background so we can recover
        # even if SSH dies after link-down. Also restore() will try again.
        duration = int(self.duration_seconds)
        remote = (
            f"sudo ip link set {iface} down; "
            f"nohup bash -c 'sleep {duration + 15}; sudo ip link set {iface} up' "
            f">/tmp/chaos-iface-restore.log 2>&1 &"
        )
        self._ssh(remote)
        return f"disabled interface {self.interface} on {self.host.name} for ~{duration}s"

    def restore(self) -> str:
        iface = shell_quote(self.interface)
        out = self._ssh(f"sudo ip link set {iface} up; ip link show {iface} | head -n1")
        return f"re-enabled {self.interface} on {self.host.name}: {out}"
