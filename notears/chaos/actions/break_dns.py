from __future__ import annotations

from pathlib import Path

from notears.chaos.base import ChaosAction
from notears.config import HostTarget
from notears.executil import ssh_exec

MARKER = "# notears-dns-break"


class BreakDnsAction(ChaosAction):
    """Point resolv.conf at a blackhole nameserver temporarily."""

    name = "break_dns"

    def __init__(
        self,
        host: HostTarget,
        key: Path | None,
        duration_seconds: int = 90,
        blackhole: str = "127.0.0.1",
    ):
        super().__init__(duration_seconds)
        self.host = host
        self.key = key
        self.blackhole = blackhole

    @property
    def target_label(self) -> str:
        return self.host.name

    def _ssh(self, remote: str, timeout: int = 60) -> str:
        result = ssh_exec(
            host=self.host.ssh_host,
            port=self.host.ssh_port,
            user=self.host.ssh_user,
            key=self.key,
            remote_command=remote,
            timeout=timeout,
        )
        return (result.stdout or result.stderr).strip()

    def inject(self) -> str:
        duration = int(self.duration_seconds)
        # Always refresh backup from the *current* good file if marker absent.
        remote = f"""
set -e
if ! grep -q '{MARKER}' /etc/resolv.conf 2>/dev/null; then
  sudo cp /etc/resolv.conf /etc/resolv.conf.chaos-bak
fi
printf '%s\\nnameserver {self.blackhole}\\n' '{MARKER}' | sudo tee /etc/resolv.conf >/dev/null
# Failsafe auto-restore (+15s buffer)
nohup bash -c 'sleep {duration + 15}; if [ -f /etc/resolv.conf.chaos-bak ]; then sudo mv /etc/resolv.conf.chaos-bak /etc/resolv.conf; fi' >/tmp/chaos-dns-restore.log 2>&1 &
echo ok
"""
        self._ssh(remote)
        return f"broke DNS on {self.host.name} -> nameserver {self.blackhole}"

    def restore(self) -> str:
        remote = f"""
if [ -f /etc/resolv.conf.chaos-bak ]; then
  sudo mv /etc/resolv.conf.chaos-bak /etc/resolv.conf
  echo restored-from-backup
elif grep -q '{MARKER}' /etc/resolv.conf 2>/dev/null; then
  echo 'nameserver 8.8.8.8' | sudo tee /etc/resolv.conf >/dev/null
  echo restored-fallback-8.8.8.8
else
  echo already-clean
fi
"""
        out = self._ssh(remote)
        return f"DNS restore on {self.host.name}: {out}"
