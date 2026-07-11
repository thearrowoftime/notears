from __future__ import annotations

from pathlib import Path

from notears.chaos.base import ChaosAction
from notears.config import HostTarget
from notears.executil import shell_quote, ssh_exec

CHAIN = "notears"


class IsolateHostAction(ChaosAction):
    """Drop traffic to a target host/CIDR from an executor host via iptables."""

    name = "isolate_host"

    def __init__(
        self,
        executor: HostTarget,
        isolate_target: str,
        key: Path | None,
        duration_seconds: int = 90,
    ):
        super().__init__(duration_seconds)
        self.executor = executor
        self.isolate_target = isolate_target
        self.key = key

    @property
    def target_label(self) -> str:
        return f"{self.executor.name}->X->{self.isolate_target}"

    def _ssh(self, remote: str, timeout: int = 60) -> str:
        result = ssh_exec(
            host=self.executor.ssh_host,
            port=self.executor.ssh_port,
            user=self.executor.ssh_user,
            key=self.key,
            remote_command=remote,
            timeout=timeout,
        )
        return (result.stdout or result.stderr).strip()

    def inject(self) -> str:
        target = shell_quote(self.isolate_target)
        duration = int(self.duration_seconds)
        # Resolve hostname if needed; iptables accepts IP or uses getent.
        remote = f"""
set -e
DEST={target}
if ! echo "$DEST" | grep -Eq '^[0-9./]+$'; then
  DEST=$(getent hosts "$DEST" | awk '{{print $1}}' | head -n1)
  if [ -z "$DEST" ]; then echo "cannot resolve target"; exit 1; fi
fi
sudo iptables -N {CHAIN} 2>/dev/null || true
# Ensure jump from OUTPUT exists once
sudo iptables -C OUTPUT -j {CHAIN} 2>/dev/null || sudo iptables -I OUTPUT -j {CHAIN}
sudo iptables -I {CHAIN} -d "$DEST" -j DROP
# Safety auto-flush
nohup bash -c 'sleep {duration + 15}; sudo iptables -F {CHAIN} 2>/dev/null || true' >/tmp/chaos-isolate-restore.log 2>&1 &
echo "isolated $DEST"
"""
        out = self._ssh(remote)
        return f"isolated {self.isolate_target} from {self.executor.name}: {out}"

    def restore(self) -> str:
        remote = f"sudo iptables -F {CHAIN} 2>/dev/null || true; echo flushed-{CHAIN}"
        out = self._ssh(remote)
        return f"removed isolation on {self.executor.name}: {out}"
