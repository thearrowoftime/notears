from __future__ import annotations

from pathlib import Path

from rich.console import Console

from notears.config import AppConfig, resolve_path
from notears.executil import docker, ssh_exec

console = Console()
CHAIN = "notears"


def recover_lab(config: AppConfig, config_dir: Path, *, dry_run: bool = True) -> list[str]:
    """Best-effort heal: start containers, flush chaos iptables, restore DNS/ifaces."""
    steps: list[str] = []

    for container in config.targets.containers:
        msg = f"docker start {container.name}"
        if dry_run:
            steps.append(f"(dry-run) {msg}")
            continue
        result = docker("start", container.name, check=False)
        status = "ok" if result.ok else f"warn:{result.stderr.strip()[:80]}"
        steps.append(f"{msg} -> {status}")

    for host in config.targets.hosts:
        key = resolve_path(config_dir, host.ssh_key)
        remote = f"""
set +e
# DNS
if [ -f /etc/resolv.conf.chaos-bak ]; then
  sudo mv /etc/resolv.conf.chaos-bak /etc/resolv.conf
  echo dns-restored
fi
# Interfaces
for iface in {' '.join(host.interfaces) or 'eth0'}; do
  sudo ip link set "$iface" up 2>/dev/null
done
# iptables chaos chain
sudo iptables -F {CHAIN} 2>/dev/null
sudo iptables -D OUTPUT -j {CHAIN} 2>/dev/null
sudo iptables -X {CHAIN} 2>/dev/null
echo recovered-{host.name}
"""
        if dry_run:
            steps.append(f"(dry-run) ssh recover {host.name}")
            continue
        try:
            out = ssh_exec(
                host=host.ssh_host,
                port=host.ssh_port,
                user=host.ssh_user,
                key=key,
                remote_command=remote,
                check=False,
                timeout=45,
            )
            steps.append(f"ssh recover {host.name} -> {(out.stdout or out.stderr).strip()}")
        except Exception as exc:  # noqa: BLE001
            steps.append(f"ssh recover {host.name} -> error: {exc}")

    for line in steps:
        console.print(line)
    return steps
