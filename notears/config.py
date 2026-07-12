from __future__ import annotations

from datetime import datetime, time
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator


class TimeWindow(BaseModel):
    start: str  # "HH:MM"
    end: str
    weekdays: list[int] = Field(default_factory=lambda: list(range(7)))

    def contains(self, when: datetime | None = None) -> bool:
        when = when or datetime.now()
        if when.weekday() not in self.weekdays:
            return False
        start_t = _parse_hhmm(self.start)
        end_t = _parse_hhmm(self.end)
        now_t = when.time().replace(second=0, microsecond=0)
        if start_t <= end_t:
            return start_t <= now_t < end_t
        # overnight window, e.g. 22:00-06:00
        return now_t >= start_t or now_t < end_t


class SafetyConfig(BaseModel):
    dry_run: bool = True
    allowed_windows: list[TimeWindow] = Field(default_factory=list)
    max_concurrent_actions: int = 1
    default_duration_seconds: int = 120
    # Hard ceiling - CLI/engine will clamp any longer request.
    max_duration_seconds: int = 300
    min_duration_seconds: int = 5
    # When true: never kill/stop control-plane containers or network-fault the master.
    protect_control_plane: bool = True
    deny_containers: list[str] = Field(
        default_factory=lambda: ["notears", "shb-master", "homelab-master"]
    )
    deny_hosts: list[str] = Field(default_factory=lambda: ["master"])
    deny_services: list[str] = Field(default_factory=lambda: ["ssh", "sshd", "k3s"])
    # Host/CIDR names that must never appear as isolate destinations.
    deny_isolate_targets: list[str] = Field(
        default_factory=lambda: [
            "master",
            "shb-master",
            "homelab-master",
            "127.0.0.1",
            "localhost",
        ]
    )
    confirm_phrase: str = "I UNDERSTAND THIS WILL BREAK THINGS"


class ContainerTarget(BaseModel):
    name: str
    role: str = "agent"  # "server" = control plane
    chaos_weight: float = 1.0


class HostTarget(BaseModel):
    name: str
    ssh_host: str
    ssh_port: int = 22
    ssh_user: str = "ansible"
    ssh_key: str | None = None
    interfaces: list[str] = Field(default_factory=lambda: ["eth0"])
    services: list[str] = Field(default_factory=list)
    chaos_weight: float = 1.0
    allow_actions: list[str] | None = None
    role: str = "agent"  # "server" = control plane


class TargetsConfig(BaseModel):
    containers: list[ContainerTarget] = Field(default_factory=list)
    hosts: list[HostTarget] = Field(default_factory=list)
    isolate_targets: list[str] = Field(default_factory=list)


class MonitoringConfig(BaseModel):
    prometheus_url: str = "http://127.0.0.1:30090"
    alertmanager_api: str = "http://127.0.0.1:30093"
    grafana_url: str = "http://127.0.0.1:30030"
    query_timeout_seconds: int = 15
    detection_timeout_seconds: int = 180
    poll_interval_seconds: int = 10


class ChaosConfig(BaseModel):
    action_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "kill_container": 2,
            "restart_service": 3,
            "disable_interface": 1,
            "break_dns": 1,
            "isolate_host": 1,
        }
    )
    interval_seconds_min: int = 60
    interval_seconds_max: int = 180


class DetectionConfig(BaseModel):
    scenarios_dir: str = "scenarios"
    reports_dir: str = "reports"


class AppConfig(BaseModel):
    safety: SafetyConfig = Field(default_factory=SafetyConfig)
    targets: TargetsConfig = Field(default_factory=TargetsConfig)
    monitoring: MonitoringConfig = Field(default_factory=MonitoringConfig)
    chaos: ChaosConfig = Field(default_factory=ChaosConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)

    @field_validator("targets", mode="before")
    @classmethod
    def _targets_default(cls, v: Any) -> Any:
        return v or {}


def _parse_hhmm(value: str) -> time:
    hour, minute = value.split(":")
    return time(int(hour), int(minute))


def load_config(path: Path | str) -> AppConfig:
    path = Path(path)
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    monitoring = raw.get("monitoring") or {}
    monitoring.pop("alertmanager_url", None)
    raw["monitoring"] = monitoring
    return AppConfig.model_validate(raw)


def resolve_path(base: Path, maybe_relative: str | None) -> Path | None:
    if not maybe_relative:
        return None
    p = Path(maybe_relative)
    if p.is_absolute():
        return p
    return (base / p).resolve()


def clamp_duration(seconds: int, safety: SafetyConfig) -> int:
    return max(safety.min_duration_seconds, min(int(seconds), safety.max_duration_seconds))
