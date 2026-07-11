from __future__ import annotations

from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from notears.chaos.base import ChaosAction
from notears.chaos.engine import ChaosEngine
from notears.config import AppConfig, SafetyConfig, TimeWindow, clamp_duration, load_config
from notears.safety import SafetyGate


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def cfg() -> AppConfig:
    return load_config(ROOT / "config.example.yaml")


def test_clamp_duration(cfg: AppConfig) -> None:
    assert clamp_duration(1, cfg.safety) == cfg.safety.min_duration_seconds
    assert clamp_duration(99999, cfg.safety) == cfg.safety.max_duration_seconds
    assert clamp_duration(60, cfg.safety) == 60


def test_dry_run_never_calls_inject(cfg: AppConfig) -> None:
    gate = SafetyGate(cfg, live=False)
    engine = ChaosEngine(cfg, gate, ROOT)

    class Boom(ChaosAction):
        name = "boom"

        def __init__(self) -> None:
            super().__init__(5)
            self.injected = False

        @property
        def target_label(self) -> str:
            return "x"

        def inject(self) -> str:
            self.injected = True
            raise AssertionError("inject must not run in dry-run")

        def restore(self) -> str:
            raise AssertionError("restore must not run in dry-run")

    with patch.object(engine, "build_action", return_value=Boom()):
        result = engine.run_once("kill_container", target="shb-worker1", duration=5)
    assert result.dry_run is True
    assert result.ok is True
    assert "dry-run" in result.detail


def test_live_requires_confirm(cfg: AppConfig) -> None:
    gate = SafetyGate(cfg, live=True)
    with pytest.raises(PermissionError, match="confirm"):
        gate.require_live_confirmation(None)
    with pytest.raises(PermissionError, match="confirm"):
        gate.require_live_confirmation("wrong")
    gate.require_live_confirmation(cfg.safety.confirm_phrase)
    assert gate.confirmed is True


def test_master_container_blocked(cfg: AppConfig) -> None:
    gate = SafetyGate(cfg, live=False)
    engine = ChaosEngine(cfg, gate, ROOT)
    with pytest.raises(PermissionError, match="not eligible"):
        engine.build_action("kill_container", target="shb-master")


def test_master_host_network_blocked(cfg: AppConfig) -> None:
    gate = SafetyGate(cfg, live=False)
    engine = ChaosEngine(cfg, gate, ROOT)
    with pytest.raises(PermissionError, match="not eligible"):
        engine.build_action("break_dns", target="master")
    with pytest.raises(PermissionError, match="not eligible"):
        engine.build_action("disable_interface", target="master")


def test_k3s_service_denied(cfg: AppConfig) -> None:
    gate = SafetyGate(cfg, live=False)
    engine = ChaosEngine(cfg, gate, ROOT)
    # master is deny-listed entirely; also k3s is deny_services
    with pytest.raises(PermissionError):
        engine.build_action("restart_service", target="master:k3s")


def test_isolate_master_denied(cfg: AppConfig) -> None:
    gate = SafetyGate(cfg, live=False)
    engine = ChaosEngine(cfg, gate, ROOT)
    with pytest.raises(PermissionError, match="deny|control-plane|Refusing"):
        engine.build_action("isolate_host", target="worker1:master")


def test_eligible_kill_targets_exclude_master(cfg: AppConfig) -> None:
    gate = SafetyGate(cfg, live=False)
    names = [c.name for c in cfg.targets.containers if gate.container_is_safe(c)]
    assert "shb-master" not in names
    assert "shb-worker1" in names
    assert "shb-worker2" in names


def test_window_blocks_outside(cfg: AppConfig) -> None:
    cfg.safety.allowed_windows = [
        TimeWindow(start="09:00", end="10:00", weekdays=list(range(7)))
    ]
    gate = SafetyGate(cfg, live=False)
    # 03:00 local is outside 09-10
    when = datetime.now().replace(hour=3, minute=0, second=0, microsecond=0)
    with pytest.raises(PermissionError, match="window"):
        gate.assert_window(when)


def test_restore_always_on_interrupt() -> None:
    class Flaky(ChaosAction):
        name = "flaky"

        def __init__(self) -> None:
            super().__init__(60)
            self.restored = 0

        @property
        def target_label(self) -> str:
            return "t"

        def inject(self) -> str:
            return "injected"

        def restore(self) -> str:
            self.restored += 1
            return "restored"

    action = Flaky()

    def boom_sleep(_seconds: float) -> None:
        raise KeyboardInterrupt()

    with patch("notears.chaos.base.time.sleep", side_effect=boom_sleep):
        with pytest.raises(KeyboardInterrupt):
            action.run(dry_run=False)
    assert action.restored == 1


def test_assert_can_mutate_blocks_dry_run(cfg: AppConfig) -> None:
    gate = SafetyGate(cfg, live=False)
    with pytest.raises(PermissionError, match="dry-run"):
        gate.assert_can_mutate()


def test_example_config_loads() -> None:
    cfg = load_config(ROOT / "config.example.yaml")
    assert cfg.safety.protect_control_plane is True
    assert "shb-master" in cfg.safety.deny_containers
    assert "master" in cfg.safety.deny_hosts
    assert cfg.monitoring.alertmanager_api.endswith(":30093")
