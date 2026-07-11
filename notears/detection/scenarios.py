from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field


class Expectation(BaseModel):
    """What should appear in monitoring after the fault is injected."""

    kind: Literal["prometheus", "alertmanager"]
    # Prometheus: PromQL that must return ≥1 series (or value matching).
    promql: str | None = None
    min_value: float | None = None
    # Alertmanager: alertname + optional label matchers.
    alertname: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    # Optional human description for reports.
    description: str = ""


class Scenario(BaseModel):
    id: str
    name: str
    description: str = ""
    # Chaos action to run (same names as ChaosEngine).
    action: str
    target: str | None = None
    duration_seconds: int = 90
    # Wait this long after inject before declaring miss.
    detection_timeout_seconds: int | None = None
    expectations: list[Expectation] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


def load_scenario(path: Path) -> Scenario:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return Scenario.model_validate(raw)


def load_scenarios(directory: Path) -> list[Scenario]:
    if not directory.exists():
        return []
    scenarios: list[Scenario] = []
    for path in sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml")):
        scenarios.append(load_scenario(path))
    return scenarios


def scenario_to_dict(scenario: Scenario) -> dict[str, Any]:
    return scenario.model_dump()
