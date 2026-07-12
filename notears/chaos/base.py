from __future__ import annotations

import abc
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class ActionResult:
    action: str
    target: str
    started_at: str
    ended_at: str | None = None
    duration_seconds: int = 0
    dry_run: bool = True
    ok: bool = True
    detail: str = ""
    restore_detail: str = ""
    error: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "target": self.target,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_seconds": self.duration_seconds,
            "dry_run": self.dry_run,
            "ok": self.ok,
            "detail": self.detail,
            "restore_detail": self.restore_detail,
            "error": self.error,
            "metadata": self.metadata,
        }


class ChaosAction(abc.ABC):
    name: str = "base"

    def __init__(self, duration_seconds: int):
        self.duration_seconds = duration_seconds
        self.action_id = f"{self.name}-{uuid.uuid4().hex[:8]}"
        self._injected = False

    @abc.abstractmethod
    def inject(self) -> str:
        """Apply the fault. Return human-readable detail."""

    @abc.abstractmethod
    def restore(self) -> str:
        """Undo the fault. Return human-readable detail."""

    @property
    @abc.abstractmethod
    def target_label(self) -> str:
        ...

    def restore_with_retry(self, attempts: int = 3, delay: float = 2.0) -> str:
        errors: list[str] = []
        for i in range(attempts):
            try:
                return self.restore()
            except Exception as exc:  # noqa: BLE001
                errors.append(str(exc))
                if i < attempts - 1:
                    time.sleep(delay)
        raise RuntimeError(f"restore failed after {attempts} attempts: {errors}")

    def run(self, *, dry_run: bool) -> ActionResult:
        """Inject, wait, restore. Always restores if inject succeeded (incl. Ctrl+C)."""
        started = datetime.now(timezone.utc).isoformat()
        result = ActionResult(
            action=self.name,
            target=self.target_label,
            started_at=started,
            duration_seconds=self.duration_seconds,
            dry_run=dry_run,
            metadata={"action_id": self.action_id},
        )
        injected = False
        try:
            if dry_run:
                result.detail = f"(dry-run) would inject {self.name} on {self.target_label}"
                result.restore_detail = (
                    f"(dry-run) would restore {self.name} on {self.target_label}"
                )
                result.ok = True
                return result

            result.detail = self.inject()
            injected = True
            self._injected = True
            time.sleep(self.duration_seconds)
            result.ok = True
        except Exception as exc:  # noqa: BLE001 - surface to report
            result.ok = False
            result.error = str(exc)
        finally:
            # Runs on normal completion, errors, AND KeyboardInterrupt/SystemExit.
            if injected:
                try:
                    result.restore_detail = self.restore_with_retry()
                    self._injected = False
                except Exception as restore_exc:  # noqa: BLE001
                    result.restore_detail = f"restore failed: {restore_exc}"
                    result.ok = False
                    extra = f"restore failed: {restore_exc}"
                    result.error = f"{result.error}; {extra}" if result.error else extra
            result.ended_at = datetime.now(timezone.utc).isoformat()
        return result
