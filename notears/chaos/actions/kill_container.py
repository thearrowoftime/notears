from __future__ import annotations

import subprocess
import sys

from notears.chaos.base import ChaosAction
from notears.executil import docker


class KillContainerAction(ChaosAction):
    """Stop a Docker container for a while, then start it again."""

    name = "kill_container"

    def __init__(self, container: str, duration_seconds: int = 120):
        super().__init__(duration_seconds)
        self.container = container

    @property
    def target_label(self) -> str:
        return self.container

    def _schedule_watchdog_start(self) -> None:
        """Detached failsafe: start container even if this process dies."""
        delay = int(self.duration_seconds) + 15
        # Avoid shell; use a tiny Python watchdog so it works on Windows + Linux hosts.
        code = (
            "import time,subprocess,sys;"
            f"time.sleep({delay});"
            f"subprocess.run(['docker','start',{self.container!r}],check=False)"
        )
        kwargs: dict = {
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.DEVNULL,
            "stdin": subprocess.DEVNULL,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = (
                subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
            )
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen([sys.executable, "-c", code], **kwargs)

    def inject(self) -> str:
        self._schedule_watchdog_start()
        docker("stop", "--time", "10", self.container)
        return f"stopped container {self.container} (watchdog start in ~{self.duration_seconds + 15}s)"

    def restore(self) -> str:
        # Idempotent — safe if watchdog already started it.
        result = docker("start", self.container, check=False)
        if result.ok or "already" in (result.stderr + result.stdout).lower():
            # Verify running
            ps = docker(
                "inspect",
                "-f",
                "{{.State.Running}}",
                self.container,
                check=False,
            )
            if ps.stdout.strip().lower() == "true":
                return f"started container {self.container}"
        # Retry once hard
        docker("start", self.container)
        return f"started container {self.container} (retry)"
