from __future__ import annotations

import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path


class CommandError(RuntimeError):
    def __init__(self, cmd: list[str], returncode: int, stdout: str, stderr: str):
        self.cmd = cmd
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        super().__init__(
            f"Command failed ({returncode}): {' '.join(cmd)}\n{stderr or stdout}"
        )


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def run(
    cmd: list[str],
    *,
    check: bool = True,
    timeout: int | None = 60,
    input_text: str | None = None,
) -> CommandResult:
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        input=input_text,
        shell=False,
    )
    result = CommandResult(
        returncode=completed.returncode,
        stdout=completed.stdout or "",
        stderr=completed.stderr or "",
    )
    if check and not result.ok:
        raise CommandError(cmd, result.returncode, result.stdout, result.stderr)
    return result


def docker(*args: str, check: bool = True) -> CommandResult:
    return run(["docker", *args], check=check)


def ssh_exec(
    *,
    host: str,
    port: int,
    user: str,
    key: Path | None,
    remote_command: str,
    check: bool = True,
    timeout: int = 60,
) -> CommandResult:
    cmd = [
        "ssh",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "LogLevel=ERROR",
        "-o",
        "ConnectTimeout=10",
        "-p",
        str(port),
    ]
    if key is not None:
        cmd.extend(["-i", str(key)])
    cmd.append(f"{user}@{host}")
    cmd.append(remote_command)
    return run(cmd, check=check, timeout=timeout)


def shell_quote(value: str) -> str:
    return shlex.quote(value)
