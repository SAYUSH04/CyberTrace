"""Run commands inside the lab containers with `docker exec`.

Tests replace RUNNER with a fake, so they never need Docker.
"""

import subprocess
from collections.abc import Callable
from dataclasses import dataclass

from ..config import settings


class LabUnavailable(RuntimeError):
    """Docker is missing or the lab container is not running."""


# What docker prints when the container or Docker itself is not running. Newer versions say "failed to connect to the
# docker API" where older ones said "Cannot connect to the Docker daemon".
NOT_RUNNING = ("No such container", "is not running", "Cannot connect to the Docker daemon",
               "failed to connect to the docker API")


@dataclass
class CommandResult:
    returncode: int
    output: str  # stdout and stderr together

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def _docker_exec(container: str, command: list[str], timeout: float = 30) -> CommandResult:
    try:
        done = subprocess.run([settings.lab_docker, "exec", container, *command], capture_output=True,
                              text=True, timeout=timeout)
    except FileNotFoundError as exc:
        raise LabUnavailable(f"'{settings.lab_docker}' was not found; is Docker installed and on PATH?") from exc
    except subprocess.TimeoutExpired as exc:
        raise LabUnavailable(f"docker exec {container} timed out after {timeout:.0f} s") from exc
    output = (done.stdout or "") + (done.stderr or "")
    if done.returncode != 0 and any(text in output for text in NOT_RUNNING):
        raise LabUnavailable(f"lab container {container} is not running ({output.strip()}); "
                             "start the lab with: python scripts/lab.py up")
    return CommandResult(done.returncode, output)


RUNNER: Callable[..., CommandResult] = _docker_exec


def run(container: str, command: list[str], timeout: float = 30) -> CommandResult:
    return RUNNER(container, command, timeout=timeout)


def on_target(*command: str) -> CommandResult:
    return run(settings.lab_target_container, list(command))
