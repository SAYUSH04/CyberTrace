"""Load a synthetic scenario folder from data/scenarios/."""

import json
from dataclasses import dataclass, field
from pathlib import Path

from .config import settings
from .schemas import AlertIn, NormalisedEvent


@dataclass
class Scenario:
    name: str
    alert: AlertIn
    logs: list[NormalisedEvent]
    post_action_logs: list[NormalisedEvent]
    expected: dict
    # Day 8: log sources that are "down" in this scenario: {source name: why}. Optional file.
    unavailable_sources: dict[str, str] = field(default_factory=dict)


def _read(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_scenario(name: str, base: Path | None = None) -> Scenario:
    folder = (base or settings.scenarios_dir) / name
    post = folder / "post_action_logs.json"
    expected = folder / "expected.json"
    unavailable = folder / "unavailable_sources.json"
    return Scenario(
        name=name,
        alert=AlertIn.model_validate(_read(folder / "alert.json")),
        logs=[NormalisedEvent.model_validate(e) for e in _read(folder / "logs.json")],
        post_action_logs=[NormalisedEvent.model_validate(e) for e in _read(post)] if post.exists() else [],
        expected=_read(expected) if expected.exists() else {},
        unavailable_sources=_read(unavailable) if unavailable.exists() else {},
    )


def list_scenarios(base: Path | None = None) -> list[str]:
    root = base or settings.scenarios_dir
    return sorted(p.name for p in root.iterdir() if (p / "alert.json").exists())
