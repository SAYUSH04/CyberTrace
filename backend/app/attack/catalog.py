"""Day 21: the official MITRE ATT&CK data (from MITRE's STIX feed, see scripts/update_attack.py).

The detection rules in mapping.py decide WHICH technique matched; this catalog supplies WHAT it
is: MITRE's own name, tactics, description and mitigations, so none of that is hand-written.
"""

import json
from functools import lru_cache

from ..config import REPO_ROOT

CATALOG_PATH = REPO_ROOT / "data" / "attack" / "enterprise-attack.compact.json"


@lru_cache(maxsize=1)
def catalog() -> dict:
    """The compact catalog, or an empty one if the file is missing (rules then use their own names)."""
    if not CATALOG_PATH.exists():
        return {"attack_version": None, "techniques": {}, "retired": {}, "tactics": {}}
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def technique(technique_id: str) -> dict | None:
    return catalog()["techniques"].get(technique_id)


def attack_version() -> str | None:
    return catalog().get("attack_version")
