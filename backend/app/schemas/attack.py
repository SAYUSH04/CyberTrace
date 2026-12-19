"""Day 16: an ATT&CK technique matched by a code rule (see app/attack/mapping.py)."""

from pydantic import BaseModel, Field


class Mitigation(BaseModel):
    """Day 21: a MITRE mitigation (M-number) for a technique, from the official ATT&CK data."""

    id: str | None
    name: str
    how: str = ""  # MITRE's note on how it applies to this technique


class AttackTechnique(BaseModel):
    technique_id: str  # e.g. T1110.001
    name: str
    tactic: str
    url: str
    event_ids: list[str]  # the events that matched the rule
    why: str  # the rule, in words
    # Day 21: from MITRE's official ATT&CK data (empty when the catalog file is missing)
    description: str = ""
    mitigations: list[Mitigation] = Field(default_factory=list)
    attack_version: str | None = None
