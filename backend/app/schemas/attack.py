"""Day 16: an ATT&CK technique matched by a code rule (see app/attack/mapping.py)."""

from pydantic import BaseModel


class AttackTechnique(BaseModel):
    technique_id: str  # e.g. T1110.001
    name: str
    tactic: str
    url: str
    event_ids: list[str]  # the events that matched the rule
    why: str  # the rule, in words
