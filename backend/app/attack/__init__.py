"""Day 16: MITRE ATT&CK mapping, done by plain code from the events (not by the LLM)."""

from .mapping import AttackTechnique, map_techniques

__all__ = ["AttackTechnique", "map_techniques"]
