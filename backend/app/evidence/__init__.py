"""Deterministic checks, e.g. every cited event ID exists. Becomes the Evidence Ledger later."""

from .check import check_claims, check_evidence

__all__ = ["check_claims", "check_evidence"]
