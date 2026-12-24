"""Day 19: response-time metrics, the numbers a SOC reports (time to detect, analyse, decide, contain)."""

from datetime import UTC, datetime
from statistics import median
from typing import Literal

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..db import live_events
from ..db import repository as repo
from ..lab import LAB_SOURCE
from ..origin import HOST_SOURCE, LIVE_SOURCES, WAZUH_SOURCE, WEBHOOK_SOURCE, origin_of
from ..schemas import ActionStatus, Case, CaseStatus
from .deps import get_session

router = APIRouter(prefix="/api", tags=["metrics"])
SOURCE_NAMES = {LAB_SOURCE: "Docker lab", WAZUH_SOURCE: "Wazuh", HOST_SOURCE: "This computer", WEBHOOK_SOURCE: "Other tools"}
Origin = Literal["real", "lab", "practice"]
# scenario alerts carry old, made-up times: no detect/contain times


def _cases(session: Session, origin: str | None) -> list[Case]:
    """All cases, or only those of one origin: numbers about real computers must not include practice cases."""
    return [c for c in repo.list_cases(session) if origin is None or origin_of(c) == origin]


def _aware(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _secs(a: datetime | None, b: datetime | None) -> float | None:
    if a is None or b is None:
        return None
    s = (_aware(b) - _aware(a)).total_seconds()
    return round(s, 1) if s >= 0 else None


def case_times(c: Case) -> dict[str, float | None]:
    """Seconds between the steps of one case (None when a step has not happened)."""
    live = c.log_source in LIVE_SOURCES and not c.alert.raw.get("before_monitoring")
    first_report = c.report_history[0].created_at if c.report_history else c.report_created_at
    decided = c.decision.decided_at if c.decision else None
    acted = c.action_result.executed_at if c.action_result and c.action_result.status == ActionStatus.SUCCEEDED else None
    return {
        "detect": _secs(c.alert.timestamp, c.created_at) if live else None,  # attack seen -> case opened
        "analyse": _secs(c.created_at, first_report),                         # case opened -> first report
        "decide": _secs(c.report_created_at, decided),                        # report ready -> human decision
        "contain": _secs(c.alert.timestamp, acted) if live else None,         # attack seen -> action done
    }


def _summary(values: list[float]) -> dict:
    if not values:
        return {"n": 0, "median": None, "mean": None, "max": None}
    return {"n": len(values), "median": round(median(values), 1), "mean": round(sum(values) / len(values), 1),
            "max": max(values)}


@router.get("/metrics")
def metrics(origin: Origin | None = None, session: Session = Depends(get_session)) -> dict:
    cases = _cases(session, origin)
    times = [case_times(c) for c in cases]
    by_status: dict[str, int] = {}
    for c in cases:
        by_status[c.status.value] = by_status.get(c.status.value, 0) + 1
    decided = [c for c in cases if c.decision]
    return {
        "cases": len(cases),
        "by_status": by_status,
        "waiting_for_review": by_status.get(CaseStatus.NEEDS_REVIEW.value, 0),
        "times_seconds": {k: _summary([t[k] for t in times if t[k] is not None])
                          for k in ("detect", "analyse", "decide", "contain")},
        "decisions": {d: sum(1 for c in decided if c.decision.decision.value == d)
                      for d in ("approve", "reject", "escalate", "request_more_evidence")},
        "actions_undone": sum(1 for c in cases if c.rollback and c.rollback.result.status == ActionStatus.SUCCEEDED),
        "post_action_checks": {o: sum(1 for c in cases if c.post_action_check and c.post_action_check.outcome.value == o)
                               for o in ("effective", "not_effective", "inconclusive")},
        "reanalysed_cases": sum(1 for c in cases if c.report_history),
    }


# ---------- Day 25: evaluation numbers for the project report ----------

def _latest_saved(kind: str) -> dict | None:
    """The newest evaluation/results/*-<kind>.json written by scripts/evaluate.py."""
    import json

    from ..config import REPO_ROOT

    files = sorted((REPO_ROOT / "evaluation" / "results").glob(f"*-{kind}.json"))
    if not files:
        return None
    data = json.loads(files[-1].read_text(encoding="utf-8"))
    return {"file": files[-1].name, "summary": data.get("summary", {})}


@router.get("/evaluation")
def evaluation(session: Session = Depends(get_session)) -> dict:
    from ..evaluation.real_cases import evaluate_cases, human_baseline

    cases = repo.list_cases(session)
    times = [case_times(c) for c in cases]
    return {
        "cases": evaluate_cases(cases, lambda case_id: repo.get_audit(session, case_id)),
        "times_seconds": {k: _summary([t[k] for t in times if t[k] is not None])
                          for k in ("detect", "analyse", "decide", "contain")},
        "human_baseline": human_baseline(),
        "saved": {"planted": _latest_saved("planted"), "live": _latest_saved("live"),
                  "live_five": _latest_saved("live-five"),
                  "canned": _latest_saved("canned")},
    }


# ---------- Day 26: overview charts ----------

@router.get("/overview")
def overview(origin: Origin | None = None, session: Session = Depends(get_session)) -> dict:
    """Counts for the overview page: by severity, status, source and hour, and the top IPs, hosts and techniques."""
    from collections import Counter
    from datetime import timedelta

    cases = _cases(session, origin)
    now = datetime.now(UTC)
    hours = [(now - timedelta(hours=h)).replace(minute=0, second=0, microsecond=0) for h in range(23, -1, -1)]
    per_hour = Counter(_aware(c.created_at).replace(minute=0, second=0, microsecond=0) for c in cases)
    source = Counter(SOURCE_NAMES.get(c.log_source, "Scenarios") for c in cases)
    techniques = Counter((t.technique_id, t.name) for c in cases for t in (c.attack_techniques or []))
    open_states = set(CaseStatus) - {CaseStatus.CLOSED, CaseStatus.REJECTED}
    return {
        "cases": len(cases),
        "open": sum(1 for c in cases if c.status in open_states),
        "needs_review": sum(1 for c in cases if c.status == CaseStatus.NEEDS_REVIEW),
        "critical_or_high": sum(1 for c in cases if c.status in open_states
                                and (c.agent_result.severity.value if c.agent_result else c.alert.severity.value)
                                in ("critical", "high")),
        "contained": sum(1 for c in cases if c.action_result and c.action_result.status == ActionStatus.SUCCEEDED),
        "by_severity": dict(Counter((c.agent_result.severity if c.agent_result else c.alert.severity).value
                                    for c in cases)),
        "by_status": dict(Counter(c.status.value for c in cases)),
        "by_source": dict(source),
        "last_24h": [{"hour": h.isoformat(), "cases": per_hour.get(h, 0)} for h in hours],
        "top_ips": Counter(c.alert.source_ip for c in cases if c.alert.source_ip).most_common(5),
        "top_hosts": Counter(c.alert.host for c in cases if c.alert.host).most_common(5),
        "top_techniques": [{"id": t[0], "name": t[1], "cases": n} for t, n in techniques.most_common(6)],
    }


@router.get("/readiness")
def readiness(probe: bool = False, session: Session = Depends(get_session)) -> dict:
    """Day 26: the readiness checks of scripts/check_live.py. probe=true also tests each threat-intel key once."""
    from ..health import run_checks

    checks = run_checks(probe=probe, stored=live_events.stats(session))
    return {"checks": checks, "ok": sum(c["state"] == "OK" for c in checks),
            "missing": sum(c["state"] == "MISSING" for c in checks),
            "failed": sum(c["state"] == "FAILED" for c in checks), "probed": probe}
