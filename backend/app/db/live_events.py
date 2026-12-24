"""Day 28: the live event store. Real events are saved as they arrive and searched when a case needs evidence."""

from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from ..config import settings
from ..schemas import NormalisedEvent
from .models import LiveEventRow

FIRST_ID = 1_000_000  # row 1 -> E1000001: never the same as a scenario, lab or raw Wazuh ID


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).isoformat(timespec="microseconds")  # one width, so text order is time order


def _event(row: LiveEventRow) -> NormalisedEvent:
    return NormalisedEvent.model_validate({**row.data, "event_id": f"E{FIRST_ID + row.id}"})


def add_events(session: Session, source: str, events: list[tuple[str, NormalisedEvent]]) -> int:
    """Save (uid, event) pairs that are not stored yet. Returns how many were new."""
    unique = dict(events)
    uids, known = list(unique), set()
    for i in range(0, len(uids), 500):
        known |= set(session.scalars(select(LiveEventRow.uid).where(
            LiveEventRow.source == source, LiveEventRow.uid.in_(uids[i:i + 500]))))
    new = [(u, e) for u, e in unique.items() if u not in known]
    for uid, e in sorted(new, key=lambda x: x[1].timestamp):
        session.add(LiveEventRow(source=source, uid=uid, timestamp=_iso(e.timestamp), principal=e.principal,
                                 asset_id=e.asset_id, source_ip=e.source_ip, event_type=e.event_type,
                                 data=e.model_dump(mode="json", exclude={"event_id"})))
    session.commit()
    return len(new)


def purge_old(session: Session) -> None:
    session.execute(delete(LiveEventRow).where(
        LiveEventRow.timestamp < _iso(datetime.now(UTC) - timedelta(days=settings.live_event_days))))
    session.commit()


def drop_missing(session: Session, source: str, asset_id: str, uids: set[str]) -> None:
    """Forget one machine's events that its log no longer has (the attack lab was reset)."""
    rows = session.scalars(select(LiveEventRow).where(LiveEventRow.source == source, LiveEventRow.asset_id == asset_id))
    for row in rows:
        if row.uid not in uids:
            session.delete(row)
    session.commit()


def window(session: Session, source: str, hours: float = 48) -> tuple[list[NormalisedEvent], datetime | None]:
    """The source's events from the last hours before its newest one, oldest first, and the time the window
    was cut at (None when the store holds nothing older)."""
    newest = session.scalar(select(func.max(LiveEventRow.timestamp)).where(LiveEventRow.source == source))
    if newest is None:
        return [], None
    cut = datetime.fromisoformat(newest) - timedelta(hours=hours)
    rows = session.scalars(select(LiveEventRow).where(LiveEventRow.source == source, LiveEventRow.timestamp >= _iso(cut))
                           .order_by(LiveEventRow.timestamp, LiveEventRow.id))
    older = session.scalar(select(LiveEventRow.id).where(LiveEventRow.source == source,
                                                         LiveEventRow.timestamp < _iso(cut)).limit(1))
    return [_event(r) for r in rows], cut if older else None


def search(session: Session, source: str | None, users: list[str], hosts: list[str], ips: list[str],
           start: datetime, end: datetime) -> list[NormalisedEvent]:
    """Events in the time range that share a user, host or IP, oldest first. source=None searches all."""
    query = select(LiveEventRow).where(
        LiveEventRow.timestamp >= _iso(start), LiveEventRow.timestamp <= _iso(end),
        or_(LiveEventRow.principal.in_(users), LiveEventRow.asset_id.in_(hosts), LiveEventRow.source_ip.in_(ips)))
    if source:
        query = query.where(LiveEventRow.source == source)
    return [_event(r) for r in session.scalars(query.order_by(LiveEventRow.timestamp, LiveEventRow.id))]


def recent(session: Session, limit: int = 30) -> list[NormalisedEvent]:
    """The newest events of every real source, newest first."""
    return [_event(r) for r in session.scalars(
        select(LiveEventRow).order_by(LiveEventRow.timestamp.desc(), LiveEventRow.id.desc()).limit(limit))]


def stats(session: Session) -> dict[str, dict]:
    rows = session.execute(select(LiveEventRow.source, func.count(), func.max(LiveEventRow.timestamp),
                                  func.count(func.distinct(LiveEventRow.asset_id))).group_by(LiveEventRow.source))
    return {source: {"events": n, "last_event_at": last, "machines": machines} for source, n, last, machines in rows}


def login_history(session: Session, user: str | None, ip: str | None, before: datetime) -> dict:
    """What the store knew before this alert: earlier successful logins of the user, and activity of the IP."""
    out: dict = {}
    first = session.scalar(select(func.min(LiveEventRow.timestamp)))
    if first is None:
        return out
    out["watching_since"] = first
    if user:
        ips = Counter(session.scalars(select(LiveEventRow.source_ip).where(
            LiveEventRow.principal == user, LiveEventRow.event_type == "successful_login",
            LiveEventRow.timestamp < _iso(before))))
        out["earlier_successful_logins_of_user"] = {"user": user, "total": sum(ips.values()),
                                                    "from": {k or "local": n for k, n in ips.most_common(5)}}
    if ip:
        kinds = Counter(session.scalars(select(LiveEventRow.event_type).where(
            LiveEventRow.source_ip == ip, LiveEventRow.timestamp < _iso(before))))
        out["earlier_events_from_ip"] = {"ip": ip, "total": sum(kinds.values()), "by_type": dict(kinds.most_common(5))}
    return out
