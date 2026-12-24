"""Database tables.

The MVP stores each case as one JSON document (validated by the Case schema)
plus a few plain columns for listing and filtering. Related events are copied
into their own table when the case is created, so the evidence the agent saw
is preserved even if the log source changes later.
"""

from sqlalchemy import JSON, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class CaseRow(Base):
    __tablename__ = "cases"

    case_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    status: Mapped[str] = mapped_column(String(30), index=True)
    created_at: Mapped[str] = mapped_column(String(40), index=True)  # ISO 8601, UTC
    updated_at: Mapped[str] = mapped_column(String(40))
    data: Mapped[dict] = mapped_column(JSON)  # Case.model_dump(mode="json")


class CaseEventRow(Base):
    __tablename__ = "case_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    event_id: Mapped[str] = mapped_column(String(40))
    data: Mapped[dict] = mapped_column(JSON)  # NormalisedEvent.model_dump(mode="json")


class AuditRow(Base):
    """Append-only: rows are only ever inserted, never updated or deleted."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    case_id: Mapped[str] = mapped_column(ForeignKey("cases.case_id"), index=True)
    timestamp: Mapped[str] = mapped_column(String(40))
    stage: Mapped[str] = mapped_column(String(40))
    actor: Mapped[str] = mapped_column(String(60))  # "system", "agent" or a reviewer name
    message: Mapped[str] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(JSON, default=dict)


class LiveEventRow(Base):
    """Day 28: every event read from a real source (Wazuh, this computer), kept as it arrives.

    The source's own ID (uid) makes re-reading harmless; the row number gives a stable CyberTrace event ID,
    so evidence keeps its ID when a log file is rotated or cleared.
    """

    __tablename__ = "live_events"
    __table_args__ = (UniqueConstraint("source", "uid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(40), index=True)
    uid: Mapped[str] = mapped_column(String(120))
    timestamp: Mapped[str] = mapped_column(String(40), index=True)  # ISO 8601, UTC, always with microseconds
    principal: Mapped[str | None] = mapped_column(String(200), index=True)
    asset_id: Mapped[str | None] = mapped_column(String(200), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(60), index=True)
    event_type: Mapped[str] = mapped_column(String(60))
    data: Mapped[dict] = mapped_column(JSON)
