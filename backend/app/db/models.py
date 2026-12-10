"""Database tables.

The MVP stores each case as one JSON document (validated by the Case schema)
plus a few plain columns for listing and filtering. Related events are copied
into their own table when the case is created, so the evidence the agent saw
is preserved even if the log source changes later.
"""

from sqlalchemy import JSON, ForeignKey, Integer, String, Text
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
