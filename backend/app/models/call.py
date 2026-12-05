"""SQLAlchemy model for ingested voice-agent calls."""

from datetime import datetime, timezone
from sqlalchemy import DateTime, Float, Index, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.connection import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Call(Base):
    """Represents a single voice-agent call transcript and its audit verdict."""

    __tablename__ = "calls"

    call_id: Mapped[str] = mapped_column(String(128), primary_key=True, index=True)
    agent_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    transcript: Mapped[list[dict]] = mapped_column(JSON, nullable=False)
    raw_transcript: Mapped[str] = mapped_column(Text, nullable=False)
    transcript_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True, default=_utcnow)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True, default="PENDING")
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    compliance_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True, default="PENDING")
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    highest_severity: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    processing_latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    call_metadata: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    explanation_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    violations = relationship("Violation", back_populates="call", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="call")

    __table_args__ = (
        Index("ix_calls_agent_timestamp", "agent_id", "timestamp"),
        Index("ix_calls_status_risk", "status", "risk_score"),
    )
