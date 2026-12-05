"""SQLAlchemy model for detected safety, PII, policy, and invariant violations."""

from datetime import datetime, timezone
from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.connection import Base


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Violation(Base):
    """Immutable record of a verified violation with redacted evidence."""

    __tablename__ = "violations"

    violation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    call_id: Mapped[str] = mapped_column(
        String(128),
        ForeignKey("calls.call_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    violation_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    violation_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    turn_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    speaker: Mapped[str | None] = mapped_column(String(32), nullable=True)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    detector_source: Mapped[str] = mapped_column(String(32), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, index=True)

    call = relationship("Call", back_populates="violations")

    __table_args__ = (
        UniqueConstraint("call_id", "violation_fingerprint", name="uq_call_violation_fingerprint"),
        Index("ix_violations_type_severity", "violation_type", "severity"),
    )
