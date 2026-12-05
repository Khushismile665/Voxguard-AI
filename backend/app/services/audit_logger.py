"""Tamper-evident, hash-chained audit logging service."""

import hashlib
import json
import threading
import uuid
from datetime import datetime, timezone
from typing import Any
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.models.audit import AuditLog

GENESIS_HASH = "0" * 64
_audit_lock = threading.Lock()


def _compute_entry_hash(
    audit_id: str,
    call_id: str | None,
    event_type: str,
    timestamp_iso: str,
    details: dict[str, Any],
    policy_version: str | None,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "audit_id": audit_id,
            "call_id": call_id,
            "event_type": event_type,
            "timestamp": timestamp_iso,
            "details": details,
            "policy_version": policy_version,
            "prev_hash": prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_event(
    db: Session,
    event_type: str,
    details: dict[str, Any],
    call_id: str | None = None,
    policy_version: str | None = None,
    commit: bool = False,
) -> AuditLog:
    """Append a hash-chained audit event to the audit_logs table."""
    with _audit_lock:
        last_entry = db.query(AuditLog).order_by(desc(AuditLog.timestamp), desc(AuditLog.audit_id)).first()
        prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH

        now = datetime.now(timezone.utc)
        audit_id = f"aud_{uuid.uuid4().hex[:20]}"
        ts_iso = now.isoformat()
        entry_hash = _compute_entry_hash(
            audit_id=audit_id,
            call_id=call_id,
            event_type=event_type,
            timestamp_iso=ts_iso,
            details=details,
            policy_version=policy_version,
            prev_hash=prev_hash,
        )
        entry = AuditLog(
            audit_id=audit_id,
            call_id=call_id,
            event_type=event_type,
            timestamp=now,
            details=details,
            policy_version=policy_version,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        db.add(entry)
        if commit:
            db.commit()
        else:
            db.flush()
        return entry


def verify_audit_chain(db: Session, limit: int = 5000) -> dict[str, Any]:
    """Verify hash-chain continuity across stored audit records."""
    entries = db.query(AuditLog).order_by(AuditLog.timestamp.asc(), AuditLog.audit_id.asc()).limit(limit).all()
    if not entries:
        return {"valid": True, "checked_entries": 0, "broken_at": None}

    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        ts_iso = entry.timestamp.isoformat() if entry.timestamp.tzinfo else entry.timestamp.replace(tzinfo=timezone.utc).isoformat()
        recomputed = _compute_entry_hash(
            audit_id=entry.audit_id,
            call_id=entry.call_id,
            event_type=entry.event_type,
            timestamp_iso=ts_iso,
            details=entry.details or {},
            policy_version=entry.policy_version,
            prev_hash=entry.prev_hash,
        )
        if idx > 0 and entry.prev_hash != expected_prev:
            return {"valid": False, "checked_entries": idx + 1, "broken_at": entry.audit_id}
        if entry.entry_hash != recomputed:
            return {"valid": False, "checked_entries": idx + 1, "broken_at": entry.audit_id}
        expected_prev = entry.entry_hash

    return {"valid": True, "checked_entries": len(entries), "broken_at": None}
