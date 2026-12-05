"""API endpoints for violations, configurable policies, audit logs, and report exports."""

import csv
import io
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import desc
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database.connection import get_db
from app.models.audit import AuditLog, FailedJob, Policy
from app.models.call import Call
from app.models.violation import Violation
from app.services.audit_logger import record_audit_event, verify_audit_chain
from app.services.policy_engine import seed_default_policies
from app.services.schemas import PolicyCreateRequest, PolicyToggleRequest

router = APIRouter(prefix="/api/violations", tags=["Violations & Governance"])


@router.get("")
def list_violations(
    severity: str | None = None,
    violation_type: str | None = None,
    rule_id: str | None = None,
    call_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Query violation history with redacted evidence."""
    query = db.query(Violation)
    if severity:
        query = query.filter(Violation.severity == severity)
    if violation_type:
        query = query.filter(Violation.violation_type == violation_type)
    if rule_id:
        query = query.filter(Violation.rule_id == rule_id)
    if call_id:
        query = query.filter(Violation.call_id == call_id)

    total = query.count()
    items = query.order_by(desc(Violation.created_at)).offset(offset).limit(limit).all()

    return {
        "total": total,
        "items": [
            {
                "violation_id": v.violation_id,
                "call_id": v.call_id,
                "violation_type": v.violation_type,
                "rule_id": v.rule_id,
                "severity": v.severity,
                "confidence": v.confidence,
                "evidence": v.evidence,
                "explanation": v.explanation,
                "turn_index": v.turn_index,
                "speaker": v.speaker,
                "policy_version": v.policy_version,
                "detector_source": v.detector_source,
                "created_at": v.created_at.isoformat(),
            }
            for v in items
        ],
    }


@router.get("/policies")
def list_policies(db: Session = Depends(get_db)) -> dict[str, Any]:
    """List all configured compliance policies."""
    seed_default_policies(db)
    policies = db.query(Policy).order_by(Policy.policy_id.asc()).all()
    return {
        "total": len(policies),
        "items": [
            {
                "policy_id": p.policy_id,
                "policy_name": p.policy_name,
                "description": p.description,
                "category": p.category,
                "rule": p.rule,
                "severity": p.severity,
                "enabled": p.enabled,
                "version": p.version,
                "updated_at": p.updated_at.isoformat() if p.updated_at else None,
            }
            for p in policies
        ],
    }


@router.post("/policies", status_code=201)
def upsert_policy(payload: PolicyCreateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Create or update a configurable compliance policy and record an audit log entry."""
    version = payload.version or get_settings().active_policy_version
    existing = db.query(Policy).filter(Policy.policy_id == payload.policy_id).first()
    if existing:
        existing.policy_name = payload.policy_name
        existing.description = payload.description
        existing.category = payload.category
        existing.rule = payload.rule
        existing.severity = payload.severity
        existing.enabled = payload.enabled
        existing.version = version
        policy = existing
        action = "updated"
    else:
        policy = Policy(
            policy_id=payload.policy_id,
            policy_name=payload.policy_name,
            description=payload.description,
            category=payload.category,
            rule=payload.rule,
            severity=payload.severity,
            enabled=payload.enabled,
            version=version,
        )
        db.add(policy)
        action = "created"

    db.flush()
    record_audit_event(
        db,
        event_type="POLICY_UPDATED",
        policy_version=version,
        details={
            "action": action,
            "policy_id": policy.policy_id,
            "severity": policy.severity,
            "enabled": policy.enabled,
        },
        commit=True,
    )
    return {
        "action": action,
        "policy": {
            "policy_id": policy.policy_id,
            "policy_name": policy.policy_name,
            "category": policy.category,
            "severity": policy.severity,
            "enabled": policy.enabled,
            "version": policy.version,
        },
    }


@router.patch("/policies/{policy_id}")
def toggle_policy(
    policy_id: str,
    payload: PolicyToggleRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Enable/disable a policy or adjust its severity with full audit logging."""
    policy = db.query(Policy).filter(Policy.policy_id == policy_id).first()
    if policy is None:
        raise HTTPException(status_code=404, detail=f"Policy '{policy_id}' not found.")

    changes: dict[str, Any] = {}
    if payload.enabled is not None:
        changes["enabled"] = {"from": policy.enabled, "to": payload.enabled}
        policy.enabled = payload.enabled
    if payload.severity is not None:
        changes["severity"] = {"from": policy.severity, "to": payload.severity}
        policy.severity = payload.severity
    if payload.version is not None:
        changes["version"] = {"from": policy.version, "to": payload.version}
        policy.version = payload.version

    db.flush()
    record_audit_event(
        db,
        event_type="POLICY_UPDATED",
        policy_version=policy.version,
        details={"action": "patched", "policy_id": policy.policy_id, "changes": changes},
        commit=True,
    )
    return {
        "policy_id": policy.policy_id,
        "enabled": policy.enabled,
        "severity": policy.severity,
        "version": policy.version,
    }


@router.get("/audit-logs")
def list_audit_logs(
    call_id: str | None = None,
    event_type: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return tamper-evident audit logs."""
    query = db.query(AuditLog)
    if call_id:
        query = query.filter(AuditLog.call_id == call_id)
    if event_type:
        query = query.filter(AuditLog.event_type == event_type)

    total = query.count()
    logs = query.order_by(desc(AuditLog.timestamp)).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "audit_id": a.audit_id,
                "call_id": a.call_id,
                "event_type": a.event_type,
                "timestamp": a.timestamp.isoformat(),
                "details": a.details,
                "policy_version": a.policy_version,
                "prev_hash": a.prev_hash,
                "entry_hash": a.entry_hash,
            }
            for a in logs
        ],
    }


@router.get("/audit-logs/verify")
def verify_audit_integrity(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Cryptographically verify the append-only audit log hash chain."""
    return verify_audit_chain(db)


@router.get("/failed-jobs")
def list_failed_jobs(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db)) -> dict[str, Any]:
    """Return dead-lettered and permanently failed worker jobs."""
    jobs = db.query(FailedJob).order_by(desc(FailedJob.created_at)).limit(limit).all()
    return {
        "total": db.query(FailedJob).count(),
        "items": [
            {
                "job_id": j.job_id,
                "call_id": j.call_id,
                "task_name": j.task_name,
                "error_type": j.error_type,
                "error_message": j.error_message,
                "retry_count": j.retry_count,
                "permanent_failure": j.permanent_failure,
                "status": j.status,
                "created_at": j.created_at.isoformat(),
            }
            for j in jobs
        ],
    }


@router.get("/export")
def export_compliance_report(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    db: Session = Depends(get_db),
) -> Any:
    """Export complete redacted violation and audit summary report in JSON or CSV."""
    rows = (
        db.query(Violation, Call)
        .join(Call, Violation.call_id == Call.call_id)
        .order_by(desc(Violation.created_at))
        .all()
    )

    record_audit_event(
        db,
        event_type="REPORT_EXPORTED",
        details={"format": format, "record_count": len(rows)},
        commit=True,
    )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "violation_id",
                "call_id",
                "agent_id",
                "compliance_status",
                "risk_score",
                "violation_type",
                "rule_id",
                "severity",
                "confidence",
                "turn_index",
                "speaker",
                "evidence_redacted",
                "explanation",
                "policy_version",
                "created_at",
            ]
        )
        for v, c in rows:
            writer.writerow(
                [
                    v.violation_id,
                    v.call_id,
                    c.agent_id,
                    c.compliance_status,
                    c.risk_score,
                    v.violation_type,
                    v.rule_id,
                    v.severity,
                    v.confidence,
                    v.turn_index,
                    v.speaker,
                    v.evidence,
                    v.explanation,
                    v.policy_version,
                    v.created_at.isoformat(),
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="voxguard_audit_report.csv"'},
        )

    return {
        "report_type": "voxguard_compliance_audit",
        "total_violations": len(rows),
        "items": [
            {
                "violation_id": v.violation_id,
                "call_id": v.call_id,
                "agent_id": c.agent_id,
                "compliance_status": c.compliance_status,
                "risk_score": c.risk_score,
                "violation_type": v.violation_type,
                "rule_id": v.rule_id,
                "severity": v.severity,
                "confidence": v.confidence,
                "turn_index": v.turn_index,
                "speaker": v.speaker,
                "evidence": v.evidence,
                "explanation": v.explanation,
                "policy_version": v.policy_version,
                "created_at": v.created_at.isoformat(),
            }
            for v, c in rows
        ],
    }
