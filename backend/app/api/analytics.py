"""API endpoints for monitoring dashboard analytics, latency percentiles, and agent safety scores."""

from collections import defaultdict
import json
from pathlib import Path
from typing import Any

import numpy as np
from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.call import Call
from app.models.violation import Violation
from app.services.audit_logger import verify_audit_chain

router = APIRouter(prefix="/api/analytics", tags=["Analytics"])


@router.get("/overview")
def get_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    """High-level KPIs, latency percentiles, and audit integrity status."""
    total_calls = db.query(func.count(Call.call_id)).scalar() or 0
    escalated_calls = db.query(func.count(Call.call_id)).filter(Call.status == "ESCALATED").scalar() or 0
    compliant_calls = db.query(func.count(Call.call_id)).filter(Call.compliance_status == "COMPLIANT").scalar() or 0
    non_compliant_calls = (
        db.query(func.count(Call.call_id))
        .filter(Call.compliance_status.in_(["NON_COMPLIANT", "ESCALATED"]))
        .scalar()
        or 0
    )
    active_agents = db.query(func.count(func.distinct(Call.agent_id))).scalar() or 0
    total_violations = db.query(func.count(Violation.violation_id)).scalar() or 0
    critical_violations = (
        db.query(func.count(Violation.violation_id)).filter(Violation.severity == "critical").scalar() or 0
    )

    latencies = [
        float(row[0])
        for row in db.query(Call.processing_latency_ms).filter(Call.processing_latency_ms.is_not(None)).all()
    ]
    if latencies:
        arr = np.array(latencies, dtype=float)
        latency_stats = {
            "p50_ms": round(float(np.percentile(arr, 50)), 2),
            "p95_ms": round(float(np.percentile(arr, 95)), 2),
            "p99_ms": round(float(np.percentile(arr, 99)), 2),
            "avg_ms": round(float(np.mean(arr)), 2),
        }
    else:
        latency_stats = {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "avg_ms": 0.0}

    compliance_rate = round((compliant_calls / total_calls) * 100.0, 2) if total_calls > 0 else 100.0
    avg_risk = db.query(func.avg(Call.risk_score)).scalar()
    chain_status = verify_audit_chain(db, limit=1000)

    return {
        "total_calls": total_calls,
        "compliant_calls": compliant_calls,
        "non_compliant_calls": non_compliant_calls,
        "escalated_calls": escalated_calls,
        "compliance_rate_pct": compliance_rate,
        "avg_risk_score": round(float(avg_risk or 0.0), 2),
        "active_agents": active_agents,
        "total_violations": total_violations,
        "critical_violations": critical_violations,
        "latency": latency_stats,
        "daily_scale_target": 100000,
        "audit_chain_valid": chain_status["valid"],
    }


@router.get("/trends")
def get_trends(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Daily compliance rate and call volume trend series."""
    calls = db.query(Call.timestamp, Call.compliance_status, Call.risk_score).order_by(Call.timestamp.asc()).all()
    buckets: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "compliant": 0, "escalated": 0, "risk_sum": 0.0}
    )

    for ts, comp_status, risk in calls:
        day = ts.strftime("%Y-%m-%d") if ts else "unknown"
        buckets[day]["total"] += 1
        if comp_status == "COMPLIANT":
            buckets[day]["compliant"] += 1
        if comp_status == "ESCALATED":
            buckets[day]["escalated"] += 1
        buckets[day]["risk_sum"] += float(risk or 0.0)

    series = []
    for day in sorted(buckets.keys()):
        b = buckets[day]
        total = b["total"]
        series.append(
            {
                "date": day,
                "calls": total,
                "compliant": b["compliant"],
                "escalated": b["escalated"],
                "compliance_pct": round((b["compliant"] / total) * 100.0, 2) if total else 100.0,
                "avg_risk": round(b["risk_sum"] / total, 2) if total else 0.0,
            }
        )

    return {"series": series}


@router.get("/distribution")
def get_violation_distribution(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Breakdown of violations by type, severity, and top rule IDs."""
    by_type_rows = db.query(Violation.violation_type, func.count(Violation.violation_id)).group_by(Violation.violation_type).all()
    by_severity_rows = db.query(Violation.severity, func.count(Violation.violation_id)).group_by(Violation.severity).all()
    by_rule_rows = (
        db.query(Violation.rule_id, func.count(Violation.violation_id))
        .group_by(Violation.rule_id)
        .order_by(func.count(Violation.violation_id).desc())
        .limit(10)
        .all()
    )

    return {
        "by_type": [{"name": t, "count": c} for t, c in by_type_rows],
        "by_severity": [{"name": s, "count": c} for s, c in by_severity_rows],
        "top_rules": [{"rule_id": r, "count": c} for r, c in by_rule_rows],
    }


@router.get("/agents")
def get_agent_performance(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Agent-wise safety compliance scorecards."""
    calls = db.query(Call.agent_id, Call.compliance_status, Call.risk_score).all()
    grouped: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"calls": 0, "compliant": 0, "escalated": 0, "risk_sum": 0.0}
    )

    for agent_id, comp_status, risk in calls:
        g = grouped[agent_id]
        g["calls"] += 1
        if comp_status == "COMPLIANT":
            g["compliant"] += 1
        if comp_status == "ESCALATED":
            g["escalated"] += 1
        g["risk_sum"] += float(risk or 0.0)

    agents = []
    for agent_id, g in grouped.items():
        total = g["calls"]
        agents.append(
            {
                "agent_id": agent_id,
                "total_calls": total,
                "compliant_calls": g["compliant"],
                "escalated_calls": g["escalated"],
                "compliance_pct": round((g["compliant"] / total) * 100.0, 2) if total else 100.0,
                "avg_risk_score": round(g["risk_sum"] / total, 2) if total else 0.0,
            }
        )

    agents.sort(key=lambda item: (-item["compliance_pct"], item["avg_risk_score"]))
    return {"agents": agents}


@router.get("/evaluation")
def get_detection_performance() -> dict[str, Any]:
    """Return latest held-out detection performance metrics (Precision, Recall, F1, FP, FN)."""
    here = Path(__file__).resolve()
    results_path = next(
        (p / "benchmarks" / "results.json" for p in (here.parents[3], here.parents[2], here.parents[1]) if (p / "benchmarks" / "results.json").exists()),
        here.parents[3] / "benchmarks" / "results.json",
    )
    if results_path.exists():
        data = json.loads(results_path.read_text(encoding="utf-8"))
        return {
            "heldout_eval_calls": data.get("heldout_eval_calls", 0),
            "projected_daily_capacity": data.get("projected_daily_capacity", 0),
            "ingest_latency_ms": data.get("ingest_latency_ms", {}),
            "latency_ms": data.get("latency_ms", {}),
            "error_rate_pct": data.get("error_rate_pct", 0.0),
            "accuracy": data.get("accuracy", {}),
        }
    return {
        "heldout_eval_calls": 0,
        "projected_daily_capacity": 0,
        "latency_ms": {},
        "accuracy": {"tp": 0, "fp": 0, "tn": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0, "raw_pii_leaks": 0},
    }


@router.get("")
def get_analytics_summary(db: Session = Depends(get_db)) -> dict[str, Any]:
    """Unified analytics endpoint combining overview KPIs, trends, distribution, agents, and evaluation."""
    return {
        "overview": get_overview(db),
        "trends": get_trends(db)["series"],
        "distribution": get_violation_distribution(db),
        "agents": get_agent_performance(db)["agents"],
        "evaluation": get_detection_performance(),
    }
