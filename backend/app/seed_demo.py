"""Seed baseline policies and audit sample + adversarial demo transcripts."""

import json
from pathlib import Path

from app.database import connection as db_conn
from app.services.audit_logger import verify_audit_chain
from app.services.ingestion import get_pipeline
from app.services.policy_engine import seed_default_policies
from app.services.schemas import CallIngestRequest


def _resolve_data_dir() -> Path:
    here = Path(__file__).resolve()
    for parent in (here.parents[1], here.parents[2]):
        candidate = parent / "data"
        if candidate.exists():
            return candidate
    raise FileNotFoundError("Could not locate 'data/' directory containing sample_calls.json.")


def main() -> int:
    data_dir = _resolve_data_dir()
    db_conn.init_db()
    db = db_conn.SessionLocal()
    try:
        seed_default_policies(db)
        pipeline = get_pipeline()
        sample = json.loads((data_dir / "sample_calls.json").read_text(encoding="utf-8"))
        adversarial = json.loads((data_dir / "adversarial_calls.json").read_text(encoding="utf-8"))

        results = []
        for item in sample + adversarial:
            req = CallIngestRequest(
                call_id=item["call_id"],
                agent_id=item["agent_id"],
                transcript=item["transcript"],
                metadata=item.get("metadata", {}),
            )
            call, is_dup = pipeline.ingest_call(db, req, commit=True)
            if not is_dup:
                call = pipeline.process_call(db, call.call_id, commit=True)
            results.append(
                {
                    "call_id": call.call_id,
                    "status": call.status,
                    "compliance_status": call.compliance_status,
                    "risk_score": call.risk_score,
                    "violations": len(call.violations),
                }
            )

        chain = verify_audit_chain(db)
        print(json.dumps({"seeded_calls": len(results), "audit_chain": chain, "calls": results}, indent=2))
        return 0 if chain["valid"] else 1
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
