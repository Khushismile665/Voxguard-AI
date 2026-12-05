"""One-command end-to-end verification and evaluation runner for VoxGuard AI."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.database import connection as db_conn
from app.services.audit_logger import verify_audit_chain
from app.services.ingestion import get_pipeline
from app.services.policy_engine import seed_default_policies
from app.services.schemas import CallIngestRequest


def main() -> int:
    print("==> [1/3] Running automated test & invariant verification suite...")
    test_res = subprocess.run([sys.executable, "-m", "pytest"], cwd=str(ROOT))
    if test_res.returncode != 0:
        return test_res.returncode

    print("\n==> [2/3] Auditing sample_calls.json and adversarial_calls.json into local DB...")
    db_conn.configure_database(f"sqlite:///{ROOT / 'voxguard.db'}")
    db_conn.init_db()
    db = db_conn.SessionLocal()
    seed_default_policies(db)
    pipeline = get_pipeline()

    sample_calls = json.loads((ROOT / "data" / "sample_calls.json").read_text(encoding="utf-8"))
    adv_calls = json.loads((ROOT / "data" / "adversarial_calls.json").read_text(encoding="utf-8"))

    summary = []
    for item in sample_calls + adv_calls:
        req = CallIngestRequest(
            call_id=item["call_id"],
            agent_id=item["agent_id"],
            transcript=item["transcript"],
            metadata=item.get("metadata", {}),
        )
        call, is_dup = pipeline.ingest_call(db, req, commit=True)
        if not is_dup:
            call = pipeline.process_call(db, call.call_id, commit=True)
        summary.append(
            {
                "call_id": call.call_id,
                "status": call.status,
                "compliance": call.compliance_status,
                "risk_score": call.risk_score,
                "violations": len(call.violations),
            }
        )

    chain = verify_audit_chain(db)
    db.close()
    print(json.dumps({"evaluated_calls": summary, "audit_chain_verification": chain}, indent=2))

    print("\n==> [3/3] Running throughput & accuracy benchmarks (1,500 calls)...")
    bench_res = subprocess.run([sys.executable, str(ROOT / "benchmarks" / "run_benchmarks.py")], cwd=str(ROOT))
    return bench_res.returncode


if __name__ == "__main__":
    raise SystemExit(main())
