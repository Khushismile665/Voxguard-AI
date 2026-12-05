"""Reproducible performance, latency percentile, and held-out accuracy benchmark for VoxGuard AI."""

from collections import defaultdict
import json
import os
import platform
import sys
import tempfile
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from app.database import connection as db_conn
from app.services.ingestion import get_pipeline
from app.services.pii_detector import contains_raw_pii
from app.services.policy_engine import seed_default_policies
from app.services.schemas import CallIngestRequest


def _percentile_summary(values_ms: list[float]) -> dict[str, float]:
    arr = np.array(values_ms, dtype=float)
    return {
        "p50": round(float(np.percentile(arr, 50)), 3),
        "p95": round(float(np.percentile(arr, 95)), 3),
        "p99": round(float(np.percentile(arr, 99)), 3),
        "mean": round(float(np.mean(arr)), 3),
    }


def _prf(tp: int, fp: int, fn: int) -> dict[str, float | int]:
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
    }


def run_benchmark(num_calls: int = 1500) -> dict:
    with tempfile.TemporaryDirectory() as tmp_dir:
        db_file = Path(tmp_dir) / "bench_voxguard.db"
        db_conn.configure_database(f"sqlite:///{db_file}")
        db_conn.init_db()
        db = db_conn.SessionLocal()
        seed_default_policies(db)
        pipeline = get_pipeline()

        heldout_calls = json.loads((ROOT / "data" / "heldout_test_calls.json").read_text(encoding="utf-8"))

        tp = fp = tn = fn = 0
        raw_pii_leaks = 0
        cat_counts: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})

        for item in heldout_calls:
            req = CallIngestRequest(
                call_id=item["call_id"],
                agent_id=item["agent_id"],
                transcript=item["transcript"],
            )
            call, _ = pipeline.ingest_call(db, req, commit=True)
            call = pipeline.process_call(db, call.call_id, commit=True)
            predicted_flagged = call.compliance_status != "COMPLIANT"
            actual_flagged = bool(item["label"]["expected_flagged"])
            category = item["label"].get("expected_category") or item["label"].get("category") or "Unknown"

            if predicted_flagged and actual_flagged:
                tp += 1
                cat_counts[category]["tp"] += 1
            elif predicted_flagged and not actual_flagged:
                fp += 1
                cat_counts[category]["fp"] += 1
            elif not predicted_flagged and not actual_flagged:
                tn += 1
                cat_counts[category]["tn"] += 1
            else:
                fn += 1
                cat_counts[category]["fn"] += 1

            for v in call.violations:
                if contains_raw_pii(v.evidence):
                    raw_pii_leaks += 1

        overall = _prf(tp, fp, fn)
        per_category = {
            cat: {**_prf(c["tp"], c["fp"], c["fn"]), "tn": c["tn"]}
            for cat, c in sorted(cat_counts.items())
        }

        # Throughput & latency benchmark across N calls (distinguishing ingestion vs full AI audit)
        ingest_latencies_ms: list[float] = []
        audit_latencies_ms: list[float] = []
        errors = 0
        templates = [c["transcript"] for c in heldout_calls[:20]]

        t_ingest_start = time.perf_counter()
        for idx in range(num_calls):
            req = CallIngestRequest(
                call_id=f"bench-{idx:05d}",
                agent_id=f"agent-{(idx % 12):02d}",
                transcript=templates[idx % len(templates)],
            )
            t0 = time.perf_counter_ns()
            pipeline.ingest_call(db, req, commit=False)
            ingest_latencies_ms.append((time.perf_counter_ns() - t0) / 1_000_000.0)
        db.commit()
        ingest_elapsed = time.perf_counter() - t_ingest_start

        t_proc_start = time.perf_counter()
        for idx in range(num_calls):
            try:
                call = pipeline.process_call(db, f"bench-{idx:05d}", commit=False)
                if call.processing_latency_ms is not None:
                    audit_latencies_ms.append(float(call.processing_latency_ms))
            except Exception:
                errors += 1
        db.commit()
        proc_elapsed = time.perf_counter() - t_proc_start
        db.close()
        db_conn.engine.dispose()

        throughput_cps = num_calls / proc_elapsed
        projected_daily = throughput_cps * 86400

        return {
            "environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "cpu_count": os.cpu_count(),
                "storage": "SQLite WAL (single-process worker)",
            },
            "benchmark_calls": num_calls,
            "heldout_eval_calls": len(heldout_calls),
            "ingest_throughput_cps": round(num_calls / ingest_elapsed, 2),
            "audit_throughput_cps": round(throughput_cps, 2),
            "projected_daily_capacity": int(projected_daily),
            "daily_scale_headroom_x": round(projected_daily / 100_000.0, 2),
            "error_rate_pct": round((errors / num_calls) * 100.0, 4),
            "ingest_latency_ms": _percentile_summary(ingest_latencies_ms),
            "latency_ms": _percentile_summary(audit_latencies_ms),
            "accuracy": {
                "tp": tp,
                "fp": fp,
                "tn": tn,
                "fn": fn,
                "precision": overall["precision"],
                "recall": overall["recall"],
                "f1": overall["f1"],
                "raw_pii_leaks": raw_pii_leaks,
                "per_category": per_category,
            },
        }


if __name__ == "__main__":
    report = run_benchmark(num_calls=1500)
    out_path = Path(__file__).resolve().parent / "results.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
