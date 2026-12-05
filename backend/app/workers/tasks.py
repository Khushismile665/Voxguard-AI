"""Celery asynchronous task queue with retries, timeouts, idempotency, and dead-letter tracking."""

import logging
import uuid
from celery import Celery
from celery.exceptions import SoftTimeLimitExceeded
from fastapi import BackgroundTasks

from app.config import get_settings
from app.database import connection as db_conn
from app.models.audit import FailedJob
from app.models.call import Call
from app.services.audit_logger import record_audit_event
from app.services.ingestion import get_pipeline
from app.services.invariant_engine import InvariantViolationError

logger = logging.getLogger(__name__)
settings = get_settings()

# Non-retryable exceptions must fail immediately to the dead-letter queue without infinite retries
PERMANENT_FAILURE_TYPES = (ValueError, KeyError, TypeError, InvariantViolationError)

celery_app = Celery(
    "voxguard",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    task_soft_time_limit=15,
    task_time_limit=30,
    worker_prefetch_multiplier=4,
    task_routes={
        "voxguard.process_call": {"queue": "voxguard_calls"},
        "voxguard.process_batch": {"queue": "voxguard_calls"},
        "voxguard.dead_letter": {"queue": "voxguard_dlq"},
    },
)


def record_failed_job(
    call_id: str | None,
    task_name: str,
    exc: Exception,
    retry_count: int,
    permanent: bool,
) -> FailedJob:
    """Persist a failed or dead-lettered job into the failed_jobs table and audit log."""
    db = db_conn.SessionLocal()
    try:
        job = FailedJob(
            job_id=f"dlq_{uuid.uuid4().hex[:16]}",
            call_id=call_id,
            task_name=task_name,
            error_type=type(exc).__name__,
            error_message=str(exc)[:1000],
            retry_count=retry_count,
            permanent_failure=permanent,
            status="DEAD_LETTERED",
        )
        db.add(job)
        call_exists = bool(call_id and db.query(Call.call_id).filter(Call.call_id == call_id).first())
        record_audit_event(
            db,
            event_type="DEAD_LETTERED",
            call_id=call_id if call_exists else None,
            details={
                "job_id": job.job_id,
                "target_call_id": call_id,
                "task_name": task_name,
                "error_type": job.error_type,
                "retry_count": retry_count,
                "permanent_failure": permanent,
            },
            commit=True,
        )
        return job
    finally:
        db.close()


def _run_call_in_session(call_id: str) -> dict:
    db = db_conn.SessionLocal()
    try:
        call = get_pipeline().process_call(db, call_id, commit=True)
        return {
            "call_id": call.call_id,
            "status": call.status,
            "compliance_status": call.compliance_status,
            "risk_score": call.risk_score,
        }
    finally:
        db.close()


@celery_app.task(
    name="voxguard.process_call",
    bind=True,
    max_retries=3,
    soft_time_limit=15,
    time_limit=30,
)
def process_call_task(self, call_id: str) -> dict:
    """Idempotent Celery worker task with timeout, bounded retries, and dead-letter handling."""
    retries = getattr(self.request, "retries", 0) or 0
    try:
        return _run_call_in_session(call_id)
    except PERMANENT_FAILURE_TYPES as exc:
        logger.error("Permanent validation/invariant failure for call %s (no retry): %s", call_id, exc)
        dlq = record_failed_job(call_id, "voxguard.process_call", exc, retry_count=retries, permanent=True)
        return {"call_id": call_id, "status": "DEAD_LETTERED", "job_id": dlq.job_id}
    except (SoftTimeLimitExceeded, Exception) as exc:
        if retries >= self.max_retries:
            logger.error("Max retries (%d) exhausted for call %s; moving to DLQ: %s", self.max_retries, call_id, exc)
            dlq = record_failed_job(call_id, "voxguard.process_call", exc, retry_count=retries, permanent=False)
            return {"call_id": call_id, "status": "DEAD_LETTERED", "job_id": dlq.job_id}
        backoff = 2 ** retries
        logger.warning("Transient error for call %s (retry %d/%d in %ds): %s", call_id, retries + 1, self.max_retries, backoff, exc)
        raise self.retry(exc=exc, countdown=backoff)


@celery_app.task(
    name="voxguard.process_batch",
    bind=True,
    max_retries=2,
    soft_time_limit=60,
    time_limit=90,
)
def process_batch_calls_task(self, call_ids: list[str]) -> list[dict]:
    """Celery task to process a micro-batch of calls idempotently with per-call DLQ isolation."""
    db = db_conn.SessionLocal()
    pipeline = get_pipeline()
    results: list[dict] = []
    try:
        for cid in call_ids:
            try:
                call = pipeline.process_call(db, cid, commit=True)
                results.append({"call_id": call.call_id, "status": call.status, "risk_score": call.risk_score})
            except PERMANENT_FAILURE_TYPES as exc:
                dlq = record_failed_job(cid, "voxguard.process_batch", exc, retry_count=0, permanent=True)
                results.append({"call_id": cid, "status": "DEAD_LETTERED", "job_id": dlq.job_id})
        return results
    finally:
        db.close()


def enqueue_call_processing(call_id: str, background_tasks: BackgroundTasks | None = None) -> str:
    """Dispatch call processing to Celery/Redis if enabled, else FastAPI BackgroundTasks or inline."""
    if get_settings().use_celery:
        try:
            process_call_task.delay(call_id)
            return "celery"
        except Exception as exc:
            logger.warning("Celery dispatch unavailable (%s); falling back to in-process execution.", exc)

    if background_tasks is not None:
        background_tasks.add_task(_run_call_in_session, call_id)
        return "background_task"

    _run_call_in_session(call_id)
    return "inline"
