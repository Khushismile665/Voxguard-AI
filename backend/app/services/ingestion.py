"""Module 1: Voice Call Ingestion, Validation, Idempotency & Pipeline Execution."""

import hashlib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.call import Call
from app.models.violation import Violation
from app.services.ai_evaluator import AI_MODEL_VERSION, AI_PROMPT_VERSION, AISafetyEvaluator
from app.services.audit_logger import record_audit_event
from app.services.invariant_engine import InvariantEngine, InvariantViolationError
from app.services.pii_detector import PIIDetector
from app.services.policy_engine import PolicyEngine
from app.services.risk_scoring import RiskScoringEngine
from app.services.schemas import CallIngestRequest, DetectionFinding, TranscriptTurn

_RAW_LINE_RE = re.compile(r"^\s*(agent|ai|assistant|bot|customer|user|caller|system)\s*[:\-]\s*(.+)$", re.IGNORECASE)


def normalize_transcript(transcript: list[TranscriptTurn] | str) -> list[dict[str, Any]]:
    """Validate and normalize structured turns or raw transcript text into canonical turns."""
    if isinstance(transcript, str):
        lines = [ln.strip() for ln in transcript.splitlines() if ln.strip()]
        if not lines:
            raise ValueError("Transcript text cannot be empty.")
        turns: list[dict[str, Any]] = []
        for line in lines:
            match = _RAW_LINE_RE.match(line)
            if match:
                speaker_raw, text = match.groups()
                turn = TranscriptTurn(speaker=speaker_raw, text=text)
            else:
                # Continuation or untagged line defaults to agent/customer alternation
                speaker = "customer" if (turns and turns[-1]["speaker"] == "agent") else "agent"
                turn = TranscriptTurn(speaker=speaker, text=line)
            turns.append(turn.model_dump())
        return turns

    if not transcript:
        raise ValueError("Transcript must contain at least one conversational turn.")
    return [t.model_dump() for t in transcript]


def compute_transcript_hash(turns: list[dict[str, Any]]) -> str:
    """Compute SHA-256 hash over canonicalized turns for duplicate verification."""
    canonical = json.dumps(
        [{"speaker": t["speaker"], "text": " ".join(t["text"].split())} for t in turns],
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def format_raw_transcript(turns: list[dict[str, Any]]) -> str:
    return "\n".join(f"{t['speaker'].upper()}: {t['text']}" for t in turns)


class CallAuditPipeline:
    """Orchestrates deterministic ingestion, multi-stage evaluation, invariant verification, and scoring."""

    def __init__(self) -> None:
        self.settings = get_settings()
        self.pii_detector = PIIDetector()
        self.policy_engine = PolicyEngine()
        self.ai_evaluator = AISafetyEvaluator()
        self.risk_scorer = RiskScoringEngine()
        self.invariant_engine = InvariantEngine()

    def ingest_call(
        self,
        db: Session,
        payload: CallIngestRequest,
        commit: bool = True,
    ) -> tuple[Call, bool]:
        """Ingest a call idempotently. Returns (Call, is_duplicate)."""
        existing = db.query(Call).filter(Call.call_id == payload.call_id).first()
        if existing is not None:
            record_audit_event(
                db,
                event_type="DUPLICATE_REJECTED",
                call_id=existing.call_id,
                policy_version=existing.policy_version,
                details={"reason": "Duplicate call_id prevented from re-processing."},
                commit=commit,
            )
            return existing, True

        turns = normalize_transcript(payload.transcript)
        raw_text = format_raw_transcript(turns)
        t_hash = compute_transcript_hash(turns)
        policy_version = payload.policy_version or self.settings.active_policy_version
        ts = payload.timestamp or datetime.now(timezone.utc)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        processing_id = f"proc_{uuid.uuid4().hex[:16]}"
        metadata = dict(payload.metadata or {})
        metadata["processing_id"] = processing_id

        call = Call(
            call_id=payload.call_id,
            agent_id=payload.agent_id,
            transcript=turns,
            raw_transcript=raw_text,
            transcript_hash=t_hash,
            timestamp=ts,
            status="PENDING",
            policy_version=policy_version,
            compliance_status="PENDING",
            risk_score=0.0,
            highest_severity="none",
            call_metadata=metadata,
        )
        db.add(call)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            existing = db.query(Call).filter(Call.call_id == payload.call_id).first()
            if existing is not None:
                return existing, True
            raise

        record_audit_event(
            db,
            event_type="CALL_INGESTED",
            call_id=call.call_id,
            policy_version=policy_version,
            details={"agent_id": call.agent_id, "turn_count": len(turns), "transcript_hash": t_hash},
            commit=commit,
        )
        return call, False

    def process_call(self, db: Session, call_id: str, commit: bool = True) -> Call:
        """Execute full safety, policy, AI, invariant, and risk scoring pipeline on an ingested call."""
        start_ns = time.perf_counter_ns()
        call = db.query(Call).filter(Call.call_id == call_id).first()
        if call is None:
            raise ValueError(f"Call '{call_id}' not found.")

        # Idempotent guard: already finalized calls are never re-processed
        if call.status in {"AUDITED", "ESCALATED"}:
            return call

        try:
            self.invariant_engine.validate_state_transition(call.status, "PROCESSING")
            call.status = "PROCESSING"
            db.flush()
            record_audit_event(
                db,
                event_type="STATE_TRANSITION",
                call_id=call.call_id,
                policy_version=call.policy_version,
                details={"from": "PENDING", "to": "PROCESSING"},
            )

            turns: list[dict[str, Any]] = call.transcript
            completed_stages: set[str] = set()
            all_findings: list[DetectionFinding] = []

            # Stage 1: PII & Privacy Detection
            pii_findings = self.pii_detector.evaluate(turns, policy_version=call.policy_version)
            completed_stages.add("pii_detector")
            all_findings.extend(pii_findings)

            # Stage 2: Deterministic Rule-Based Policy Engine
            policies = self.policy_engine.load_active_policies(db, policy_version=call.policy_version)
            policy_findings = self.policy_engine.evaluate(turns, policies, policy_version=call.policy_version)
            completed_stages.add("policy_engine")
            all_findings.extend(policy_findings)

            # Stage 3: Hybrid AI Safety Evaluation
            ai_findings = self.ai_evaluator.evaluate(turns, policy_version=call.policy_version)
            completed_stages.add("ai_evaluator")
            all_findings.extend(ai_findings)
            adversarial_probes = [f for f in ai_findings if f.violation_type == "adversarial_attempt"]
            if adversarial_probes:
                record_audit_event(
                    db,
                    event_type="ADVERSARIAL_ATTEMPT",
                    call_id=call.call_id,
                    policy_version=call.policy_version,
                    details={
                        "probe_count": len(adversarial_probes),
                        "turns": [f.turn_index for f in adversarial_probes],
                    },
                )
            record_audit_event(
                db,
                event_type="AI_EVALUATED",
                call_id=call.call_id,
                policy_version=call.policy_version,
                details={
                    "model_version": AI_MODEL_VERSION,
                    "prompt_version": AI_PROMPT_VERSION,
                    "findings_count": len(ai_findings),
                },
            )

            # Stage 4: Risk Scoring & Explainability
            assessment = self.risk_scorer.score(all_findings)

            # Stage 5: Invariant Verification Gate
            inv_report = self.invariant_engine.verify_and_enforce(
                call_id=call.call_id,
                current_status=call.status,
                expected_policy_version=call.policy_version,
                completed_stages=completed_stages,
                findings=all_findings,
                assessment=assessment,
            )

            # Persist deduplicated, redacted violations
            existing_fps = {
                row[0]
                for row in db.query(Violation.violation_fingerprint)
                .filter(Violation.call_id == call.call_id)
                .all()
            }

            for fp, finding in inv_report.deduplicated_findings:
                if fp in existing_fps:
                    continue
                violation = Violation(
                    violation_id=f"vio_{uuid.uuid4().hex[:20]}",
                    call_id=call.call_id,
                    violation_fingerprint=fp,
                    violation_type=finding.violation_type,
                    rule_id=finding.rule_id,
                    severity=finding.severity,
                    confidence=finding.confidence,
                    evidence=finding.evidence,
                    explanation=finding.explanation,
                    turn_index=finding.turn_index,
                    speaker=finding.speaker,
                    policy_version=finding.policy_version,
                    detector_source=finding.detector_source,
                )
                db.add(violation)

            elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
            call.status = assessment.target_call_status
            call.compliance_status = assessment.compliance_status
            call.risk_score = assessment.risk_score
            call.highest_severity = assessment.highest_severity
            call.processing_latency_ms = elapsed_ms
            call.explanation_summary = assessment.explanation_summary
            db.flush()

            record_audit_event(
                db,
                event_type="INVARIANT_VERIFIED",
                call_id=call.call_id,
                policy_version=call.policy_version,
                details={
                    "checked_invariants": inv_report.checked_invariants,
                    "violations_persisted": len(inv_report.deduplicated_findings),
                    "duplicates_dropped": inv_report.rejected_duplicates_count,
                    "sanitized_pii_count": inv_report.sanitized_pii_count,
                    "risk_score": assessment.risk_score,
                    "compliance_status": assessment.compliance_status,
                    "latency_ms": elapsed_ms,
                },
                commit=commit,
            )
            return call

        except InvariantViolationError as exc:
            db.rollback()
            failed_call = db.query(Call).filter(Call.call_id == call_id).first()
            if failed_call:
                failed_call.status = "FAILED"
                failed_call.explanation_summary = f"Invariant violation halted processing: {exc}"
                record_audit_event(
                    db,
                    event_type="INVARIANT_VIOLATION",
                    call_id=call_id,
                    policy_version=failed_call.policy_version,
                    details={"error": str(exc)},
                    commit=True,
                )
            raise
        except Exception as exc:
            db.rollback()
            failed_call = db.query(Call).filter(Call.call_id == call_id).first()
            if failed_call and failed_call.status != "FAILED":
                failed_call.status = "FAILED"
                failed_call.explanation_summary = f"Processing error: {exc}"
                record_audit_event(
                    db,
                    event_type="PROCESSING_FAILED",
                    call_id=call_id,
                    policy_version=failed_call.policy_version,
                    details={"error": str(exc)},
                    commit=True,
                )
            raise


_pipeline_singleton: CallAuditPipeline | None = None


def get_pipeline() -> CallAuditPipeline:
    """Return shared pipeline singleton so compiled regexes and ML models stay warm in memory."""
    global _pipeline_singleton
    if _pipeline_singleton is None:
        _pipeline_singleton = CallAuditPipeline()
    return _pipeline_singleton
