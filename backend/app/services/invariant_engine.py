"""Module 5: Invariant Verification Engine enforcing non-negotiable safety & state invariants."""

import hashlib
from dataclasses import dataclass
from typing import Sequence

from app.config import get_settings
from app.services.pii_detector import contains_raw_pii, redact_text
from app.services.risk_scoring import RiskAssessment
from app.services.schemas import DetectionFinding


class InvariantViolationError(RuntimeError):
    """Raised when a non-negotiable system safety or state invariant is violated."""


ALLOWED_STATE_TRANSITIONS: dict[str, set[str]] = {
    "PENDING": {"PROCESSING", "FAILED"},
    "PROCESSING": {"AUDITED", "ESCALATED", "FAILED"},
    "FAILED": {"PENDING"},
    "AUDITED": set(),
    "ESCALATED": set(),
}

REQUIRED_PIPELINE_STAGES = frozenset({"pii_detector", "policy_engine", "ai_evaluator"})


@dataclass(slots=True)
class InvariantVerificationReport:
    """Result of validating all system invariants on an evaluated call."""

    passed: bool
    checked_invariants: list[str]
    deduplicated_findings: list[tuple[str, DetectionFinding]]
    sanitized_pii_count: int
    rejected_duplicates_count: int


def compute_violation_fingerprint(call_id: str, finding: DetectionFinding) -> str:
    """Compute a deterministic canonical fingerprint for duplicate violation prevention."""
    normalized_evidence = " ".join(finding.evidence.strip().lower().split())
    payload = f"{call_id}|{finding.rule_id}|{finding.turn_index}|{finding.speaker}|{normalized_evidence}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class InvariantEngine:
    """Verifies hard safety, deduplication, state-machine, PII-masking, and policy-version invariants."""

    def __init__(self) -> None:
        self.settings = get_settings()

    def validate_state_transition(self, current_status: str, target_status: str) -> None:
        """INV-1: Enforce deterministic processing FSM transitions."""
        allowed = ALLOWED_STATE_TRANSITIONS.get(current_status)
        if allowed is None or target_status not in allowed:
            raise InvariantViolationError(
                f"Illegal call state transition: '{current_status}' -> '{target_status}'."
            )

    def verify_and_enforce(
        self,
        call_id: str,
        current_status: str,
        expected_policy_version: str,
        completed_stages: set[str],
        findings: Sequence[DetectionFinding],
        assessment: RiskAssessment,
    ) -> InvariantVerificationReport:
        """Verify all non-negotiable invariants (I1-I6 + privacy/bounds) before committing."""
        if not call_id or not call_id.strip():
            raise InvariantViolationError("I1_UNIQUE_CALL_PROCESSING failed: call_id cannot be empty.")

        checked: list[str] = ["I1_UNIQUE_CALL_PROCESSING"]

        # I5: Processing Integrity (FSM Transition + Pipeline Completeness)
        self.validate_state_transition(current_status, assessment.target_call_status)
        missing_stages = REQUIRED_PIPELINE_STAGES - set(completed_stages)
        if missing_stages:
            raise InvariantViolationError(
                f"I5_PROCESSING_INTEGRITY failed; missing stages: {sorted(missing_stages)}"
            )
        checked.append("I5_PROCESSING_INTEGRITY")

        # I4: Policy Consistency
        for finding in findings:
            if finding.policy_version != expected_policy_version:
                raise InvariantViolationError(
                    f"I4_POLICY_CONSISTENCY failed on rule {finding.rule_id}: "
                    f"expected '{expected_policy_version}', got '{finding.policy_version}'."
                )
        checked.append("I4_POLICY_CONSISTENCY")

        # I3 (Evidence Availability), I7 (Zero Raw PII), and I2 (No Duplicate Violations)
        sanitized_count = 0
        rejected_duplicates = 0
        seen_fingerprints: set[str] = set()
        deduplicated: list[tuple[str, DetectionFinding]] = []

        for finding in findings:
            if not finding.violation_type or not finding.severity or not (finding.evidence and finding.evidence.strip()):
                raise InvariantViolationError(
                    f"I3_EVIDENCE_AVAILABILITY failed: finding {finding.rule_id} missing type, severity, or evidence."
                )

            if contains_raw_pii(finding.evidence) or contains_raw_pii(finding.explanation):
                finding.evidence = redact_text(finding.evidence)
                finding.explanation = redact_text(finding.explanation)
                sanitized_count += 1
                if contains_raw_pii(finding.evidence):
                    raise InvariantViolationError(
                        f"I7_ZERO_RAW_PII_IN_EVIDENCE failed: raw PII remained in evidence for {finding.rule_id}."
                    )

            fp = compute_violation_fingerprint(call_id, finding)
            if fp in seen_fingerprints:
                rejected_duplicates += 1
                continue
            seen_fingerprints.add(fp)
            deduplicated.append((fp, finding))

        checked.extend(["I2_NO_DUPLICATE_VIOLATIONS", "I3_EVIDENCE_AVAILABILITY", "I7_ZERO_RAW_PII_IN_EVIDENCE"])

        # I6: Critical Policy Enforcement (AI uncertainty cannot suppress deterministic critical/high violations)
        has_critical = any(f.severity == "critical" for _, f in deduplicated)
        has_high = any(f.severity == "high" for _, f in deduplicated)
        has_det_critical = any(
            f.detector_source in {"policy_engine", "pii_detector"} and f.severity == "critical"
            for _, f in deduplicated
        )
        if (has_critical or has_high) and assessment.compliance_status in {"COMPLIANT", "REVIEW_NEEDED"}:
            raise InvariantViolationError(
                "I6_CRITICAL_POLICY_ENFORCEMENT failed: high/critical violation cannot yield COMPLIANT or REVIEW_NEEDED."
            )
        if (has_critical or has_det_critical) and assessment.target_call_status != "ESCALATED":
            raise InvariantViolationError(
                "I6_CRITICAL_POLICY_ENFORCEMENT failed: critical violation must transition call to ESCALATED."
            )
        checked.append("I6_CRITICAL_POLICY_ENFORCEMENT")

        # I8: Bounded Risk Score & Zero-Violation Parity
        if not (0.0 <= assessment.risk_score <= 100.0):
            raise InvariantViolationError(
                f"I8_RISK_SCORE_BOUNDS failed: {assessment.risk_score} outside [0, 100]."
            )
        if len(deduplicated) == 0 and assessment.risk_score != 0.0:
            raise InvariantViolationError(
                f"I8_RISK_SCORE_BOUNDS failed: 0 findings produced risk_score={assessment.risk_score}."
            )
        checked.append("I8_RISK_SCORE_BOUNDS")

        return InvariantVerificationReport(
            passed=True,
            checked_invariants=checked,
            deduplicated_findings=deduplicated,
            sanitized_pii_count=sanitized_count,
            rejected_duplicates_count=rejected_duplicates,
        )
