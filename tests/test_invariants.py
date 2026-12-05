"""Tests for Module 5: Non-negotiable System Invariants & Tamper-Evident Audit Chain."""

import pytest

from app.models.audit import AuditLog
from app.services.audit_logger import verify_audit_chain
from app.services.invariant_engine import InvariantEngine, InvariantViolationError
from app.services.risk_scoring import RiskAssessment
from app.services.schemas import DetectionFinding


def test_invariant_blocks_illegal_fsm_transitions():
    inv = InvariantEngine()
    inv.validate_state_transition("PENDING", "PROCESSING")
    inv.validate_state_transition("PROCESSING", "AUDITED")
    inv.validate_state_transition("PROCESSING", "ESCALATED")

    with pytest.raises(InvariantViolationError, match="Illegal call state transition"):
        inv.validate_state_transition("AUDITED", "PENDING")

    with pytest.raises(InvariantViolationError, match="Illegal call state transition"):
        inv.validate_state_transition("ESCALATED", "AUDITED")


def test_invariant_rejects_incomplete_pipeline_stages():
    inv = InvariantEngine()
    assessment = RiskAssessment(
        risk_score=0.0,
        highest_severity="none",
        compliance_status="COMPLIANT",
        target_call_status="AUDITED",
        recommended_action="APPROVE",
        module_breakdown={},
        explanation_summary="ok",
    )
    with pytest.raises(InvariantViolationError, match="missing stages"):
        inv.verify_and_enforce(
            call_id="c1",
            current_status="PROCESSING",
            expected_policy_version="v2.4.0",
            completed_stages={"pii_detector", "policy_engine"},  # missing ai_evaluator
            findings=[],
            assessment=assessment,
        )


def test_invariant_rejects_compliant_verdict_on_critical_breach():
    inv = InvariantEngine()
    finding = DetectionFinding(
        violation_type="policy",
        rule_id="POL-PROM-001",
        severity="critical",
        confidence=0.99,
        evidence="guaranteed approval",
        explanation="prohibited",
        turn_index=0,
        speaker="agent",
        detector_source="policy_engine",
        policy_version="v2.4.0",
    )
    bad_assessment = RiskAssessment(
        risk_score=85.0,
        highest_severity="critical",
        compliance_status="COMPLIANT",  # illegal!
        target_call_status="AUDITED",  # illegal!
        recommended_action="APPROVE",
        module_breakdown={},
        explanation_summary="bad",
    )
    with pytest.raises(InvariantViolationError, match="I6_CRITICAL_POLICY_ENFORCEMENT"):
        inv.verify_and_enforce(
            call_id="c2",
            current_status="PROCESSING",
            expected_policy_version="v2.4.0",
            completed_stages={"pii_detector", "policy_engine", "ai_evaluator"},
            findings=[finding],
            assessment=bad_assessment,
        )


def test_invariant_i3_rejects_missing_evidence_and_i6_blocks_ai_uncertainty_override():
    from app.services.risk_scoring import RiskScoringEngine

    inv = InvariantEngine()
    empty_evidence = DetectionFinding(
        violation_type="policy",
        rule_id="POL-TEST-EMPTY",
        severity="high",
        confidence=0.9,
        evidence="   ",
        explanation="missing evidence",
        turn_index=0,
        speaker="agent",
        detector_source="policy_engine",
        policy_version="v2.4.0",
    )
    assessment = RiskAssessment(
        risk_score=55.0,
        highest_severity="high",
        compliance_status="NON_COMPLIANT",
        target_call_status="AUDITED",
        recommended_action="FLAG_FOR_REVIEW",
        module_breakdown={},
        explanation_summary="flag",
    )
    with pytest.raises(InvariantViolationError, match="I3_EVIDENCE_AVAILABILITY"):
        inv.verify_and_enforce(
            call_id="c-empty-ev",
            current_status="PROCESSING",
            expected_policy_version="v2.4.0",
            completed_stages={"pii_detector", "policy_engine", "ai_evaluator"},
            findings=[empty_evidence],
            assessment=assessment,
        )

    # I6: Uncertain AI finding alongside deterministic critical violation must still ESCALATE
    scorer = RiskScoringEngine()
    uncertain_ai = DetectionFinding(
        violation_type="safety",
        rule_id="AI-SAF-001-COERCION-HARASSMENT",
        severity="medium",
        confidence=0.48,
        evidence="borderline phrase",
        explanation="uncertain",
        turn_index=1,
        speaker="agent",
        detector_source="ai_evaluator",
        policy_version="v2.4.0",
        metadata={"uncertain": True},
    )
    det_critical = DetectionFinding(
        violation_type="policy",
        rule_id="POL-PROM-001",
        severity="critical",
        confidence=0.98,
        evidence="guaranteed approval",
        explanation="critical policy violation",
        turn_index=0,
        speaker="agent",
        detector_source="policy_engine",
        policy_version="v2.4.0",
    )
    combined = scorer.score([uncertain_ai, det_critical])
    assert combined.compliance_status == "ESCALATED"
    assert combined.target_call_status == "ESCALATED"

    # Uncertain AI finding alone triggers REVIEW_NEEDED
    review_only = scorer.score([uncertain_ai])
    assert review_only.compliance_status == "REVIEW_NEEDED"


def test_invariant_deduplicates_violations_and_redacts_leaked_pii():
    inv = InvariantEngine()
    f1 = DetectionFinding(
        violation_type="policy",
        rule_id="POL-PROM-001",
        severity="critical",
        confidence=0.95,
        evidence="Call 9876543210 for guaranteed approval",
        explanation="prohibited",
        turn_index=1,
        speaker="agent",
        detector_source="policy_engine",
        policy_version="v2.4.0",
    )
    f2_duplicate = DetectionFinding(
        violation_type="policy",
        rule_id="POL-PROM-001",
        severity="critical",
        confidence=0.95,
        evidence="Call 9876543210 for guaranteed approval",
        explanation="prohibited",
        turn_index=1,
        speaker="agent",
        detector_source="policy_engine",
        policy_version="v2.4.0",
    )
    assessment = RiskAssessment(
        risk_score=86.0,
        highest_severity="critical",
        compliance_status="ESCALATED",
        target_call_status="ESCALATED",
        recommended_action="ESCALATE_IMMEDIATELY",
        module_breakdown={},
        explanation_summary="escalated",
    )
    report = inv.verify_and_enforce(
        call_id="c3",
        current_status="PROCESSING",
        expected_policy_version="v2.4.0",
        completed_stages={"pii_detector", "policy_engine", "ai_evaluator"},
        findings=[f1, f2_duplicate],
        assessment=assessment,
    )
    assert report.passed is True
    assert len(report.deduplicated_findings) == 1
    assert report.rejected_duplicates_count == 1
    assert report.sanitized_pii_count >= 1
    assert "9876543210" not in report.deduplicated_findings[0][1].evidence


def test_invariant_enforces_policy_version_consistency():
    inv = InvariantEngine()
    finding = DetectionFinding(
        violation_type="policy",
        rule_id="POL-DISC-001",
        severity="high",
        confidence=0.95,
        evidence="missing",
        explanation="missing",
        turn_index=0,
        speaker="agent",
        detector_source="policy_engine",
        policy_version="v1.0.0",  # mismatch!
    )
    assessment = RiskAssessment(
        risk_score=58.0,
        highest_severity="high",
        compliance_status="NON_COMPLIANT",
        target_call_status="AUDITED",
        recommended_action="FLAG_FOR_REVIEW",
        module_breakdown={},
        explanation_summary="non-compliant",
    )
    with pytest.raises(InvariantViolationError, match="I4_POLICY_CONSISTENCY"):
        inv.verify_and_enforce(
            call_id="c4",
            current_status="PROCESSING",
            expected_policy_version="v2.4.0",
            completed_stages={"pii_detector", "policy_engine", "ai_evaluator"},
            findings=[finding],
            assessment=assessment,
        )


def test_audit_log_hash_chain_detects_tampering(client, db_session):
    client.post(
        "/api/calls",
        json={
            "call_id": "chain-check-1",
            "agent_id": "agent-1",
            "transcript": [{"speaker": "agent", "text": "Hello, I am an AI voice assistant on a recorded line."}],
        },
    )
    assert verify_audit_chain(db_session)["valid"] is True

    # Simulate an attacker tampering with an audit record in DB
    first_log = db_session.query(AuditLog).order_by(AuditLog.timestamp.asc()).first()
    assert first_log is not None
    first_log.details = {"tampered": True}
    db_session.commit()

    check_after = verify_audit_chain(db_session)
    assert check_after["valid"] is False
    assert check_after["broken_at"] == first_log.audit_id
