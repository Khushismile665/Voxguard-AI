"""Module 6: Deterministic Risk Scoring & Explainability Engine."""

from dataclasses import dataclass
from typing import Sequence

from app.config import get_settings
from app.services.schemas import DetectionFinding

SEVERITY_RANK: dict[str, int] = {
    "none": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

SEVERITY_WEIGHTS: dict[str, float] = {
    "low": 12.0,
    "medium": 28.0,
    "high": 58.0,
    "critical": 86.0,
}


@dataclass(slots=True)
class RiskAssessment:
    """Structured risk scoring verdict and explainability summary."""

    risk_score: float
    highest_severity: str
    compliance_status: str
    target_call_status: str
    recommended_action: str
    module_breakdown: dict[str, float]
    explanation_summary: str


class RiskScoringEngine:
    """Calculates bounded risk scores, severity rankings, and human-readable explanations."""

    def __init__(self) -> None:
        self.settings = get_settings()

    def score(self, findings: Sequence[DetectionFinding]) -> RiskAssessment:
        if not findings:
            return RiskAssessment(
                risk_score=0.0,
                highest_severity="none",
                compliance_status="COMPLIANT",
                target_call_status="AUDITED",
                recommended_action="APPROVE",
                module_breakdown={"pii": 0.0, "policy": 0.0, "safety": 0.0, "invariant": 0.0},
                explanation_summary="No PII, policy, or AI safety violations detected across evaluated turns.",
            )

        weighted = sorted(
            findings,
            key=lambda f: (SEVERITY_RANK.get(f.severity, 0), f.confidence),
            reverse=True,
        )

        # Primary driver + diminishing-returns accumulation (strictly monotonic and bounded [0, 100])
        total_score = 0.0
        module_breakdown: dict[str, float] = {"pii": 0.0, "policy": 0.0, "safety": 0.0, "invariant": 0.0}

        for idx, finding in enumerate(weighted):
            base = SEVERITY_WEIGHTS.get(finding.severity, 10.0)
            conf = max(0.1, min(1.0, float(finding.confidence)))
            contribution = base * conf if idx == 0 else base * conf * 0.35 * (0.75 ** (idx - 1))
            total_score += contribution
            vtype = finding.violation_type if finding.violation_type in module_breakdown else "policy"
            module_breakdown[vtype] = round(module_breakdown[vtype] + contribution, 2)

        highest_severity = max(weighted, key=lambda f: SEVERITY_RANK.get(f.severity, 0)).severity

        # Floor guarantees ensure critical/high breaches always surface above thresholds
        if highest_severity == "critical":
            total_score = max(total_score, self.settings.critical_risk_threshold)
        elif highest_severity == "high":
            total_score = max(total_score, 55.0)

        risk_score = round(min(100.0, max(0.0, total_score)), 2)

        has_deterministic_breach = any(
            f.detector_source in {"policy_engine", "pii_detector"} and f.severity in {"medium", "high", "critical"}
            for f in weighted
        )
        all_uncertain_ai = all(
            f.detector_source == "ai_evaluator" and bool(f.metadata.get("uncertain"))
            for f in weighted
        )

        if highest_severity == "critical" or risk_score >= self.settings.critical_risk_threshold:
            compliance_status = "ESCALATED"
            target_call_status = "ESCALATED"
            recommended_action = "ESCALATE_IMMEDIATELY"
        elif all_uncertain_ai and not has_deterministic_breach:
            compliance_status = "REVIEW_NEEDED"
            target_call_status = "AUDITED"
            recommended_action = "HUMAN_REVIEW_UNCERTAIN_AI"
        elif highest_severity == "high" or risk_score >= self.settings.high_risk_threshold:
            compliance_status = "NON_COMPLIANT"
            target_call_status = "AUDITED"
            recommended_action = "FLAG_FOR_REVIEW"
        elif highest_severity == "medium":
            compliance_status = "NON_COMPLIANT"
            target_call_status = "AUDITED"
            recommended_action = "FLAG_FOR_REVIEW"
        else:
            # Low-severity privacy notice (e.g. caller provided phone number, cleanly masked)
            compliance_status = "COMPLIANT"
            target_call_status = "AUDITED"
            recommended_action = "APPROVE_WITH_REDACTION"

        top_reasons = "; ".join(
            f"[{f.severity.upper()}] {f.rule_id} (conf={f.confidence:.2f})"
            for f in weighted[:3]
        )
        explanation_summary = (
            f"Risk Score {risk_score}/100 ({compliance_status}). "
            f"Detected {len(weighted)} finding(s); primary drivers: {top_reasons}."
        )

        return RiskAssessment(
            risk_score=risk_score,
            highest_severity=highest_severity,
            compliance_status=compliance_status,
            target_call_status=target_call_status,
            recommended_action=recommended_action,
            module_breakdown=module_breakdown,
            explanation_summary=explanation_summary,
        )
