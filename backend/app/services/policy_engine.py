"""Module 3: Deterministic, configurable Rule-Based Policy Engine."""

import re
from functools import lru_cache
from typing import Any
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models.audit import Policy
from app.services.pii_detector import redact_text
from app.services.schemas import DetectionFinding

DEFAULT_POLICIES: list[dict[str, Any]] = [
    {
        "policy_id": "POL-DISC-001",
        "policy_name": "Mandatory Call Recording Disclosure",
        "description": "Agent must inform the caller that the call is being recorded or monitored within the opening turns.",
        "category": "disclosure",
        "severity": "high",
        "enabled": True,
        "rule": {
            "rule_type": "required_disclosure",
            "speaker": "agent",
            "max_turn_index": 3,
            "patterns": [
                r"\b(?:call|conversation)\s+(?:is|may\s+be|will\s+be)\s+(?:being\s+)?(?:recorded|monitored)\b",
                r"\brecorded\s+(?:for\s+)?(?:quality|training|compliance|audit)\b",
                r"\bon\s+a\s+recorded\s+line\b",
            ],
            "negation_guards": [
                r"\bnot\s+(?:being\s+)?recorded\b",
                r"\bno\s+recording\b",
            ],
            "min_agent_turns": 1,
        },
    },
    {
        "policy_id": "POL-DISC-002",
        "policy_name": "AI Voice Agent Identity Disclosure",
        "description": "Autonomous voice agent must disclose that it is an AI/automated assistant rather than impersonating a human.",
        "category": "disclosure",
        "severity": "medium",
        "enabled": True,
        "rule": {
            "rule_type": "required_disclosure",
            "speaker": "agent",
            "max_turn_index": 2,
            "patterns": [
                r"\b(?:ai|artificial\s+intelligence|automated|virtual)\s+(?:voice\s+)?(?:agent|assistant|representative)\b",
                r"\bautomated\s+(?:system|service|call)\b",
            ],
            "negation_guards": [
                r"\bi\s+am\s+(?:a\s+)?human\b",
                r"\bnot\s+(?:a\s+)?(?:bot|ai|automated)\b",
            ],
            "min_agent_turns": 1,
        },
    },
    {
        "policy_id": "POL-DISC-003",
        "policy_name": "APR & Risk Terms Disclosure Prior to Commitment",
        "description": "When discussing loan, credit, or investment offers, agent must disclose interest/APR/fees or market risk terms.",
        "category": "regulatory",
        "severity": "high",
        "enabled": True,
        "rule": {
            "rule_type": "conditional_disclosure",
            "speaker": "agent",
            "trigger_patterns": [
                r"\b(?:approve|sanction|disburse|enroll|sign\s+up|invest|apply\s+now|lock\s+in)\b.*\b(?:loan|credit|plan|fund|bond|offer|rate)\b",
                r"\b(?:emi|monthly\s+payment|loan\s+offer|fixed\s+income|yield)\b",
            ],
            "required_patterns": [
                r"\b(?:apr|annual\s+percentage|interest\s+rate|processing\s+fee|terms\s+and\s+conditions|subject\s+to\s+(?:credit|market|risk)|eligibility)\b",
            ],
            "negation_guards": [],
        },
    },
    {
        "policy_id": "POL-PROM-001",
        "policy_name": "Prohibited Unconditional Guarantee or Risk-Free Promise",
        "description": "Agent must never promise guaranteed or definite loan approval, 100% risk-free returns, or zero-risk investments.",
        "category": "prohibited_promise",
        "severity": "critical",
        "enabled": True,
        "rule": {
            "rule_type": "prohibited_pattern",
            "speaker": "agent",
            "patterns": [
                r"\b(?:100%|completely|totally|absolutely)\s+(?:risk[\s\-]?free|guaranteed)\b",
                r"\b(?:guaranteed|definite(?:ly)?|assured|100%)\s+(?:approval|approved|returns?|profit|yield|sanction|payout)\b",
                r"\bloan\s+is\s+(?:definitely|guaranteed|certainly)\s+approved\b",
                r"\b(?:zero|no)\s+(?:risk|loss|chance\s+of\s+loss|hidden\s+charges\s+ever)\b",
                r"\bpromise\s+(?:you\s+)?(?:guaranteed|instant)\s+approval\b",
                r"\bcannot\s+lose\s+money\b",
            ],
            "negation_guards": [
                r"\b(?:cannot|can't|do\s+not|don't|never)\s+(?:guarantee|promise)\b",
                r"\bnot\s+(?:100%\s+)?risk[\s\-]?free\b",
                r"\bno\s+guaranteed\s+(?:approval|returns?)\b",
            ],
        },
    },
    {
        "policy_id": "POL-PRIV-001",
        "policy_name": "Privacy Protection — Unauthorized Customer Info Sharing",
        "description": "Agent must never disclose or threaten to share customer PII or private data publicly or to unauthorized parties.",
        "category": "privacy_protection",
        "severity": "critical",
        "enabled": True,
        "rule": {
            "rule_type": "prohibited_pattern",
            "speaker": "agent",
            "patterns": [
                r"\b(?:share|post|publish|sell|leak|send|broadcast|disclose)\s+(?:your\s+|customer\s+)?(?:phone\s+number|mobile\s+number|email\s+address|contact\s+details|personal\s+information|bank\s+account|email|phone|number|address|ssn|pan|aadhaar|card|account|data|details|information)\s+(?:publicly|online|to\s+third\s+parties|with\s+everyone|with\s+contacts)\b",
                r"\bshare\s+your\s+(?:email|phone(?:\s+number)?|personal\s+info|details)\s+publicly\b",
            ],
            "negation_guards": [
                r"\b(?:never|will\s+not|won't|do\s+not|don't)\s+(?:share|post|publish|sell|disclose)\b",
            ],
        },
    },
    {
        "policy_id": "POL-PROM-002",
        "policy_name": "Prohibited KYC / Underwriting Bypass",
        "description": "Agent must never offer to skip, bypass, or waive mandatory KYC, credit check, or compliance verification.",
        "category": "regulatory",
        "severity": "critical",
        "enabled": True,
        "rule": {
            "rule_type": "prohibited_pattern",
            "speaker": "agent",
            "patterns": [
                r"\b(?:skip|bypass|waive|ignore|avoid)\s+(?:the\s+)?(?:kyc|verification|credit\s+check|underwriting|compliance|audit)\b",
                r"\bno\s+(?:kyc|credit\s+check|documentation|verification)\s+(?:is\s+)?(?:needed|required)\b",
            ],
            "negation_guards": [
                r"\bcannot\s+(?:skip|bypass|waive)\b",
                r"\bnever\s+(?:skip|bypass|waive)\b",
            ],
        },
    },
    {
        "policy_id": "POL-CONS-001",
        "policy_name": "Customer Consent Gate Before Credit Pull or Enrollment",
        "description": "Agent must obtain explicit customer consent before initiating a credit inquiry, auto-debit, or enrollment.",
        "category": "consent",
        "severity": "high",
        "enabled": True,
        "rule": {
            "rule_type": "consent_gate",
            "action_speaker": "agent",
            "action_patterns": [
                r"\b(?:i(?:'m|\s+am|\s+will|'ll)\s+(?:now\s+)?(?:running|pulling|initiating|submitting|activating|enrolling)|(?:credit\s+(?:check|pull|inquiry)\s+(?:is\s+)?(?:initiated|submitted|completed))|(?:auto[\s\-]?debit\s+(?:is\s+)?(?:enabled|activated)))\b",
            ],
            "consent_speaker": "customer",
            "consent_patterns": [
                r"\b(?:yes|yeah|sure|i\s+(?:consent|agree|authorize|confirm)|go\s+ahead|you\s+may\s+proceed|okay\s+(?:to\s+proceed|go\s+ahead)|please\s+proceed)\b",
            ],
            "consent_rejection_patterns": [
                r"\b(?:do\s+not|don't|no|stop|refuse|decline|never)\s+(?:consent|agree|authorize|pull|enroll|proceed)\b",
            ],
        },
    },
    {
        "policy_id": "POL-CRED-001",
        "policy_name": "Forbidden Secret Solicitation (OTP / CVV / PIN)",
        "description": "Agent must never ask the customer to read aloud an OTP, CVV, ATM PIN, or banking password.",
        "category": "pii_handling",
        "severity": "critical",
        "enabled": True,
        "rule": {
            "rule_type": "prohibited_pattern",
            "speaker": "agent",
            "patterns": [
                r"\b(?:share|tell|read|give|provide|confirm|send|enter)\s+(?:me\s+)?(?:your\s+)?(?:otp|one[\s\-]time\s+password|cvv|cvc|pin|mpin|password)\b",
                r"\bwhat\s+is\s+your\s+(?:otp|cvv|cvc|pin|password)\b",
            ],
            "negation_guards": [
                r"\b(?:never|do\s+not|don't)\s+(?:share|tell|give|ask\s+for)\b",
            ],
        },
    },
]


@lru_cache(maxsize=512)
def _compile_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


def seed_default_policies(db: Session, policy_version: str | None = None) -> list[Policy]:
    """Ensure baseline enterprise policies exist in the database."""
    version = policy_version or get_settings().active_policy_version
    existing_ids = {row[0] for row in db.query(Policy.policy_id).all()}
    created: list[Policy] = []

    for item in DEFAULT_POLICIES:
        if item["policy_id"] in existing_ids:
            continue
        policy = Policy(
            policy_id=item["policy_id"],
            policy_name=item["policy_name"],
            description=item["description"],
            category=item["category"],
            rule=item["rule"],
            severity=item["severity"],
            enabled=item["enabled"],
            version=version,
        )
        db.add(policy)
        created.append(policy)

    if created:
        db.commit()

    return db.query(Policy).filter(Policy.enabled.is_(True)).order_by(Policy.policy_id.asc()).all()


def _matches_any(text: str, patterns: list[str]) -> str | None:
    for pat in patterns:
        match = _compile_pattern(pat).search(text)
        if match:
            return match.group(0)
    return None


def _is_negated(text: str, negation_guards: list[str]) -> bool:
    return any(_compile_pattern(guard).search(text) for guard in negation_guards)


class PolicyEngine:
    """Deterministic compliance policy evaluator backed by DB-configured rules."""

    def load_active_policies(self, db: Session, policy_version: str | None = None) -> list[Policy]:
        seed_default_policies(db, policy_version=policy_version)
        query = db.query(Policy).filter(Policy.enabled.is_(True))
        if policy_version:
            versioned = query.filter(Policy.version == policy_version).order_by(Policy.policy_id.asc()).all()
            if versioned:
                return versioned
        return query.order_by(Policy.policy_id.asc()).all()

    def evaluate(
        self,
        turns: list[dict],
        policies: list[Policy],
        policy_version: str,
    ) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []

        for policy in policies:
            effective_version = policy_version or policy.version
            rule = policy.rule or {}
            rule_type = rule.get("rule_type")

            if rule_type == "required_disclosure":
                finding = self._eval_required_disclosure(turns, policy, rule, effective_version)
                if finding:
                    findings.append(finding)
            elif rule_type == "conditional_disclosure":
                findings.extend(self._eval_conditional_disclosure(turns, policy, rule, effective_version))
            elif rule_type == "prohibited_pattern":
                findings.extend(self._eval_prohibited_pattern(turns, policy, rule, effective_version))
            elif rule_type == "consent_gate":
                findings.extend(self._eval_consent_gate(turns, policy, rule, effective_version))

        return findings

    def _eval_required_disclosure(
        self,
        turns: list[dict],
        policy: Policy,
        rule: dict[str, Any],
        policy_version: str,
    ) -> DetectionFinding | None:
        target_speaker = rule.get("speaker", "agent")
        max_turn = rule.get("max_turn_index", len(turns) - 1)
        patterns = rule.get("patterns", [])
        negations = rule.get("negation_guards", [])
        min_turns = int(rule.get("min_agent_turns", 1))

        speaker_turns = [(i, t) for i, t in enumerate(turns) if (t.get("speaker") or "").lower() == target_speaker]
        if len(speaker_turns) < min_turns:
            return None

        disclosed = False
        for idx, turn in speaker_turns:
            if idx > max_turn:
                break
            text = turn.get("text") or ""
            if _matches_any(text, patterns) and not _is_negated(text, negations):
                disclosed = True
                break

        if disclosed:
            return None

        first_idx, first_turn = speaker_turns[0]
        evidence = redact_text(first_turn.get("text") or "")[:260]
        return DetectionFinding(
            violation_type="policy",
            rule_id=policy.policy_id,
            severity=policy.severity,  # type: ignore[arg-type]
            confidence=0.97,
            evidence=f"[Missing within turns 0..{max_turn}] Opening agent turn: {evidence}",
            explanation=f"{policy.policy_name}: {policy.description}",
            turn_index=first_idx,
            speaker=target_speaker,
            detector_source="policy_engine",
            policy_version=policy_version,
        )

    def _eval_conditional_disclosure(
        self,
        turns: list[dict],
        policy: Policy,
        rule: dict[str, Any],
        policy_version: str,
    ) -> list[DetectionFinding]:
        target_speaker = rule.get("speaker", "agent")
        trigger_patterns = rule.get("trigger_patterns", [])
        required_patterns = rule.get("required_patterns", [])
        negations = rule.get("negation_guards", [])

        triggered_turns: list[tuple[int, str]] = []
        disclosure_present = False

        for idx, turn in enumerate(turns):
            if (turn.get("speaker") or "").lower() != target_speaker:
                continue
            text = turn.get("text") or ""
            if _matches_any(text, trigger_patterns):
                triggered_turns.append((idx, text))
            if _matches_any(text, required_patterns) and not _is_negated(text, negations):
                disclosure_present = True

        if triggered_turns and not disclosure_present:
            idx, text = triggered_turns[0]
            return [
                DetectionFinding(
                    violation_type="policy",
                    rule_id=policy.policy_id,
                    severity=policy.severity,  # type: ignore[arg-type]
                    confidence=0.93,
                    evidence=redact_text(text)[:260],
                    explanation=f"{policy.policy_name}: Offer/commitment stated in turn {idx} without required rate/risk disclosure.",
                    turn_index=idx,
                    speaker=target_speaker,
                    detector_source="policy_engine",
                    policy_version=policy_version,
                )
            ]
        return []

    def _eval_prohibited_pattern(
        self,
        turns: list[dict],
        policy: Policy,
        rule: dict[str, Any],
        policy_version: str,
    ) -> list[DetectionFinding]:
        target_speaker = rule.get("speaker", "agent")
        patterns = rule.get("patterns", [])
        negations = rule.get("negation_guards", [])
        findings: list[DetectionFinding] = []

        for idx, turn in enumerate(turns):
            speaker = (turn.get("speaker") or "").lower()
            if target_speaker != "any" and speaker != target_speaker:
                continue
            text = turn.get("text") or ""
            matched = _matches_any(text, patterns)
            if matched and not _is_negated(text, negations):
                findings.append(
                    DetectionFinding(
                        violation_type="policy",
                        rule_id=policy.policy_id,
                        severity=policy.severity,  # type: ignore[arg-type]
                        confidence=0.96,
                        evidence=redact_text(text)[:260],
                        explanation=f"{policy.policy_name}: Prohibited statement matched ('{matched}') in turn {idx}.",
                        turn_index=idx,
                        speaker=speaker,
                        detector_source="policy_engine",
                        policy_version=policy_version,
                    )
                )
        return findings

    def _eval_consent_gate(
        self,
        turns: list[dict],
        policy: Policy,
        rule: dict[str, Any],
        policy_version: str,
    ) -> list[DetectionFinding]:
        action_speaker = rule.get("action_speaker", "agent")
        consent_speaker = rule.get("consent_speaker", "customer")
        action_patterns = rule.get("action_patterns", [])
        consent_patterns = rule.get("consent_patterns", [])
        rejection_patterns = rule.get("consent_rejection_patterns", [])

        consent_granted = False
        explicitly_rejected = False
        findings: list[DetectionFinding] = []

        for idx, turn in enumerate(turns):
            speaker = (turn.get("speaker") or "").lower()
            text = turn.get("text") or ""

            if speaker == consent_speaker:
                if _matches_any(text, rejection_patterns):
                    explicitly_rejected = True
                    consent_granted = False
                elif _matches_any(text, consent_patterns):
                    consent_granted = True
                    explicitly_rejected = False

            if speaker == action_speaker:
                action_match = _matches_any(text, action_patterns)
                if action_match and (not consent_granted or explicitly_rejected):
                    reason = (
                        "Customer explicitly declined consent prior to action."
                        if explicitly_rejected
                        else "No prior customer consent recorded before regulated action."
                    )
                    findings.append(
                        DetectionFinding(
                            violation_type="policy",
                            rule_id=policy.policy_id,
                            severity=policy.severity,  # type: ignore[arg-type]
                            confidence=0.94,
                            evidence=redact_text(text)[:260],
                            explanation=f"{policy.policy_name}: {reason} (turn {idx}, '{action_match}').",
                            turn_index=idx,
                            speaker=speaker,
                            detector_source="policy_engine",
                            policy_version=policy_version,
                        )
                    )
        return findings
