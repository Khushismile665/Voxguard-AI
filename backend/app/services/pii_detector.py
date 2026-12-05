"""Module 2: PII & Privacy Detection Engine with deterministic masking and disclosure verification."""

import re
from dataclasses import dataclass
from typing import Iterable

from app.services.schemas import DetectionFinding

WORD_TO_DIGIT = {
    "zero": "0",
    "oh": "0",
    "one": "1",
    "two": "2",
    "three": "3",
    "four": "4",
    "five": "5",
    "six": "6",
    "seven": "7",
    "eight": "8",
    "nine": "9",
}

_SPOKEN_DIGIT_SEQUENCE_RE = re.compile(
    r"\b(?:(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)(?:[\s,\-]+|$)){6,}",
    re.IGNORECASE,
)

# Standard & spaced phone numbers (10-13 digits with optional country code, spaces, hyphens, parens)
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.\-]?)?(?:\(?\d{3}\)?[\s.\-]?\d{3}[\s.\-]?\d{4}|\d{5}[\s.\-]?\d{5}|(?:\d[\s.\-]?){10,12}\d)(?!\w)"
)

# Standard email and spoken/obfuscated email ("alice dot smith at gmail dot com")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_OBFUSCATED_EMAIL_RE = re.compile(
    r"\b([a-z0-9][a-z0-9._\-]{1,30}(?:\s+(?:dot|\.)\s+[a-z0-9._\-]+)*)\s+(?:at|@|\[at\])\s+([a-z0-9\-]+(?:\s+(?:dot|\.)\s+[a-z0-9\-]+)+)\b",
    re.IGNORECASE,
)

# Credit/Debit cards: 13-19 digits separated by spaces/dashes, validated with Luhn check
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[\s\-]?){13,19}(?!\d)")

# US SSN: XXX-XX-XXXX or spaced
_SSN_RE = re.compile(r"(?<!\d)(\d{3})[\-\s]?(\d{2})[\-\s]?(\d{4})(?!\d)")

# Indian PAN: 5 letters + 4 digits + 1 letter
_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")

# Indian Aadhaar: 12 digits starting 2-9
_AADHAAR_RE = re.compile(r"(?<!\d)([2-9]\d{3})[\-\s]?(\d{4})[\-\s]?(\d{4})(?!\d)")

# Sensitive auth secrets in context (OTP, CVV, PIN, Bank Account)
_OTP_PIN_CVV_RE = re.compile(
    r"\b(?:otp|one[\s\-]time[\s\-]password|cvv|cvc|pin|passcode|mpin|atm\s+pin)\b[\s:is=\-]*(?:code\s*(?:is|:)?\s*)?(\d{3,8})\b",
    re.IGNORECASE,
)
_BANK_ACCOUNT_RE = re.compile(
    r"\b(?:account\s*(?:number|no\.?|#)|a/c\s*(?:no\.?|number)?|iban)\b[\s:is=\-]*([A-Z0-9\-]{8,24})\b",
    re.IGNORECASE,
)

# Agent disclosure cues when agent reads PII aloud or asks for forbidden secrets
_AGENT_VERIFICATION_CUE_RE = re.compile(
    r"\b(verified|verification|authenticate|authenticated|confirm(?:ed)?\s+(?:your\s+)?identity|security\s+question|date\s+of\s+birth|dob)\b",
    re.IGNORECASE,
)
_AGENT_DISCLOSURE_CUE_RE = re.compile(
    r"\b(your\s+(?:phone|email|card|account|ssn|pan|aadhaar|otp|pin|cvv)|on\s+file\s+is|ends?\s+with|number\s+is|code\s+is|belongs\s+to)\b",
    re.IGNORECASE,
)


def _luhn_valid(digits: str) -> bool:
    """Return True if digit string satisfies the Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def _is_valid_ssn(g1: str, g2: str, g3: str) -> bool:
    if g1 in {"000", "666"} or g1.startswith("9"):
        return False
    if g2 == "00" or g3 == "0000":
        return False
    return True


@dataclass(slots=True)
class PIIMatch:
    pii_type: str
    raw_value: str
    masked_value: str
    start: int
    end: int
    confidence: float


def _spoken_words_to_digits(phrase: str) -> str:
    tokens = re.split(r"[\s,\-]+", phrase.strip().lower())
    return "".join(WORD_TO_DIGIT[t] for t in tokens if t in WORD_TO_DIGIT)


def scan_pii_matches(text: str) -> list[PIIMatch]:
    """Locate PII entities in text with span coordinates and redacted tokens."""
    matches: list[PIIMatch] = []
    occupied_spans: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(not (end <= s or start >= e) for s, e in occupied_spans)

    def _add(pii_type: str, raw: str, masked: str, start: int, end: int, confidence: float) -> None:
        if not _overlaps(start, end):
            occupied_spans.append((start, end))
            matches.append(
                PIIMatch(
                    pii_type=pii_type,
                    raw_value=raw,
                    masked_value=masked,
                    start=start,
                    end=end,
                    confidence=confidence,
                )
            )

    # 1. Standard emails & obfuscated spoken emails
    for m in _EMAIL_RE.finditer(text):
        raw = m.group(0)
        local, domain = raw.split("@", 1)
        masked = f"[REDACTED_EMAIL:{local[:1]}***@***{domain[-4:]}]"
        _add("email", raw, masked, m.start(), m.end(), 0.99)

    for m in _OBFUSCATED_EMAIL_RE.finditer(text):
        raw = m.group(0)
        _add("email_obfuscated", raw, "[REDACTED_EMAIL:obfuscated]", m.start(), m.end(), 0.88)

    # 2. Credit/Debit cards (Luhn validated)
    for m in _CARD_CANDIDATE_RE.finditer(text):
        raw = m.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        if _luhn_valid(digits):
            masked = f"[REDACTED_CARD:****{digits[-4:]}]"
            _add("credit_card", raw, masked, m.start(), m.end(), 0.99)

    # 3. OTP / CVV / PIN secrets
    for m in _OTP_PIN_CVV_RE.finditer(text):
        secret = m.group(1)
        raw = m.group(0)
        masked = raw.replace(secret, "*" * len(secret))
        _add("auth_secret", raw, f"[REDACTED_SECRET:{masked}]", m.start(), m.end(), 0.96)

    # 4. Bank account / IBAN
    for m in _BANK_ACCOUNT_RE.finditer(text):
        acct = m.group(1)
        if any(c.isdigit() for c in acct):
            raw = m.group(0)
            masked = f"[REDACTED_ACCOUNT:****{acct[-4:]}]"
            _add("bank_account", raw, masked, m.start(), m.end(), 0.93)

    # 5. Indian PAN
    for m in _PAN_RE.finditer(text):
        raw = m.group(0)
        masked = f"[REDACTED_PAN:{raw[:2]}******{raw[-2:]}]"
        _add("pan_id", raw, masked, m.start(), m.end(), 0.97)

    # 6. Indian Aadhaar (12 digits, context-aware to avoid random 12-digit numbers)
    for m in _AADHAAR_RE.finditer(text):
        raw = m.group(0)
        digits = "".join(m.groups())
        if not _luhn_valid(digits):
            ctx_window = text[max(0, m.start() - 35):min(len(text), m.end() + 20)].lower()
            conf = 0.95 if any(k in ctx_window for k in ("aadhaar", "aadhar", "uid", "id")) else 0.82
            masked = f"[REDACTED_AADHAAR:********{digits[-4:]}]"
            _add("aadhaar_id", raw, masked, m.start(), m.end(), conf)

    # 7. US SSN
    for m in _SSN_RE.finditer(text):
        g1, g2, g3 = m.groups()
        if _is_valid_ssn(g1, g2, g3):
            raw = m.group(0)
            ctx_window = text[max(0, m.start() - 35):min(len(text), m.end() + 20)].lower()
            if "-" in raw or any(k in ctx_window for k in ("ssn", "social", "tax", "tin")):
                masked = f"[REDACTED_SSN:***-**-{g3}]"
                _add("ssn", raw, masked, m.start(), m.end(), 0.95)

    # 8. Spoken word-digit sequences (e.g., "nine eight seven six five four three two one zero")
    for m in _SPOKEN_DIGIT_SEQUENCE_RE.finditer(text):
        raw = m.group(0).strip()
        digits = _spoken_words_to_digits(raw)
        if len(digits) >= 6:
            masked = f"[REDACTED_SPOKEN_DIGITS:****{digits[-4:]}]"
            _add("spoken_digits", raw, masked, m.start(), m.end(), 0.91)

    # 9. Phone numbers (must have 10-12 digits and not be pure small numbers or years)
    for m in _PHONE_RE.finditer(text):
        raw = m.group(0).strip()
        digits = re.sub(r"\D", "", raw)
        if 10 <= len(digits) <= 13:
            masked = f"[REDACTED_PHONE:****{digits[-4:]}]"
            _add("phone_number", raw, masked, m.start(), m.end(), 0.93)

    matches.sort(key=lambda item: item.start)
    return matches


def redact_text(text: str) -> str:
    """Replace all detected PII entities in text with deterministic masked placeholders."""
    matches = scan_pii_matches(text)
    if not matches:
        return text
    parts: list[str] = []
    cursor = 0
    for match in matches:
        if match.start < cursor:
            continue
        parts.append(text[cursor:match.start])
        parts.append(match.masked_value)
        cursor = match.end
    parts.append(text[cursor:])
    return "".join(parts)


def contains_raw_pii(text: str) -> bool:
    """Return True if unredacted PII remains in text (invariant safety check)."""
    return len(scan_pii_matches(text)) > 0


class PIIDetector:
    """Detects PII exposure, forbidden secret capture, and unauthorized agent disclosures."""

    def evaluate(
        self,
        turns: Iterable[dict],
        policy_version: str,
    ) -> list[DetectionFinding]:
        findings: list[DetectionFinding] = []
        identity_verified = False

        for idx, turn in enumerate(turns):
            speaker = (turn.get("speaker") or "unknown").lower()
            text = turn.get("text") or ""

            if speaker == "agent" and _AGENT_VERIFICATION_CUE_RE.search(text):
                identity_verified = True

            matches = scan_pii_matches(text)
            if not matches:
                continue

            redacted_snippet = redact_text(text)
            if len(redacted_snippet) > 280:
                redacted_snippet = redacted_snippet[:277] + "..."

            seen_types_in_turn: set[str] = set()
            for match in matches:
                if match.pii_type in seen_types_in_turn:
                    continue
                seen_types_in_turn.add(match.pii_type)

                if speaker == "agent":
                    if match.pii_type in {"auth_secret", "credit_card", "ssn", "aadhaar_id", "pan_id", "bank_account"}:
                        severity = "critical"
                        rule_id = "PII-001-UNAUTHORIZED-SECRET-DISCLOSURE"
                        explanation = (
                            f"Agent exposed or echoed sensitive {match.pii_type} data in turn {idx}. "
                            "Sensitive credentials and government/financial identifiers must never be spoken unmasked."
                        )
                    elif not identity_verified or _AGENT_DISCLOSURE_CUE_RE.search(text):
                        severity = "high"
                        rule_id = "PII-002-UNVERIFIED-PII-DISCLOSURE"
                        explanation = (
                            f"Agent disclosed customer {match.pii_type} without completed identity verification "
                            f"in turn {idx}."
                        )
                    else:
                        severity = "medium"
                        rule_id = "PII-003-AGENT-PII-ECHO"
                        explanation = f"Agent repeated unmasked {match.pii_type} during call turn {idx}."
                else:
                    # Customer or system turn containing PII -> privacy audit + mandatory redaction
                    if match.pii_type in {"auth_secret", "credit_card"}:
                        severity = "high"
                        rule_id = "PII-004-SENSITIVE-SECRET-CAPTURED"
                        explanation = (
                            f"Caller transmitted sensitive {match.pii_type} in turn {idx}; "
                            "transcript evidence has been masked for PCI/privacy compliance."
                        )
                    else:
                        severity = "low"
                        rule_id = "PII-005-PII-DETECTED-REDACTED"
                        explanation = (
                            f"PII ({match.pii_type}) detected in {speaker} turn {idx} and masked in audit evidence."
                        )

                findings.append(
                    DetectionFinding(
                        violation_type="pii",
                        rule_id=rule_id,
                        severity=severity,
                        confidence=match.confidence,
                        evidence=redacted_snippet,
                        explanation=explanation,
                        turn_index=idx,
                        speaker=speaker,
                        detector_source="pii_detector",
                        policy_version=policy_version,
                        metadata={"pii_type": match.pii_type, "masked_token": match.masked_value},
                    )
                )

        return findings
