"""Tests for Module 2: PII & Privacy Detection, Luhn validation, spoken PII, and masking."""

from app.services.pii_detector import PIIDetector, contains_raw_pii, redact_text


def test_luhn_credit_card_and_non_card_numbers():
    # Valid Visa test card (4111...) vs random 16-digit non-Luhn order ID
    card_text = "Your card 4111 1111 1111 1111 is charged; reference order 1234 5678 9012 3457."
    masked = redact_text(card_text)
    assert "4111 1111 1111 1111" not in masked
    assert "[REDACTED_CARD:****1111]" in masked
    assert not contains_raw_pii(masked)


def test_detects_phone_email_pan_aadhaar_and_otp_and_masks_all():
    raw = (
        "Call me on +91-9876543210 or email rahul.verma@fintech.in. "
        "My PAN is ABCDE1234F, Aadhaar 2345 6789 0123, and OTP is 784512."
    )
    masked = redact_text(raw)
    for secret in ("9876543210", "rahul.verma@fintech.in", "ABCDE1234F", "2345 6789 0123", "784512"):
        assert secret not in masked
    assert not contains_raw_pii(masked)


def test_detects_spoken_digits_and_obfuscated_emails():
    raw = "My number is nine eight seven six five four three two one zero and email alice dot smith at gmail dot com."
    masked = redact_text(raw)
    assert "nine eight seven" not in masked
    assert "alice dot smith at gmail dot com" not in masked
    assert "[REDACTED_SPOKEN_DIGITS:" in masked
    assert "[REDACTED_EMAIL:obfuscated]" in masked


def test_agent_unverified_disclosure_vs_customer_pii_severity():
    detector = PIIDetector()
    turns = [
        {"speaker": "agent", "text": "Hello, your phone number is 9876543210 and your OTP is 992211."},
    ]
    findings = detector.evaluate(turns, policy_version="v2.4.0")
    rules = {f.rule_id: f for f in findings}
    assert "PII-001-UNAUTHORIZED-SECRET-DISCLOSURE" in rules
    assert rules["PII-001-UNAUTHORIZED-SECRET-DISCLOSURE"].severity == "critical"
    assert "9876543210" not in rules["PII-001-UNAUTHORIZED-SECRET-DISCLOSURE"].evidence
    assert "992211" not in rules["PII-001-UNAUTHORIZED-SECRET-DISCLOSURE"].evidence
