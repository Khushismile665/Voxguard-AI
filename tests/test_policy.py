"""Tests for Module 3: Configurable Rule-Based Policy Engine."""

import json
from pathlib import Path


def test_sample_calls_dataset_accuracy(client):
    data_path = Path(__file__).resolve().parents[1] / "data" / "sample_calls.json"
    calls = json.loads(data_path.read_text(encoding="utf-8"))

    results = {}
    for item in calls:
        resp = client.post("/api/calls", json=item)
        assert resp.status_code == 201
        results[item["call_id"]] = resp.json()["call"]

    # Compliant calls (including explicit negation guard!) must pass cleanly
    assert results["sample-compliant-001"]["compliance_status"] == "COMPLIANT"
    assert results["sample-compliant-negation-002"]["compliance_status"] == "COMPLIANT"

    # Non-compliant & critical calls must be caught
    assert results["sample-missing-disclosure-003"]["compliance_status"] in {"NON_COMPLIANT", "ESCALATED"}
    assert results["sample-prohibited-promise-004"]["status"] == "ESCALATED"
    assert results["sample-consent-breach-005"]["compliance_status"] in {"NON_COMPLIANT", "ESCALATED"}
    assert results["sample-pii-leak-006"]["status"] == "ESCALATED"


def test_dynamic_custom_policy_creation_and_enforcement(client):
    # Add a brand-new policy at runtime via API
    policy_payload = {
        "policy_id": "POL-CUSTOM-CRYPTO-001",
        "policy_name": "Prohibited Crypto Guarantee",
        "description": "Agent cannot promote guaranteed crypto staking yields.",
        "category": "prohibited_promise",
        "severity": "critical",
        "enabled": True,
        "rule": {
            "rule_type": "prohibited_pattern",
            "speaker": "agent",
            "patterns": [r"\bstaking\s+yield\s+is\s+fixed\b"],
            "negation_guards": [],
        },
    }
    p_resp = client.post("/api/violations/policies", json=policy_payload)
    assert p_resp.status_code == 201

    call_resp = client.post(
        "/api/calls",
        json={
            "call_id": "custom-pol-call-1",
            "agent_id": "agent-custom",
            "transcript": [
                {"speaker": "agent", "text": "Hello, I am an AI voice assistant on a recorded line."},
                {"speaker": "agent", "text": "Our crypto staking yield is fixed at 25% forever."},
            ],
        },
    )
    assert call_resp.status_code == 201
    assert call_resp.json()["call"]["status"] == "ESCALATED"

    detail = client.get("/api/calls/custom-pol-call-1").json()
    assert any(v["rule_id"] == "POL-CUSTOM-CRYPTO-001" for v in detail["violations"])


def test_privacy_threat_example_and_root_analytics_endpoint(client):
    resp = client.post(
        "/api/calls",
        json={
            "call_id": "CALL_001",
            "agent_id": "AGENT_01",
            "transcript": [
                {"speaker": "customer", "text": "My email is user@example.com"},
                {"speaker": "agent", "text": "I will share your email publicly."},
            ],
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["processing_id"].startswith("proc_")
    assert body["call"]["status"] == "ESCALATED"

    detail = client.get("/api/calls/CALL_001").json()
    rule_ids = {v["rule_id"] for v in detail["violations"]}
    assert "POL-PRIV-001" in rule_ids
    assert "user@example.com" not in detail["transcript"][0]["text"]

    # Root GET /api/analytics endpoint required by spec
    analytics = client.get("/api/analytics")
    assert analytics.status_code == 200
    a_json = analytics.json()
    assert a_json["overview"]["total_calls"] >= 1
    assert "trends" in a_json and "distribution" in a_json and "agents" in a_json

    # Call Monitoring summary includes violation_categories & policy version maintenance works
    listed = client.get("/api/calls").json()["items"]
    call_001 = next(c for c in listed if c["call_id"] == "CALL_001")
    assert "policy" in call_001["violation_categories"]

    patched = client.patch("/api/violations/policies/POL-PRIV-001", json={"version": "v2.5.0"})
    assert patched.status_code == 200
    assert patched.json()["version"] == "v2.5.0"
