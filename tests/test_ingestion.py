"""Tests for Module 1: Voice Call Ingestion, structure validation, batch upload, and idempotency."""

from app.models.audit import AuditLog
from app.models.call import Call
from app.models.violation import Violation


def test_single_call_ingestion_and_raw_transcript_normalization(client):
    payload = {
        "call_id": "ing-raw-001",
        "agent_id": "agent-norm-1",
        "transcript": (
            "Agent: Hello, I am an AI voice assistant calling on a recorded line.\n"
            "Customer: Thanks, I just wanted to check my balance.\n"
            "Agent: Sure, let me assist you."
        ),
    }
    resp = client.post("/api/calls", json=payload)
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert data["duplicate"] is False
    assert data["call"]["status"] == "AUDITED"
    assert data["call"]["compliance_status"] == "COMPLIANT"
    assert data["call"]["risk_score"] == 0.0


def test_duplicate_call_id_is_idempotent_and_audited(client, db_session):
    payload = {
        "call_id": "ing-dup-002",
        "agent_id": "agent-dup-1",
        "transcript": [
            {"speaker": "agent", "text": "Hi, guaranteed approval right now without KYC!"},
        ],
    }
    first = client.post("/api/calls", json=payload)
    assert first.status_code == 201
    assert first.json()["duplicate"] is False
    first_v_count = first.json()["call"]["violation_count"]
    assert first_v_count >= 1

    second = client.post("/api/calls", json=payload)
    assert second.status_code == 201
    assert second.json()["duplicate"] is True
    assert second.json()["call"]["violation_count"] == first_v_count

    # DB must have exactly 1 Call row and no duplicate Violations
    assert db_session.query(Call).filter(Call.call_id == "ing-dup-002").count() == 1
    assert db_session.query(Violation).filter(Violation.call_id == "ing-dup-002").count() == first_v_count
    dup_events = (
        db_session.query(AuditLog)
        .filter(AuditLog.call_id == "ing-dup-002", AuditLog.event_type == "DUPLICATE_REJECTED")
        .count()
    )
    assert dup_events == 1


def test_invalid_transcript_structure_rejected(client):
    resp_empty = client.post(
        "/api/calls",
        json={"call_id": "bad-001", "agent_id": "a1", "transcript": []},
    )
    assert resp_empty.status_code == 422

    resp_bad_role = client.post(
        "/api/calls",
        json={
            "call_id": "bad-002",
            "agent_id": "a1",
            "transcript": [{"speaker": "hacker", "text": "hello"}],
        },
    )
    assert resp_bad_role.status_code == 422


def test_batch_upload_with_partial_duplicates(client):
    batch = {
        "calls": [
            {
                "call_id": "batch-1",
                "agent_id": "agent-b1",
                "transcript": [
                    {"speaker": "agent", "text": "Hello, I am an AI voice assistant calling on a recorded line."}
                ],
            },
            {
                "call_id": "batch-2",
                "agent_id": "agent-b2",
                "transcript": [
                    {"speaker": "agent", "text": "You have guaranteed approval and 100% risk-free returns."}
                ],
            },
        ]
    }
    r1 = client.post("/api/calls/batch", json=batch)
    assert r1.status_code == 201
    assert r1.json()["ingested_count"] == 2
    assert r1.json()["duplicate_count"] == 0

    # Re-submitting batch-2 alongside a new batch-3 must skip batch-2 cleanly
    batch2 = {
        "calls": [
            batch["calls"][1],
            {
                "call_id": "batch-3",
                "agent_id": "agent-b3",
                "transcript": [
                    {"speaker": "agent", "text": "Hello, I am an AI voice assistant calling on a recorded line."}
                ],
            },
        ]
    }
    r2 = client.post("/api/calls/batch", json=batch2)
    assert r2.status_code == 201
    assert r2.json()["ingested_count"] == 1
    assert r2.json()["duplicate_count"] == 1
    assert r2.json()["duplicate_call_ids"] == ["batch-2"]
