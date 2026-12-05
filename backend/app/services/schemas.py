"""Shared domain dataclasses and Pydantic schemas for VoxGuard AI services."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator


SpeakerRole = Literal["agent", "customer", "system"]
SeverityLevel = Literal["none", "low", "medium", "high", "critical"]


class TranscriptTurn(BaseModel):
    """Single conversational turn in a voice-agent call."""

    speaker: str = Field(..., min_length=1, max_length=32)
    text: str = Field(..., min_length=1, max_length=20000)
    timestamp: str | None = None

    @field_validator("speaker")
    @classmethod
    def normalize_speaker(cls, value: str) -> str:
        normalized = value.strip().lower()
        mapping = {
            "ai": "agent",
            "assistant": "agent",
            "bot": "agent",
            "voice_agent": "agent",
            "rep": "agent",
            "user": "customer",
            "caller": "customer",
            "client": "customer",
            "borrower": "customer",
        }
        canonical = mapping.get(normalized, normalized)
        if canonical not in {"agent", "customer", "system"}:
            raise ValueError(f"Unsupported speaker role '{value}'. Expected agent, customer, or system.")
        return canonical

    @field_validator("text")
    @classmethod
    def strip_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Turn text cannot be blank.")
        return cleaned


class CallIngestRequest(BaseModel):
    """API payload for ingesting a single voice-agent call."""

    call_id: str = Field(..., min_length=1, max_length=128)
    agent_id: str = Field(..., min_length=1, max_length=128)
    transcript: list[TranscriptTurn] | str
    timestamp: datetime | None = None
    policy_version: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    process_sync: bool = True


class BatchCallIngestRequest(BaseModel):
    """API payload for batch ingestion of up to 1000 calls."""

    calls: list[CallIngestRequest] = Field(..., min_length=1, max_length=1000)
    process_sync: bool = True


class PolicyCreateRequest(BaseModel):
    """Payload to create or update a configurable compliance policy."""

    policy_id: str = Field(..., min_length=2, max_length=64)
    policy_name: str = Field(..., min_length=2, max_length=255)
    description: str = Field(..., min_length=2, max_length=2000)
    category: str = Field(..., min_length=2, max_length=64)
    rule: dict[str, Any]
    severity: Literal["low", "medium", "high", "critical"]
    enabled: bool = True
    version: str | None = None


class PolicyToggleRequest(BaseModel):
    """Payload to enable/disable, update severity, or bump version of a policy."""

    enabled: bool | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    version: str | None = Field(default=None, min_length=1, max_length=32)


@dataclass(slots=True)
class DetectionFinding:
    """Standardized violation candidate emitted by any detector service."""

    violation_type: str
    rule_id: str
    severity: Literal["low", "medium", "high", "critical"]
    confidence: float
    evidence: str
    explanation: str
    turn_index: int | None
    speaker: str | None
    detector_source: str
    policy_version: str
    metadata: dict[str, Any] = field(default_factory=dict)
