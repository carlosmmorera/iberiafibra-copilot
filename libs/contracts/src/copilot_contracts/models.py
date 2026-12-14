"""Shared domain contracts for IberiaFibra Tactical Copilot.

Defines immutable, strictly validated Pydantic v2 schemas exchanged across the
FastAPI Voice BFF, Google ADK orchestrator, LangGraph specialist, FastMCP tools,
and Cloud Pub/Sub Zero-ACW asynchronous workers.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator

__all__ = [
    "CallEndedEvent",
    "CallIntent",
    "CardSeverity",
    "SeverityLevel",
    "TacticalCard",
]

CardSeverity = Literal["INFO", "WARNING", "CRITICAL"]


class SeverityLevel(StrEnum):
    """Enumeration of tactical alert severity levels rendered in the operator console."""

    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


class CallIntent(StrEnum):
    """Canonical Telco call intents governing LSAC compliance and NBO eligibility."""

    OUTAGE_COMPLAINT = "outage_complaint"
    BILLING_DISPUTE = "billing_dispute"
    PORTABILITY_RETENTION = "portability_retention"
    UPGRADE_INQUIRY = "upgrade_inquiry"
    GENERAL_INQUIRY = "general_inquiry"


class TacticalCard(BaseModel):
    """Actionable real-time guidance card pushed over WebSocket/SSE to the operator UI.

    Attributes:
        severity: Visual priority indicator (``INFO``, ``WARNING``, or ``CRITICAL``).
        title: Concise headline summarizing the detected telemetry or policy alert.
        body: Actionable guidance text displayed to the Tier-1 operator.
        suggested_action: Optional next-step identifier or recommended tool action.
        requires_supervisor: Whether execution requires HITL supervisor approval.
        created_at: UTC timestamp when the tactical card was generated.
    """

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        str_strip_whitespace=True,
    )

    severity: CardSeverity = Field(
        ...,
        description="Alert severity level rendered in the operator console.",
    )
    title: str = Field(
        ...,
        min_length=1,
        max_length=140,
        description="Short card title displayed to the human agent.",
    )
    body: str = Field(
        ...,
        min_length=1,
        max_length=2000,
        description="Detailed operational guidance or guardrail notification.",
    )
    suggested_action: str | None = Field(
        default=None,
        min_length=1,
        max_length=500,
        description="Optional recommended action or MCP workflow identifier.",
    )
    requires_supervisor: bool = Field(
        default=False,
        description="Indicates if human-in-the-loop supervisor sign-off is required.",
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC creation timestamp of the tactical card.",
    )

    def to_ws_event(self) -> dict[str, Any]:
        """Serialize the card into the WebSocket/SSE envelope expected by the frontend."""
        payload = self.model_dump(mode="json", exclude_none=True)
        return {"type": "tactical_card", **payload}


class CallEndedEvent(BaseModel):
    """Post-call domain event published to Cloud Pub/Sub for Zero-ACW automation.

    Carries only Format-Preserving Encrypted (FPE) customer references and Tier-1
    redacted transcript turns to comply with GDPR, PCI-DSS v4.0.1, EU AI Act Art. 50,
    and Spanish Customer Service Law (Ley 10/2025).

    Attributes:
        session_id: Unique WebSocket/call session identifier.
        customer_id: Pseudonymized FPE customer identifier (never raw DNI/NIE).
        operator_id: Authenticated contact center agent identifier.
        call_intent: Primary classified intent of the interaction.
        redacted_transcript: Ordered list of PII-redacted conversation turns.
        art50_disclosed: Whether mandatory EU AI Act Art. 50 voice notice was emitted.
        ended_at: UTC timestamp when the call session terminated.
    """

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        str_strip_whitespace=True,
    )

    session_id: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Unique call session identifier.",
    )
    customer_id: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="FPE-pseudonymized customer identifier.",
    )
    operator_id: str = Field(
        ...,
        min_length=1,
        max_length=128,
        description="Authenticated operator identifier.",
    )
    call_intent: str = Field(
        ...,
        min_length=1,
        max_length=64,
        description="Primary call intent (e.g., outage_complaint, billing_dispute).",
    )
    redacted_transcript: list[str] = Field(
        default_factory=list,
        description="PII-redacted conversation turns captured during the call.",
    )
    art50_disclosed: bool = Field(
        default=False,
        description="Tracks whether EU AI Act Art. 50 disclosure was delivered.",
    )
    ended_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC timestamp when the session ended.",
    )

    @field_validator("redacted_transcript", mode="before")
    @classmethod
    def _filter_empty_turns(cls, value: Any) -> list[str]:
        """Strip whitespace and discard blank transcript lines prior to validation."""
        if value is None:
            return []
        if not isinstance(value, list):
            raise TypeError("redacted_transcript must be a list of strings.")
        return [item.strip() for item in value if isinstance(item, str) and item.strip()]

    def to_pubsub_bytes(self) -> bytes:
        """Encode the event as UTF-8 JSON bytes ready for Cloud Pub/Sub publishing."""
        return self.model_dump_json().encode("utf-8")

    @classmethod
    def from_pubsub_bytes(cls, raw_data: bytes) -> Self:
        """Validate and deserialize a UTF-8 JSON payload received from Cloud Pub/Sub."""
        return cls.model_validate_json(raw_data.decode("utf-8"))
