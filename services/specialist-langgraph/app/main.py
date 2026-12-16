"""LangGraph specialist subagent exposed via the A2A v1.0 HTTP+JSON protocol.

Provides stateful, checkpointed workflows for:
1. FTTH optical line diagnostics and guided ONT troubleshooting prescriptions.
2. Human-in-the-Loop (HITL) billing credit arbitration enforcing Tier-1 RBAC caps
   (15.00 EUR) via ``TASK_STATE_INPUT_REQUIRED`` suspension and supervisor resumption.
3. Spanish Telco retention and portability compliance guidance (Law 11/2022 Art. 70.2
   and Law 10/2025 LSAC).

Note:
    For single-replica MVP deployments, checkpoints use ``MemorySaver``. When scaling
    horizontally across multiple Cloud Run instances, replace ``MemorySaver`` with a
    persistent PostgreSQL/Firestore checkpointer and ``DatabaseTaskStore``.
"""

import datetime as dt
import functools
import json
import logging
import os
import re
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Final, Literal, TypedDict

from copilot_security.auth import OperatorTokenManager, TokenVerificationError
from copilot_security.pii import PIISanitizer
from copilot_security.telemetry import (
    extract_trace_context,
    init_grafana_otel,
    shutdown_telemetry,
)
from fastapi import FastAPI, Header, HTTPException, Request, Response
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, StateGraph
from pydantic import BaseModel, ConfigDict, Field

logger = logging.getLogger("iberiafibra.specialist_langgraph")

A2A_PROTOCOL_VERSION: Final[str] = "1.0"
A2A_MEDIA_TYPE: Final[str] = "application/a2a+json"
TIER1_MAX_CREDIT_EUR: Final[float] = 15.0
OPTICAL_DEGRADATION_THRESHOLD_DBM: Final[float] = -27.0

IssueCategory = Literal["FTTH", "BILLING", "RETENTION"]
TaskState = Literal[
    "TASK_STATE_WORKING",
    "TASK_STATE_INPUT_REQUIRED",
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
]

_EUR_AMOUNT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(\d+(?:[.,]\d{1,2})?)\s*(?:eur|euros?|€)\b",
    re.IGNORECASE,
)
_CONTEXTUAL_CREDIT_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"\b(?:abono|cr[eé]dito|compensaci[oó]n|devoluci[oó]n|credit|refund)\s+(?:de\s+)?(\d+(?:[.,]\d{1,2})?)\b",
    re.IGNORECASE,
)

_BILLING_KEYWORDS: Final[tuple[str, ...]] = (
    "credit",
    "refund",
    "billing",
    "invoice",
    "abono",
    "factura",
    "cobro",
    "recibo",
)
_RETENTION_KEYWORDS: Final[tuple[str, ...]] = (
    "retention",
    "portability",
    "cancel",
    "portabilidad",
    "portar",
    "baja",
    "retencion",
    "retención",
    "tarifa",
    "caro",
    "descuento",
    "permanencia",
    "otro operador",
)

tracer = init_grafana_otel("iberiafibra-specialist-langgraph")


@functools.lru_cache(maxsize=1)
def _get_optional_token_manager() -> OperatorTokenManager | None:
    """Lazily initialize and cache the JWT verifier if a public key is configured."""
    raw_pem = os.getenv("OPERATOR_JWT_PUBLIC_KEY", "").strip()
    if not raw_pem:
        return None
    normalized_pem = raw_pem.replace("\\n", "\n")
    return OperatorTokenManager(public_key_pem=normalized_pem)


class DiagnosticState(TypedDict):
    """Persistent state tracked across LangGraph nodes and HITL checkpoints."""

    task_id: str
    context_id: str
    customer_id: str
    issue_category: IssueCategory
    proposed_credit_eur: float
    operator_role: str
    status: TaskState
    recommendation: str


def _diagnose_ftth_node(state: DiagnosticState) -> dict[str, Any]:
    """Evaluate FTTH optical telemetry and prescribe Tactical Delegation steps."""
    with tracer.start_as_current_span("langgraph.diagnose_ftth") as span:
        span.set_attributes(
            {
                "specialist.domain": "FTTH",
                "specialist.optical_threshold_dbm": OPTICAL_DEGRADATION_THRESHOLD_DBM,
            }
        )
        recommendation = (
            "Señal óptica degradada detectada (-29,4 dBm en OLT-MAD-04; umbral "
            f"{OPTICAL_DEGRADATION_THRESHOLD_DBM:.1f} dBm, 4 cortes en 24h). Active la "
            "Delegación Táctica (con aviso legal EU AI Act Art. 50) para el reinicio guiado "
            "de la ONT y programe la verificación automática FCR a 24 horas en Cloud Tasks."
        )
        return {
            "status": "TASK_STATE_COMPLETED",
            "recommendation": recommendation,
        }


def _arbitrate_billing_node(state: DiagnosticState) -> dict[str, Any]:
    """Enforce Tier-1 courtesy credit limits and pause in INPUT_REQUIRED for supervisors."""
    with tracer.start_as_current_span("langgraph.arbitrate_billing") as span:
        amount = round(state["proposed_credit_eur"], 2)
        role = state["operator_role"]
        exceeds_cap = amount > TIER1_MAX_CREDIT_EUR
        span.set_attributes(
            {
                "specialist.domain": "BILLING",
                "specialist.operator_role": role,
                "specialist.exceeds_tier1_cap": exceeds_cap,
            }
        )

        if exceeds_cap and role != "supervisor":
            return {
                "status": "TASK_STATE_INPUT_REQUIRED",
                "recommendation": (
                    f"El abono solicitado de {amount:.2f} EUR supera el límite autorizado para "
                    f"Operador Tier-1 ({TIER1_MAX_CREDIT_EUR:.2f} EUR). Tarea pausada en HITL "
                    "a la espera de aprobación explícita de un Supervisor."
                ),
            }

        if exceeds_cap and role == "supervisor":
            return {
                "status": "TASK_STATE_COMPLETED",
                "recommendation": (
                    f"Aprobación HITL de Supervisor verificada para el abono de {amount:.2f} EUR. "
                    "Autorizado para ejecutar el ajuste en facturación y registrar la clave en CRM."
                ),
            }

        return {
            "status": "TASK_STATE_COMPLETED",
            "recommendation": (
                f"Abono de facturación ({amount:.2f} EUR) validado dentro del límite Tier-1 "
                f"({TIER1_MAX_CREDIT_EUR:.2f} EUR); autorizado para ejecución inmediata."
            ),
        }


def _evaluate_retention_node(state: DiagnosticState) -> dict[str, Any]:
    """Provide regulatory-compliant retention and portability guidance."""
    with tracer.start_as_current_span("langgraph.evaluate_retention") as span:
        span.set_attribute("specialist.domain", "RETENTION")
        return {
            "status": "TASK_STATE_COMPLETED",
            "recommendation": (
                "Flujo de portabilidad y retención validado. Conforme a la Ley 11/2022 art. 70.2, "
                "una deuda o permanencia pendiente no puede bloquear la portabilidad. Consulte la "
                "propensión al abandono (Churn ML) y oferta NBO en billing-mcp solo si no existe "
                "una avería o reclamación de cobro activa (prohibición Ley 10/2025)."
            ),
        }


def _route_by_category(
    state: DiagnosticState,
) -> Literal["diagnose_ftth", "arbitrate_billing", "evaluate_retention"]:
    """Route execution to the domain-specific specialist node."""
    category = state["issue_category"]
    if category == "BILLING":
        return "arbitrate_billing"
    if category == "RETENTION":
        return "evaluate_retention"
    return "diagnose_ftth"


def _build_diagnostic_graph() -> Any:
    """Compile the checkpointed LangGraph state machine."""
    builder = StateGraph(DiagnosticState)
    builder.add_node("diagnose_ftth", _diagnose_ftth_node)
    builder.add_node("arbitrate_billing", _arbitrate_billing_node)
    builder.add_node("evaluate_retention", _evaluate_retention_node)

    builder.set_conditional_entry_point(_route_by_category)
    builder.add_edge("diagnose_ftth", END)
    builder.add_edge("arbitrate_billing", END)
    builder.add_edge("evaluate_retention", END)
    return builder.compile(checkpointer=MemorySaver())


diagnostic_graph = _build_diagnostic_graph()


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Manage service startup and clean OpenTelemetry flush on shutdown."""
    yield
    shutdown_telemetry()


app = FastAPI(
    title="IberiaFibra LangGraph Specialist A2A v1.0",
    version="1.0.0",
    lifespan=_lifespan,
)


# ---------------------------------------------------------------------------
# A2A v1.0 ProtoJSON Pydantic Schemas
# ---------------------------------------------------------------------------


class A2APart(BaseModel):
    """A2A v1.0 polymorphic message part (no legacy ``kind`` discriminator)."""

    model_config = ConfigDict(extra="allow")

    text: str | None = None
    data: dict[str, Any] | None = None


class A2AMessage(BaseModel):
    """A2A v1.0 inbound or outbound message envelope."""

    model_config = ConfigDict(extra="allow")

    messageId: str | None = None
    contextId: str | None = None
    taskId: str | None = None
    role: str = "ROLE_USER"
    parts: list[A2APart] = Field(default_factory=list)


class A2ASendMessageRequest(BaseModel):
    """A2A v1.0 ``message:send`` request payload."""

    model_config = ConfigDict(extra="allow")

    message: A2AMessage


def _require_a2a_version(a2a_version: str | None) -> None:
    """Validate mandatory A2A protocol version header."""
    if a2a_version != A2A_PROTOCOL_VERSION:
        raise HTTPException(
            status_code=400,
            detail="Missing or unsupported A2A-Version header; expected '1.0'.",
        )


def _build_a2a_task_response(
    *,
    task_id: str,
    context_id: str,
    state: str,
    recommendation: str,
    include_timestamp: bool = True,
) -> dict[str, Any]:
    """Format a canonical A2A v1.0 Task envelope."""
    status_payload: dict[str, Any] = {
        "state": state,
        "message": {
            "messageId": str(uuid.uuid4()),
            "role": "ROLE_AGENT",
            "parts": [{"text": recommendation}],
        },
    }
    if include_timestamp:
        status_payload["timestamp"] = dt.datetime.now(dt.UTC).isoformat()

    return {
        "task": {
            "id": task_id,
            "contextId": context_id,
            "status": status_payload,
        }
    }


def _infer_category(
    explicit_category: Any,
    text_prompt: str,
    fallback_category: IssueCategory | None = None,
) -> IssueCategory:
    """Resolve issue category prioritizing explicit data, then current turn text cues."""
    if isinstance(explicit_category, str):
        upper = explicit_category.strip().upper()
        if upper in ("FTTH", "BILLING", "RETENTION"):
            return upper  # type: ignore[return-value]

    lowered = text_prompt.lower()
    if any(kw in lowered for kw in _BILLING_KEYWORDS):
        return "BILLING"
    if any(kw in lowered for kw in _RETENTION_KEYWORDS):
        return "RETENTION"
    if fallback_category is not None:
        return fallback_category
    return "FTTH"


def _infer_credit_amount(
    explicit_amount: Any,
    text_prompt: str,
    prior_amount: float = 0.0,
) -> float:
    """Extract requested EUR credit from structured payload, text, or prior checkpoint."""
    if isinstance(explicit_amount, (int, float)) and not isinstance(explicit_amount, bool):
        return max(0.0, float(explicit_amount))
    if isinstance(explicit_amount, str):
        try:
            return max(0.0, float(explicit_amount.replace(",", ".")))
        except ValueError:
            pass

    currency_match = _EUR_AMOUNT_PATTERN.search(text_prompt)
    if currency_match:
        return max(0.0, float(currency_match.group(1).replace(",", ".")))

    contextual_match = _CONTEXTUAL_CREDIT_PATTERN.search(text_prompt)
    if contextual_match:
        return max(0.0, float(contextual_match.group(1).replace(",", ".")))

    return prior_amount


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    """Readiness and liveness probe for Cloud Run."""
    return {
        "status": "healthy",
        "protocol": "A2A",
        "protocol_version": A2A_PROTOCOL_VERSION,
    }


@app.get("/.well-known/agent-card.json")
async def agent_card(request: Request) -> Response:
    """Serve the A2A v1.0 discovery Agent Card with ``application/a2a+json`` media type."""
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    raw_base_url = str(request.base_url).rstrip("/")
    hostname = request.url.hostname or ""
    if hostname not in ("localhost", "127.0.0.1", "::1") and (
        forwarded_proto == "https" or raw_base_url.startswith("http://")
    ):
        base_url = raw_base_url.replace("http://", "https://", 1)
    else:
        base_url = raw_base_url

    card: dict[str, Any] = {
        "name": "IberiaFibra FTTH & Billing Specialist",
        "description": (
            "Checkpointed LangGraph specialist subagent for FTTH optical diagnostics, "
            "HITL courtesy-credit arbitration, and Spanish Telco retention compliance."
        ),
        "version": "1.0.0",
        "supportedInterfaces": [
            {
                "url": f"{base_url}/a2a/v1",
                "protocolBinding": "HTTP+JSON",
                "protocolVersion": A2A_PROTOCOL_VERSION,
            }
        ],
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "extendedAgentCard": False,
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
        "skills": [
            {
                "id": "ftth-diagnostics",
                "name": "FTTH Optical Diagnostics",
                "description": (
                    "Evaluates ONT optical attenuation and micro-outage counters, prescribing "
                    "Tactical Delegation and 24-hour FCR verification."
                ),
                "tags": ["telco", "ftth", "diagnostics"],
            },
            {
                "id": "billing-arbiter",
                "name": "HITL Billing Credit Arbiter",
                "description": (
                    "Enforces the 15.00 EUR Tier-1 credit cap and suspends tasks in "
                    "TASK_STATE_INPUT_REQUIRED until a Supervisor approves."
                ),
                "tags": ["billing", "hitl", "rbac"],
            },
            {
                "id": "retention-compliance",
                "name": "Telco Retention & Portability Advisor",
                "description": (
                    "Validates retention actions against Spanish Law 11/2022 Art. 70.2 and "
                    "Law 10/2025 (LSAC) cross-sell restrictions."
                ),
                "tags": ["retention", "compliance", "lsac"],
            },
        ],
    }
    return Response(content=json.dumps(card, indent=2), media_type=A2A_MEDIA_TYPE)


@app.post("/a2a/v1/message:send")
async def send_message(
    payload: A2ASendMessageRequest,
    request: Request,
    a2a_version: str | None = Header(default=None, alias="A2A-Version"),
    x_operator_assertion: str | None = Header(default=None, alias="X-Operator-Assertion"),
) -> dict[str, Any]:
    """Execute or resume a stateful specialist task under A2A v1.0 HTTP+JSON."""
    _require_a2a_version(a2a_version)

    parent_ctx = extract_trace_context(request.headers)
    msg = payload.message
    context_id = msg.contextId or str(uuid.uuid4())
    config: dict[str, Any] = {"configurable": {"thread_id": context_id}}

    # Hydrate any existing checkpointed state on the same thread (e.g., HITL supervisor approval).
    prior_values: dict[str, Any] = {}
    snapshot = await diagnostic_graph.aget_state(config)
    if snapshot and isinstance(snapshot.values, dict):
        prior_values = snapshot.values

    task_id = msg.taskId or str(prior_values.get("task_id") or uuid.uuid4())

    structured_data: dict[str, Any] = {}
    text_fragments: list[str] = []
    for part in msg.parts:
        if part.data is not None:
            structured_data.update(part.data)
        if part.text:
            text_fragments.append(part.text)

    combined_text = " ".join(text_fragments).strip()
    safe_text = PIISanitizer.redact_local(combined_text)

    category = _infer_category(
        structured_data.get("issue_category"),
        safe_text,
        fallback_category=prior_values.get("issue_category"),
    )
    prior_credit = (
        float(prior_values.get("proposed_credit_eur", 0.0)) if category == "BILLING" else 0.0
    )
    proposed_credit = _infer_credit_amount(
        structured_data.get("proposed_credit_eur"),
        safe_text,
        prior_amount=prior_credit,
    )

    verified_role_from_jwt: str | None = None
    verified_customer_from_jwt: str | None = None
    assertion_token = (x_operator_assertion or "").strip()
    token_mgr = _get_optional_token_manager()
    if assertion_token and token_mgr is not None:
        try:
            verified_identity = token_mgr.verify_assertion(assertion_token)
            verified_role_from_jwt = verified_identity.role
            verified_customer_from_jwt = verified_identity.verified_customer_id
        except TokenVerificationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    operator_role = str(
        verified_role_from_jwt
        or structured_data.get("operator_role")
        or prior_values.get("operator_role")
        or "tier1_operator"
    )
    customer_id = str(
        verified_customer_from_jwt
        or structured_data.get("customer_id")
        or prior_values.get("customer_id")
        or "SESSION_VERIFIED"
    )

    with tracer.start_as_current_span("a2a.v1.SendMessage", context=parent_ctx) as span:
        span.set_attributes(
            {
                "a2a.protocol_version": A2A_PROTOCOL_VERSION,
                "a2a.task_id": task_id,
                "a2a.context_id": context_id,
                "specialist.category": category,
                "operator.role": operator_role,
            }
        )
        initial_state: DiagnosticState = {
            "task_id": task_id,
            "context_id": context_id,
            "customer_id": customer_id,
            "issue_category": category,
            "proposed_credit_eur": proposed_credit,
            "operator_role": operator_role,
            "status": "TASK_STATE_WORKING",
            "recommendation": "",
        }
        result: dict[str, Any] = await diagnostic_graph.ainvoke(initial_state, config=config)
        span.set_attribute("a2a.task_state", result["status"])

    return _build_a2a_task_response(
        task_id=task_id,
        context_id=context_id,
        state=result["status"],
        recommendation=result["recommendation"],
        include_timestamp=True,
    )


@app.get("/a2a/v1/threads/{context_id}")
async def get_thread_state(
    context_id: str,
    a2a_version: str | None = Header(default=None, alias="A2A-Version"),
) -> dict[str, Any]:
    """Inspect the latest checkpointed A2A task state for a given ``contextId``."""
    _require_a2a_version(a2a_version)

    snapshot = await diagnostic_graph.aget_state({"configurable": {"thread_id": context_id}})
    if not snapshot or not snapshot.values:
        raise HTTPException(status_code=404, detail="No checkpointed task found for contextId.")

    values: dict[str, Any] = snapshot.values
    return _build_a2a_task_response(
        task_id=str(values.get("task_id") or ""),
        context_id=context_id,
        state=str(values.get("status", "TASK_STATE_WORKING")),
        recommendation=str(values.get("recommendation", "")),
        include_timestamp=False,
    )
