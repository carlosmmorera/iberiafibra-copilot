"""FastAPI HTTP runtime wrapper for the Google ADK 2.15+ Tactical Orchestrator.

Exposes the ``/assist`` inference endpoint consumed by ``voice-bff`` during *Shadow Copilot*
turns and ``/healthz`` for Cloud Run readiness probes and downstream dependency checks.

Key Responsibilities:
1. **Session & Identity Binding:** Hydrates and refreshes ``verified_customer_id`` (FPE),
       signed RS256 ``operator_assertion_jwt``, RBAC ``operator_role``, subscriber telemetry
       context, and W3C ``traceparent`` in ADK session state prior to every agent invocation.
2. **Downstream Dependency Guard:** Probes ``FastMCP`` and the ``LangGraph`` A2A v1.0
       Agent Card during startup and ``/healthz`` to surface connectivity or IAM issues
       immediately rather than silently degrading without tools.
3. **Structured Tactical Output & HITL Governance:** Returns redacted ``suggestion`` text
       alongside role-aware HITL approval flags, LSAC claim keys, and NBO card metadata
       populated by ``agent.py`` tool callbacks.
"""

import asyncio
import logging
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any, Final, Literal

import httpx
from copilot_security.pii import PIISanitizer
from copilot_security.telemetry import init_grafana_otel
from fastapi import FastAPI, Request
from google.adk.agents.context_cache_config import ContextCacheConfig
from google.adk.apps.app import App
from google.adk.events import Event, EventActions
from google.adk.runners import InMemoryRunner
from google.adk.sessions import Session
from google.genai import types
from opentelemetry import propagate, trace
from pydantic import BaseModel, ConfigDict, Field

from app.agent import (
    ACTIVE_OPERATOR_ASSERTION,
    ACTIVE_TRACEPARENT,
    DEFAULT_ADK_MODEL,
    DEFAULT_LANGGRAPH_A2A_URL,
    DEFAULT_MCP_URL,
    billing_crm_toolset,
    get_cached_iam_id_token,
    root_agent,
)

logger = logging.getLogger("iberiafibra.orchestrator_server")

APP_NAME: Final[str] = "iberiafibra_copilot"
SUPERVISOR_ROLE: Final[str] = "supervisor"
DEFAULT_SUGGESTION: Final[str] = (
    "No se requiere acción táctica adicional; continúe con la atención estándar."
)

COMPLAINT_KEYWORDS: Final[tuple[str, ...]] = (
    "outage",
    "disconnect",
    "dropping",
    "no internet",
    "no fiber",
    "overcharge",
    "undue charge",
    "billing error",
    "complaint",
    "averia",
    "avería",
    "corta",
    "sin fibra",
    "cobro indebido",
    "reclamacion",
    "reclamación",
)

HITL_PENDING_STATUSES: Final[frozenset[str]] = frozenset(
    {
        "REQUIRES_SUPERVISOR_APPROVAL",
        "TASK_STATE_INPUT_REQUIRED",
        "PENDING_APPROVAL",
    }
)

HITL_REQUIRED_MARKERS: Final[tuple[str, ...]] = (
    "task_state_input_required",
    "requires_supervisor_approval",
    "hitl review",
    "supervisor approval required",
    "exceeds the tier-1",
    "supera el límite",
    "aprobación de un supervisor",
    "aprobación hitl de supervisor requerida",
)

HITL_APPROVED_MARKERS: Final[tuple[str, ...]] = (
    "aprobación hitl de supervisor verificada",
    "autorizado para ejecutar",
    "abono aplicado",
    "credit applied",
    "approved by supervisor",
)

tracer = init_grafana_otel("iberiafibra-orchestrator-adk")

copilot_app = App(
    name=APP_NAME,
    root_agent=root_agent,
    context_cache_config=ContextCacheConfig(
        min_tokens=4096,
        ttl_seconds=600,
        cache_intervals=5,
    ),
)
runner = InMemoryRunner(app=copilot_app)


# ---------------------------------------------------------------------------
# Downstream Dependency Probing & Lifespan Management
# ---------------------------------------------------------------------------


async def _build_iam_headers(target_url: str) -> dict[str, str]:
    """Build IAM OIDC Authorization headers when running on private Cloud Run."""
    if os.getenv("USE_GCP_IAM_TOKENS", "false").lower() != "true":
        return {}
    token = await asyncio.to_thread(get_cached_iam_id_token, target_url)
    return {"Authorization": f"Bearer {token}"}


async def _probe_fastmcp(client: httpx.AsyncClient, mcp_url: str) -> str:
    """Check authenticated reachability of the FastMCP server."""
    try:
        headers = await _build_iam_headers(mcp_url)
        resp = await client.post(
            f"{mcp_url}/mcp", 
            headers={
                **headers, 
                "Content-Type": "application/json", 
                "Accept": "application/json, text/event-stream"
            }, 
            json={
                "jsonrpc": "2.0", 
                "id": 1, 
                "method": "initialize", 
                "params": {
                    "protocolVersion": "2024-11-05", 
                    "capabilities": {}, 
                    "clientInfo": {"name": "adk-probe", "version": "1.0"}
                    }
                }
            )
        if resp.status_code in (401, 403):
            return f"auth_denied_{resp.status_code}"
        if resp.status_code < 500:
            return "reachable"
        return f"http_{resp.status_code}"
    except httpx.HTTPError as exc:
        return f"unreachable:{type(exc).__name__}"


async def _probe_langgraph_a2a(client: httpx.AsyncClient, a2a_url: str) -> str:
    """Check authenticated reachability of the LangGraph A2A v1.0 Agent Card."""
    try:
        headers = await _build_iam_headers(a2a_url)
        resp = await client.get(f"{a2a_url}/.well-known/agent-card.json", headers=headers)
        return "reachable" if resp.status_code == 200 else f"http_{resp.status_code}"
    except httpx.HTTPError as exc:
        return f"unreachable:{type(exc).__name__}"


async def _probe_downstream_dependencies() -> dict[str, str]:
    """Probe FastMCP and LangGraph A2A endpoints concurrently."""
    mcp_url = os.getenv("MCP_BILLING_CRM_URL", DEFAULT_MCP_URL).rstrip("/")
    a2a_url = os.getenv("LANGGRAPH_A2A_URL", DEFAULT_LANGGRAPH_A2A_URL).rstrip("/")

    async with httpx.AsyncClient(timeout=8.0) as client:
        fastmcp_status, a2a_status = await asyncio.gather(
            _probe_fastmcp(client, mcp_url),
            _probe_langgraph_a2a(client, a2a_url),
        )

    return {
        "fastmcp": fastmcp_status,
        "langgraph_a2a": a2a_status,
    }


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Verify and pre-warm downstream MCP and A2A endpoints on startup."""
    deps = await _probe_downstream_dependencies()
    for name, dep_status in deps.items():
        if dep_status != "reachable":
            logger.warning(
                "Downstream dependency '%s' is not ready at startup (%s); "
                "verify service ordering or network ACLs.",
                name,
                dep_status,
            )
        else:
            logger.info("Verified downstream dependency '%s' is reachable.", name)

    try:
        tools = await asyncio.wait_for(billing_crm_toolset.get_tools(), timeout=20.0)
        logger.info("Pre-warmed %d FastMCP tools at startup.", len(tools))
    except Exception as exc:
        logger.warning("FastMCP toolset warmup skipped (%s).", type(exc).__name__)

    yield


app = FastAPI(
    title="IberiaFibra ADK Tactical Orchestrator Service",
    version="1.1.0",
    lifespan=_lifespan,
)


# API Contracts


class AssistRequest(BaseModel):
    """Real-time operator assistance request dispatched by ``voice-bff``."""

    model_config = ConfigDict(extra="ignore")

    session_id: str = Field(..., min_length=1, max_length=128)
    operator_id: str = Field(..., min_length=1, max_length=128)
    verified_customer_id: str = Field(..., min_length=1, max_length=128)
    operator_assertion_jwt: str = Field(..., min_length=1)
    utterance: str = Field(..., min_length=1, max_length=8000)
    operator_role: str = Field(default="tier1_operator", max_length=64)
    active_complaint: bool | None = Field(default=None)
    subscriber_context: dict[str, Any] = Field(default_factory=dict)


class AssistResponse(BaseModel):
    """Structured tactical card response returned to ``voice-bff``."""

    status: Literal["OK", "FALLBACK"] = "OK"
    session_id: str
    suggestion: str
    severity: Literal["INFO", "WARNING", "CRITICAL"] = "INFO"
    requires_supervisor: bool = False
    claim_key: str | None = None
    nbo_card: dict[str, Any] | None = None
    hitl_pending: dict[str, Any] | None = None
    latency_ms: float = Field(..., ge=0.0)


# Domain & Session State Helpers


def _detect_complaint_signal(utterance: str) -> bool:
    """Heuristically detect active outage or billing complaint cues for LSAC compliance."""
    lowered = utterance.lower()
    return any(keyword in lowered for keyword in COMPLAINT_KEYWORDS)


def _sanitize_subscriber_context(raw_context: dict[str, Any]) -> dict[str, Any]:
    """Extract only safe, scalar subscriber telemetry KPIs for ADK session state."""
    allowed_keys = (
        "arpuEur",
        "tenureMonths",
        "ontRxDbm",
        "ftthIncidents30d",
        "returnedBills",
        "oltNode",
    )
    sanitized: dict[str, Any] = {}
    for key in allowed_keys:
        val = raw_context.get(key)
        if isinstance(val, (int, float, bool)):
            sanitized[key] = val
        elif isinstance(val, str):
            sanitized[key] = PIISanitizer.redact_local(val)[:64]
    return sanitized


async def _hydrate_session_state(
    req: AssistRequest,
    safe_utterance: str,
    active_traceparent: str,
) -> Session:
    """Create or update the ADK session with fresh RBAC, telemetry, and clean turn slots."""
    session = await runner.session_service.get_session(
        app_name=APP_NAME,
        user_id=req.operator_id,
        session_id=req.session_id,
    )

    inferred_complaint = _detect_complaint_signal(safe_utterance)
    clean_subscriber_ctx = _sanitize_subscriber_context(req.subscriber_context)

    if session is None:
        effective_complaint = (
            req.active_complaint if req.active_complaint is not None else inferred_complaint
        )
        return await runner.session_service.create_session(
            app_name=APP_NAME,
            user_id=req.operator_id,
            session_id=req.session_id,
            state={
                "verified_customer_id": req.verified_customer_id,
                "operator_assertion_jwt": req.operator_assertion_jwt,
                "operator_role": req.operator_role,
                "traceparent": active_traceparent,
                "active_complaint": effective_complaint,
                "subscriber_context": clean_subscriber_ctx,
                "pending_hitl_approval": None,
                "latest_nbo_card": None,
                "latest_claim_key": None,
            },
        )

    previous_customer = str(session.state.get("verified_customer_id", ""))
    same_customer = previous_customer == req.verified_customer_id

    if req.active_complaint is not None:
        effective_complaint = req.active_complaint
    elif same_customer:
        effective_complaint = (
            bool(session.state.get("active_complaint", False)) or inferred_complaint
        )
    else:
        # Reset stale complaint state when the operator switches to a different subscriber.
        effective_complaint = inferred_complaint

    state_delta: dict[str, Any] = {
        "verified_customer_id": req.verified_customer_id,
        "operator_assertion_jwt": req.operator_assertion_jwt,
        "operator_role": req.operator_role,
        "traceparent": active_traceparent,
        "active_complaint": effective_complaint,
        "subscriber_context": clean_subscriber_ctx or session.state.get("subscriber_context", {}),
        # Clear ephemeral per-turn outputs so stale approvals/cards never bleed across turns.
        "pending_hitl_approval": None,
        "latest_nbo_card": None,
        "latest_claim_key": None,
    }

    session.state.update(state_delta)
    try:
        await runner.session_service.append_event(
            session,
            Event(
                author="system",
                actions=EventActions(state_delta=state_delta),
            ),
        )
    except Exception as exc:
        logger.debug("Session state_delta event append skipped (%s).", type(exc).__name__)

    return session


def _resolve_hitl_and_severity(
    *,
    operator_role: str,
    status: Literal["OK", "FALLBACK"],
    raw_hitl: Any,
    sanitized_suggestion: str,
) -> tuple[dict[str, Any] | None, bool, Literal["INFO", "WARNING", "CRITICAL"]]:
    """Determine HITL approval state and tactical card severity without role false-positives."""
    is_supervisor = operator_role.strip().lower() == SUPERVISOR_ROLE
    lowered_suggestion = sanitized_suggestion.lower()

    hitl_pending: dict[str, Any] | None = raw_hitl if isinstance(raw_hitl, dict) else None
    if hitl_pending is not None:
        hitl_status = str(hitl_pending.get("status", "REQUIRES_SUPERVISOR_APPROVAL")).upper()
        if is_supervisor or hitl_status not in HITL_PENDING_STATUSES:
            hitl_pending = None

    if not is_supervisor and hitl_pending is None:
        explicitly_approved = any(marker in lowered_suggestion for marker in HITL_APPROVED_MARKERS)
        requires_escalation = any(marker in lowered_suggestion for marker in HITL_REQUIRED_MARKERS)
        if requires_escalation and not explicitly_approved:
            hitl_pending = {
                "status": "REQUIRES_SUPERVISOR_APPROVAL",
                "reason": sanitized_suggestion,
            }

    requires_supervisor = (not is_supervisor) and (hitl_pending is not None)
    severity: Literal["INFO", "WARNING", "CRITICAL"] = (
        "WARNING" if (requires_supervisor or status == "FALLBACK") else "INFO"
    )
    return hitl_pending, requires_supervisor, severity


# HTTP Endpoints


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    """Readiness and liveness probe reporting ADK model config and downstream status."""
    deps = await _probe_downstream_dependencies()
    all_ready = all(dep_state == "reachable" for dep_state in deps.values())
    return {
        "status": "healthy" if all_ready else "degraded",
        "app_name": APP_NAME,
        "adk_model": os.getenv("ADK_MODEL", DEFAULT_ADK_MODEL),
        "dependencies": deps,
    }


@app.post("/assist", response_model=AssistResponse)
async def assist_operator(req: AssistRequest, request: Request) -> AssistResponse:
    """Execute one Shadow Copilot turn through Google ADK and return a tactical card."""
    parent_ctx = propagate.extract(dict(request.headers))
    safe_utterance = PIISanitizer.redact_local(req.utterance.strip())
    started_ns = time.perf_counter_ns()

    with tracer.start_as_current_span("adk.orchestrator.assist", context=parent_ctx) as span:
        trace_carrier: dict[str, str] = {}
        propagate.inject(trace_carrier)
        active_traceparent = trace_carrier.get("traceparent", "")

        session = await _hydrate_session_state(req, safe_utterance, active_traceparent)

        span.set_attributes(
            {
                "adk.app_name": APP_NAME,
                "adk.model": os.getenv("ADK_MODEL", DEFAULT_ADK_MODEL),
                "operator.role": req.operator_role,
                "customer.fpe_id": req.verified_customer_id,
                "copilot.active_complaint": bool(session.state.get("active_complaint", False)),
            }
        )

        final_text = ""
        latest_agent_text = ""
        status: Literal["OK", "FALLBACK"] = "OK"
        content = types.Content(role="user", parts=[types.Part.from_text(text=safe_utterance)])

        assertion_tok = ACTIVE_OPERATOR_ASSERTION.set(req.operator_assertion_jwt)
        trace_tok = ACTIVE_TRACEPARENT.set(active_traceparent)

        try:
            async for event in runner.run_async(
                user_id=req.operator_id,
                session_id=req.session_id,
                new_message=content,
            ):
                if event.content and event.content.parts and getattr(event, "author", "") != "user":
                    chunk = "".join(part.text or "" for part in event.content.parts).strip()
                    if chunk:
                        latest_agent_text = chunk
                        if event.is_final_response():
                            final_text = chunk
        except Exception as exc:
            status = "FALLBACK"
            err_code = getattr(exc, "code", None)
            err_status = getattr(exc, "status", None)
            err_msg = PIISanitizer.redact_local(str(getattr(exc, "message", exc)))[:220]
            span.set_status(trace.Status(trace.StatusCode.ERROR, type(exc).__name__))
            logger.exception(
                "ADK orchestrator run_async failed (%s | code=%s | status=%s): %s",
                type(exc).__name__,
                err_code,
                err_status,
                err_msg,
            )
            detail_tag = f"{type(exc).__name__} {err_code or ''}".strip()
            final_text = (
                f"Modo respaldo activo ({detail_tag}: {err_msg}): verifica el estado del "
                "abonado y cumple los plazos de la Ley 10/2025."
            )
        finally:
            ACTIVE_OPERATOR_ASSERTION.reset(assertion_tok)
            ACTIVE_TRACEPARENT.reset(trace_tok)

        if not final_text and latest_agent_text:
            final_text = latest_agent_text

        updated_session = await runner.session_service.get_session(
            app_name=APP_NAME,
            user_id=req.operator_id,
            session_id=req.session_id,
        )
        state_view: dict[str, Any] = updated_session.state if updated_session else session.state

        raw_nbo = state_view.get("latest_nbo_card")
        nbo_card = raw_nbo if isinstance(raw_nbo, dict) else None

        raw_claim = state_view.get("latest_claim_key")
        claim_key = str(raw_claim) if raw_claim else None

        sanitized_suggestion = PIISanitizer.redact_local(final_text or DEFAULT_SUGGESTION)
        hitl_pending, requires_supervisor, severity = _resolve_hitl_and_severity(
            operator_role=req.operator_role,
            status=status,
            raw_hitl=state_view.get("pending_hitl_approval"),
            sanitized_suggestion=sanitized_suggestion,
        )

        elapsed_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)
        span.set_attributes(
            {
                "copilot.status": status,
                "copilot.severity": severity,
                "copilot.requires_supervisor": requires_supervisor,
                "copilot.latency_ms": elapsed_ms,
            }
        )

        return AssistResponse(
            status=status,
            session_id=req.session_id,
            suggestion=sanitized_suggestion,
            severity=severity,
            requires_supervisor=requires_supervisor,
            claim_key=claim_key,
            nbo_card=nbo_card,
            hitl_pending=hitl_pending,
            latency_ms=elapsed_ms,
        )
