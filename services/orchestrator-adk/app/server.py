"""FastAPI HTTP runtime wrapper for the Google ADK 2.15+ Tactical Orchestrator.

Exposes the ``/assist`` inference endpoint consumed by ``voice-bff`` during *Shadow Copilot*
turns and ``/healthz`` for Cloud Run readiness probes and downstream dependency checks.

Key Responsibilities:
    1. **Session & Identity Binding:** Hydrates and refreshes ``verified_customer_id`` (FPE),
       signed RS256 ``operator_assertion_jwt``, and W3C ``traceparent`` in ADK session state
       prior to every agent invocation.
    2. **Silent MCP Toolset Guard:** Probes ``FastMCP`` and the ``LangGraph`` A2A v1.0
       Agent Card during startup and ``/healthz`` to surface connectivity issues immediately
       rather than silently degrading without tools.
    3. **Structured Tactical Output:** Returns backward-compatible ``suggestion`` text
       alongside structured HITL approval flags, LSAC claim keys, and NBO card metadata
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
from google.adk.runners import InMemoryRunner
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


async def _build_iam_headers(target_url: str) -> dict[str, str]:
    """Build IAM OIDC Authorization headers when running on private Cloud Run."""
    if os.getenv("USE_GCP_IAM_TOKENS", "false").lower() != "true":
        return {}
    token = await asyncio.to_thread(get_cached_iam_id_token, target_url)
    return {"Authorization": f"Bearer {token}"}


async def _probe_downstream_dependencies() -> dict[str, str]:
    """Check authenticated reachability of FastMCP and the LangGraph A2A v1.0 Agent Card."""
    mcp_url = os.getenv("MCP_BILLING_CRM_URL", DEFAULT_MCP_URL).rstrip("/")
    a2a_url = os.getenv("LANGGRAPH_A2A_URL", DEFAULT_LANGGRAPH_A2A_URL).rstrip("/")
    statuses: dict[str, str] = {}

    async with httpx.AsyncClient(timeout=8.0) as client:
        try:
            mcp_headers = await _build_iam_headers(mcp_url)
            mcp_resp = await client.get(f"{mcp_url}/mcp", headers=mcp_headers)
            if mcp_resp.status_code in (401, 403):
                statuses["fastmcp"] = f"auth_denied_{mcp_resp.status_code}"
            elif mcp_resp.status_code < 500:
                statuses["fastmcp"] = "reachable"
            else:
                statuses["fastmcp"] = f"http_{mcp_resp.status_code}"
        except httpx.HTTPError as exc:
            statuses["fastmcp"] = f"unreachable:{type(exc).__name__}"

        try:
            a2a_headers = await _build_iam_headers(a2a_url)
            card_resp = await client.get(
                f"{a2a_url}/.well-known/agent-card.json",
                headers=a2a_headers,
            )
            statuses["langgraph_a2a"] = (
                "reachable" if card_resp.status_code == 200 else f"http_{card_resp.status_code}"
            )
        except httpx.HTTPError as exc:
            statuses["langgraph_a2a"] = f"unreachable:{type(exc).__name__}"

    return statuses


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Verify and pre-warm downstream MCP and A2A endpoints on startup."""
    deps = await _probe_downstream_dependencies()
    for name, status in deps.items():
        if status != "reachable":
            logger.warning(
                "Downstream dependency '%s' is not ready at startup (%s); "
                "verify service ordering or network ACLs.",
                name,
                status,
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
    version="1.0.0",
    lifespan=_lifespan,
)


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


def _detect_complaint_signal(utterance: str) -> bool:
    """Heuristically detect active outage or billing complaint cues for LSAC compliance."""
    lowered = utterance.lower()
    return any(keyword in lowered for keyword in COMPLAINT_KEYWORDS)


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    """Readiness and liveness probe reporting ADK model config and downstream status."""
    deps = await _probe_downstream_dependencies()
    all_ready = all(state == "reachable" for state in deps.values())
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

        session = await runner.session_service.get_session(
            app_name=APP_NAME,
            user_id=req.operator_id,
            session_id=req.session_id,
        )

        inferred_complaint = (
            req.active_complaint
            if req.active_complaint is not None
            else _detect_complaint_signal(safe_utterance)
        )

        if session is None:
            session = await runner.session_service.create_session(
                app_name=APP_NAME,
                user_id=req.operator_id,
                session_id=req.session_id,
                state={
                    "verified_customer_id": req.verified_customer_id,
                    "operator_assertion_jwt": req.operator_assertion_jwt,
                    "operator_role": req.operator_role,
                    "traceparent": active_traceparent,
                    "active_complaint": inferred_complaint,
                },
            )
        else:
            session.state["verified_customer_id"] = req.verified_customer_id
            session.state["operator_assertion_jwt"] = req.operator_assertion_jwt
            session.state["operator_role"] = req.operator_role
            session.state["traceparent"] = active_traceparent
            if inferred_complaint:
                session.state["active_complaint"] = True

        span.set_attributes(
            {
                "adk.app_name": APP_NAME,
                "adk.model": os.getenv("ADK_MODEL", DEFAULT_ADK_MODEL),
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

        # Refresh session snapshot to collect structured outputs stored by after_tool_callback.
        updated_session = await runner.session_service.get_session(
            app_name=APP_NAME,
            user_id=req.operator_id,
            session_id=req.session_id,
        )
        state_view: dict[str, Any] = updated_session.state if updated_session else session.state

        raw_hitl = state_view.get("pending_hitl_approval")
        hitl_pending = raw_hitl if isinstance(raw_hitl, dict) else None

        lowered_output = final_text.lower()
        if hitl_pending is None and (
            "hitl review" in lowered_output
            or "supervisor approval" in lowered_output
            or "exceeds the tier-1" in lowered_output
        ):
            hitl_pending = {
                "status": "REQUIRES_SUPERVISOR_APPROVAL",
                "reason": final_text,
            }

        raw_nbo = state_view.get("latest_nbo_card")
        nbo_card = raw_nbo if isinstance(raw_nbo, dict) else None

        raw_claim = state_view.get("latest_claim_key")
        claim_key = str(raw_claim) if raw_claim else None

        sanitized_suggestion = PIISanitizer.redact_local(final_text or DEFAULT_SUGGESTION)
        lowered_suggestion = sanitized_suggestion.lower()
        a2a_hitl_triggered = "task_state_input_required" in lowered_suggestion or (
            "supervisor" in lowered_suggestion
            and ("15" in lowered_suggestion or "hitl" in lowered_suggestion)
        )

        requires_supervisor = hitl_pending is not None or a2a_hitl_triggered
        severity: Literal["INFO", "WARNING", "CRITICAL"] = (
            "WARNING" if (requires_supervisor or status == "FALLBACK") else "INFO"
        )
        elapsed_ms = round((time.perf_counter_ns() - started_ns) / 1_000_000.0, 3)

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
