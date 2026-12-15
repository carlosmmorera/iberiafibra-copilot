"""Google ADK 2.15+ tactical orchestrator agent for IberiaFibra Telecom."""

import asyncio
import logging
import os
import threading
import time
from contextvars import ContextVar
from typing import Any, Final

import httpx
from copilot_security.pii import PIISanitizer
from google.adk.agents import LlmAgent
from google.adk.agents.readonly_context import ReadonlyContext
from google.adk.agents.remote_a2a_agent import AGENT_CARD_WELL_KNOWN_PATH, RemoteA2aAgent
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.mcp_tool import McpToolset, StreamableHTTPConnectionParams
from google.adk.tools.tool_context import ToolContext
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2.id_token import fetch_id_token

if os.getenv("GEMINI_API_KEY", "").strip() and "GOOGLE_GENAI_USE_VERTEXAI" not in os.environ:
    os.environ["GOOGLE_GENAI_USE_VERTEXAI"] = "false"

logger = logging.getLogger("iberiafibra.orchestrator_adk")

DEFAULT_MCP_URL: Final[str] = "http://localhost:8001"
DEFAULT_LANGGRAPH_A2A_URL: Final[str] = "http://localhost:8002"
DEFAULT_ADK_MODEL: Final[str] = "gemini-3.8-flash"

IAM_TOKEN_CACHE_TTL_SECONDS: Final[float] = 2400.0
TIER1_MAX_COURTESY_CREDIT_EUR: Final[float] = 15.0

CUSTOMER_SCOPED_FLAT_TOOLS: Final[frozenset[str]] = frozenset(
    {"check_ftth_telemetry", "reset_ont_port"}
)
CUSTOMER_SCOPED_NESTED_TOOLS: Final[frozenset[str]] = frozenset({"apply_courtesy_credit"})
LSAC_SUPPRESSED_INTENTS: Final[frozenset[str]] = frozenset({"outage_complaint", "billing_dispute"})

ORCHESTRATOR_SYSTEM_INSTRUCTION: Final[str] = (
    "Eres el Co-piloto Táctico en Tiempo Real para operadores de Contact Center de IberiaFibra "
    "Telecom en España. Operas en modo Co-piloto Silencioso generando tarjetas de decisión "
    "accionables para el agente humano.\n"
    "Reglas Obligatorias de Cumplimiento y Operación:\n"
    "1. Identidad Ya Verificada: El abonado ya está autenticado en sesión y el middleware "
    "inyecta automáticamente su identificador FPE. NUNCA pidas al operador solicitar el DNI o "
    "ID del abonado; pasa siempre 'SESSION_VERIFIED' en 'target_customer_id' al invocar "
    "'check_ftth_telemetry', 'reset_ont_port' o 'apply_courtesy_credit'.\n"
    "2. Ley 10/2025 (LSAC) y Registro Obligatorio en Salesforce: Prohíbe estrictamente ofertas "
    "comerciales, descuentos o upsells durante averías FTTH o disputas de facturación. Ante "
    "cualquier avería FTTH, disputa de cobro o solicitud de retención/portabilidad, DEBES invocar "
    "'escalate_case_to_salesforce' para registrar el caso con su clave identificativa ('IBF-*') "
    "y recordar los plazos legales (2 horas en interrupción de servicio básico, 5 días en cobros "
    "indebidos y 15 días hábiles en reclamaciones generales).\n"
    "3. EU AI Act Art. 50 y Delegación Táctica: Cuando se requiera verificación guiada paso a "
    "paso (como comprobar el LED LOS rojo de la ONT según 'lookup_telco_policy'), indica activar "
    "la Delegación Táctica para emitir el aviso legal Art. 50 antes de ceder la voz.\n"
    "4. Arbitraje RBAC y HITL (>15,00 EUR): Los operadores Tier-1 tienen límite de 15,00 EUR en "
    "abonos de cortesía. Si el importe supera 15,00 EUR, invoca 'apply_courtesy_credit' o delega "
    "en 'iberiafibra_diagnostic_specialist' para arbitraje HITL de Supervisor.\n"
    "5. Aislamiento PCI-DSS v4.0.1: Nunca solicites ni repitas números de tarjeta (PAN) o CVV; "
    "indica enviar un enlace de pago tokenizado fuera de banda con 'create_pci_payment_link'.\n"
    "6. Formato de Salida: Responde SIEMPRE en español usando exactamente 3 viñetas Markdown "
    "concisas (una por línea) con negritas:\n"
    "- **Diagnóstico / Regla:** ...\n"
    "- **Acción Táctica:** ...\n"
    "- **Siguiente Paso / Clave:** ..."
)

_iam_cache_lock = threading.Lock()
_iam_token_cache: dict[str, tuple[str, float]] = {}
ACTIVE_OPERATOR_ASSERTION: ContextVar[str] = ContextVar("active_operator_assertion", default="")
ACTIVE_TRACEPARENT: ContextVar[str] = ContextVar("active_traceparent", default="")


def get_cached_iam_id_token(audience: str) -> str:
    """Fetch and cache a Google Cloud Run IAM OIDC ID token for private service calls."""
    now = time.monotonic()
    with _iam_cache_lock:
        cached = _iam_token_cache.get(audience)
        if cached is not None and now < cached[1]:
            return cached[0]

        token = str(fetch_id_token(GoogleAuthRequest(), audience))
        _iam_token_cache[audience] = (token, now + IAM_TOKEN_CACHE_TTL_SECONDS)
        return token


def _mcp_header_provider(ctx: ReadonlyContext) -> dict[str, str]:
    """Build per-request authentication and identity headers for FastMCP tool calls."""
    headers: dict[str, str] = {}
    mcp_url = os.getenv("MCP_BILLING_CRM_URL", DEFAULT_MCP_URL).rstrip("/")
    use_iam = os.getenv("USE_GCP_IAM_TOKENS", "false").lower() == "true"

    if use_iam:
        id_token = get_cached_iam_id_token(mcp_url)
        headers["Authorization"] = f"Bearer {id_token}"

    assertion = ctx.state.get("operator_assertion_jwt", "")
    if assertion:
        headers["X-Operator-Assertion"] = str(assertion)

    traceparent = ctx.state.get("traceparent", "")
    if traceparent:
        headers["traceparent"] = str(traceparent)

    return headers


async def _inject_a2a_outbound_headers(request: httpx.Request) -> None:
    """Attach A2A v1.0 protocol version, operator JWT, traceparent, and Cloud Run IAM token."""
    request.headers["A2A-Version"] = "1.0"
    assertion = ACTIVE_OPERATOR_ASSERTION.get()
    if assertion:
        request.headers["X-Operator-Assertion"] = assertion
    traceparent = ACTIVE_TRACEPARENT.get()
    if traceparent:
        request.headers["traceparent"] = traceparent
    if os.getenv("USE_GCP_IAM_TOKENS", "false").lower() == "true":
        audience = f"{request.url.scheme}://{request.url.host}"
        token = await asyncio.to_thread(get_cached_iam_id_token, audience)
        request.headers["Authorization"] = f"Bearer {token}"


def enforce_identity_before_tool(
    tool: BaseTool,
    args: dict[str, Any],
    tool_context: ToolContext,
) -> dict[str, Any] | None:
    """Enforce zero-trust customer binding, PCI-DSS isolation, and LSAC rules before tool calls."""
    verified_customer = tool_context.state.get("verified_customer_id")
    if not verified_customer or not isinstance(verified_customer, str):
        logger.warning("Blocked tool '%s': missing BFF-verified customer ID in session.", tool.name)
        return {
            "status": "ERROR",
            "message": "Session lacks a BFF-verified customer identity; tool execution blocked.",
        }

    # 1. Prevent cross-account probing by overwriting target_customer_id from trusted session state.
    if tool.name in CUSTOMER_SCOPED_FLAT_TOOLS:
        args["target_customer_id"] = verified_customer
    elif tool.name in CUSTOMER_SCOPED_NESTED_TOOLS:
        req_payload = args.get("req")
        if isinstance(req_payload, dict):
            req_payload["target_customer_id"] = verified_customer

    # 2. Defense-in-depth LSAC check when session state flags an active outage/billing complaint.
    if tool.name == "evaluate_churn_and_nbo":
        call_intent = str(args.get("call_intent", ""))
        if call_intent in LSAC_SUPPRESSED_INTENTS or bool(
            tool_context.state.get("active_complaint", False)
        ):
            return {
                "status": "SUPPRESSED_BY_LSAC",
                "churn_probability": None,
                "nbo_offer": None,
                "reason": (
                    "Spanish Law 10/2025 (LSAC) prohibits commercial cross-selling during "
                    "active service outages or billing complaints."
                ),
            }

    # 3. PCI-DSS v4.0.1 & Level-1 PII hygiene on free-text tool arguments.
    for field_name in ("summary", "subject", "reason"):
        raw_val = args.get(field_name)
        if isinstance(raw_val, str):
            if PIISanitizer.contains_payment_card(raw_val):
                logger.warning(
                    "Blocked tool '%s': payment card sequence in '%s'.", tool.name, field_name
                )
                return {
                    "status": "BLOCKED_PCI_DSS",
                    "message": (
                        "Payment card digits detected in tool parameters. Dispatch an "
                        "out-of-band checkout link instead."
                    ),
                }
            args[field_name] = PIISanitizer.redact_local(raw_val)

    return None


def offload_tool_telemetry_after_tool(
    tool: BaseTool,
    args: dict[str, Any],
    tool_context: ToolContext,
    tool_response: dict[str, Any],
) -> dict[str, Any] | None:
    """Persist structured tool outcomes in ADK session state for UI cards and audit trails."""
    if not isinstance(tool_response, dict):
        return None

    if tool.name == "evaluate_churn_and_nbo":
        tool_context.state["latest_nbo_card"] = tool_response
    elif (
        tool.name == "apply_courtesy_credit"
        and tool_response.get("status") == "REQUIRES_SUPERVISOR_APPROVAL"
    ):
        tool_context.state["pending_hitl_approval"] = tool_response
    elif tool.name == "escalate_case_to_salesforce" and "claim_key" in tool_response:
        tool_context.state["latest_claim_key"] = str(tool_response["claim_key"])

    return None


def build_orchestrator_agent() -> tuple[McpToolset, RemoteA2aAgent, LlmAgent]:
    """Instantiate the MCP toolset, A2A v1.0 specialist proxy, and root ADK LlmAgent."""
    mcp_url = os.getenv("MCP_BILLING_CRM_URL", DEFAULT_MCP_URL).rstrip("/")
    langgraph_a2a_url = os.getenv("LANGGRAPH_A2A_URL", DEFAULT_LANGGRAPH_A2A_URL).rstrip("/")
    adk_model = os.getenv("ADK_MODEL", DEFAULT_ADK_MODEL)

    # 20s startup/init timeout prevents premature cancellation during Cloud Run scaling
    toolset = McpToolset(
        connection_params=StreamableHTTPConnectionParams(
            url=f"{mcp_url}/mcp",
            timeout=20.0,
            sse_read_timeout=300.0,
        ),
        header_provider=_mcp_header_provider,
    )

    a2a_http_client = httpx.AsyncClient(
        timeout=20.0,
        event_hooks={"request": [_inject_a2a_outbound_headers]},
    )

    specialist = RemoteA2aAgent(
        name="iberiafibra_diagnostic_specialist",
        description=(
            "LangGraph specialist subagent over A2A v1.0 for FTTH optical diagnostics, "
            "HITL courtesy-credit arbitration (>15.00 EUR Tier-1 cap), and Spanish Telco "
            "retention/portability compliance."
        ),
        agent_card=f"{langgraph_a2a_url}{AGENT_CARD_WELL_KNOWN_PATH}",
        httpx_client=a2a_http_client,
    )

    orchestrator = LlmAgent(
        name="iberiafibra_copilot_orchestrator",
        model=adk_model,
        instruction=ORCHESTRATOR_SYSTEM_INSTRUCTION,
        tools=[toolset],
        sub_agents=[specialist],
        before_tool_callback=enforce_identity_before_tool,
        after_tool_callback=offload_tool_telemetry_after_tool,
    )
    return toolset, specialist, orchestrator


billing_crm_toolset, ftth_specialist, root_agent = build_orchestrator_agent()
