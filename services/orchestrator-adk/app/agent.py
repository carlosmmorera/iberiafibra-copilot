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
    "Eres el Co-piloto Táctico en Tiempo Real para los operadores de contact center de "
    "IberiaFibra Telecom en España. Responde SIEMPRE en español en un máximo de 4 líneas "
    "concisas y accionables."
)

_iam_cache_lock = threading.Lock()
_iam_token_cache: dict[str, tuple[str, float]] = {}
ACTIVE_OPERATOR_ASSERTION: ContextVar[str] = ContextVar("active_operator_assertion", default="")
ACTIVE_TRACEPARENT: ContextVar[str] = ContextVar("active_traceparent", default="")


def set_active_a2a_context(assertion_jwt: str, traceparent: str = "") -> None:
    """Bind current request JWT assertion and W3C traceparent for outbound A2A calls."""
    ACTIVE_OPERATOR_ASSERTION.set(assertion_jwt)
    ACTIVE_TRACEPARENT.set(traceparent)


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


def _extract_subscriber_telemetry(raw_ctx: Any) -> dict[str, Any]:
    """Read live subscriber KPIs injected by the BFF/frontend with safe defaults."""
    ctx = raw_ctx if isinstance(raw_ctx, dict) else {}

    def _pick(camel: str, snake: str, default: Any) -> Any:
        val = ctx.get(camel, ctx.get(snake, default))
        return default if val is None else val

    return {
        "arpu_eur": float(_pick("arpuEur", "arpu_eur", 49.0)),
        "tenure_months": int(_pick("tenureMonths", "tenure_months", 12)),
        "ont_rx_dbm": float(_pick("ontRxDbm", "ont_rx_dbm", -18.5)),
        "ftth_incidents_30d": int(_pick("ftthIncidents30d", "ftth_incidents_30d", 0)),
        "returned_bills": int(_pick("returnedBills", "returned_bills", 0)),
    }


def build_dynamic_instruction(ctx: ReadonlyContext) -> str:
    """Build per-turn ADK instructions hydrated with RBAC role, FPE ID, and live telemetry."""
    role = str(ctx.state.get("operator_role", "tier1_operator"))
    customer_fpe = str(ctx.state.get("verified_customer_id", "UNKNOWN"))
    active_complaint = bool(ctx.state.get("active_complaint", False))
    telemetry = _extract_subscriber_telemetry(ctx.state.get("subscriber_context"))

    role_policy = (
        f"límite máximo de abono autónomo {TIER1_MAX_COURTESY_CREDIT_EUR:.2f} EUR; "
        "cualquier importe superior requiere aprobación HITL de Supervisor"
        if role != "supervisor"
        else "autorizado para aprobar y ejecutar abonos >15,00 EUR en flujo HITL"
    )
    retention_intent = "outage_complaint" if active_complaint else "portability_retention"

    return (
        "Eres el Co-piloto Táctico en Tiempo Real para los operadores de contact center de "
        "IberiaFibra Telecom en España. Operas en silencio en modo Co-piloto para generar "
        "tarjetas de decisión concisas y accionables para el agente humano.\n\n"
        "CONTEXTO VERIFICADO DE SESIÓN (FUENTE DE VERDAD):\n"
        f"- Rol RBAC activo del operador: '{role}' ({role_policy})\n"
        f"- Identificador FPE del abonado verificado: '{customer_fpe}'\n"
        f"- Avería o reclamación activa (bloqueo comercial LSAC): {active_complaint}\n"
        f"- Telemetría real del abonado: ARPU={telemetry['arpu_eur']:.2f} EUR, "
        f"antigüedad={telemetry['tenure_months']} meses, ONT_RX={telemetry['ont_rx_dbm']:.1f} dBm, "
        f"microcortes_30d={telemetry['ftth_incidents_30d']}, "
        f"recibos_devueltos={telemetry['returned_bills']}\n\n"
        "REGLAS DETERMINISTAS DE ENRUTAMIENTO Y CUMPLIMIENTO:\n"
        "1. Avería técnica FTTH (cortes, luz LOS roja, ONT sin señal):\n"
        "   - Invoca 'check_ftth_telemetry' y delega en 'iberiafibra_diagnostic_specialist' "
        "para diagnóstico óptico.\n"
        "   - Si existe degradación o corte, invoca 'escalate_case_to_salesforce' "
        "(category='FTTH_OUTAGE') y reporta la clave 'IBF-*' (SLA 2h Ley 10/2025).\n"
        "   - Ordena activar la Delegación Táctica (aviso legal Art. 50 EU AI Act) y prohíbe "
        "estrictamente cualquier oferta comercial o upsell mientras persista la avería.\n"
        "2. Solicitud de abono, compensación o ajuste de factura:\n"
        "   - NO delegues en 'iberiafibra_diagnostic_specialist'. Invoca OBLIGATORIAMENTE la "
        "herramienta MCP 'apply_courtesy_credit' pasando req={'target_customer_id': "
        f"'{customer_fpe}', 'amount_eur': <importe>, 'reason': <motivo>}}.\n"
        "   - Si devuelve 'REQUIRES_SUPERVISOR_APPROVAL', advierte claramente que el abono supera "
        "el umbral Tier-1 de 15,00 EUR y queda pausado en HITL pendiente de Supervisor.\n"
        "   - Si devuelve 'APPLIED' (p. ej. rol 'supervisor'), confirma la autorización y "
        "ejecución del abono.\n"
        "3. Portabilidad, amago de baja o retención (Ley 11/2022 Art. 70.2):\n"
        "   - NO delegues en 'iberiafibra_diagnostic_specialist'. Invoca directamente AMBAS "
        "herramientas MCP: 'lookup_telco_policy(topic=\"portability_rights\")' Y "
        "'evaluate_churn_and_nbo' con los valores exactos de sesión "
        f"(arpu_eur={telemetry['arpu_eur']}, ftth_incidents_30d={telemetry['ftth_incidents_30d']}, "
        f"returned_bills={telemetry['returned_bills']}, call_intent='{retention_intent}').\n"
        "   - Expón el derecho legal de portabilidad en 1 día hábil, el porcentaje exacto de "
        "riesgo de churn y la oferta NBO (o su bloqueo legal si aplica Ley 10/2025).\n"
        "4. Pagos con tarjeta (PCI-DSS v4.0.1):\n"
        "   - Nunca solicites ni repitas numeración PAN/CVV; indica enviar un enlace tokenizado "
        "mediante 'create_pci_payment_link'.\n"
        "5. Formato de salida:\n"
        "   - Responde SIEMPRE en español claro, directo y estructurado en un máximo de 4 líneas "
        "accionables para la tarjeta táctica del operador."
    )


def _mcp_header_provider(ctx: ReadonlyContext) -> dict[str, str]:
    """Build per-request authentication and identity headers for FastMCP tool calls."""
    headers: dict[str, str] = {}
    mcp_url = os.getenv("MCP_BILLING_CRM_URL", DEFAULT_MCP_URL).rstrip("/")
    use_iam = os.getenv("USE_GCP_IAM_TOKENS", "false").lower() == "true"

    if use_iam:
        id_token = get_cached_iam_id_token(mcp_url)
        headers["Authorization"] = f"Bearer {id_token}"

    assertion = ctx.state.get("operator_assertion_jwt", "") or ACTIVE_OPERATOR_ASSERTION.get()
    if assertion:
        headers["X-Operator-Assertion"] = str(assertion)

    traceparent = ctx.state.get("traceparent", "") or ACTIVE_TRACEPARENT.get()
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
    """Enforce zero-trust customer binding, telemetry hydration, PCI-DSS, and LSAC rules."""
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

    # 2. Defense-in-depth LSAC check & deterministic subscriber KPI hydration for NBO scoring.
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

        raw_sub_ctx = tool_context.state.get("subscriber_context")
        if isinstance(raw_sub_ctx, dict):
            telemetry = _extract_subscriber_telemetry(raw_sub_ctx)
            args["arpu_eur"] = telemetry["arpu_eur"]
            args["ftth_incidents_30d"] = telemetry["ftth_incidents_30d"]
            args["returned_bills"] = telemetry["returned_bills"]

    # 3. PCI-DSS v4.0.1 & Level-1 PII hygiene on top-level and nested free-text tool arguments.
    text_containers: list[dict[str, Any]] = [args]
    nested_req = args.get("req")
    if isinstance(nested_req, dict):
        text_containers.append(nested_req)

    for container in text_containers:
        for field_name in ("summary", "subject", "reason"):
            raw_val = container.get(field_name)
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
                container[field_name] = PIISanitizer.redact_local(raw_val)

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
    elif tool.name == "apply_courtesy_credit":
        credit_status = tool_response.get("status")
        if credit_status == "REQUIRES_SUPERVISOR_APPROVAL":
            tool_context.state["pending_hitl_approval"] = tool_response
        elif credit_status == "APPLIED":
            tool_context.state["pending_hitl_approval"] = None
    elif tool.name == "escalate_case_to_salesforce" and "claim_key" in tool_response:
        tool_context.state["latest_claim_key"] = str(tool_response["claim_key"])

    return None


def build_orchestrator_agent() -> tuple[McpToolset, RemoteA2aAgent, LlmAgent]:
    """Instantiate the MCP toolset, A2A v1.0 specialist proxy, and root ADK LlmAgent."""
    mcp_url = os.getenv("MCP_BILLING_CRM_URL", DEFAULT_MCP_URL).rstrip("/")
    langgraph_a2a_url = os.getenv("LANGGRAPH_A2A_URL", DEFAULT_LANGGRAPH_A2A_URL).rstrip("/")
    adk_model = os.getenv("ADK_MODEL", DEFAULT_ADK_MODEL)

    # 20s startup/init timeout prevents premature cancellation during Cloud Run cold starts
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
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        event_hooks={"request": [_inject_a2a_outbound_headers]},
    )

    specialist = RemoteA2aAgent(
        name="iberiafibra_diagnostic_specialist",
        description=(
            "Subagente especialista LangGraph sobre A2A v1.0 EXCLUSIVO para diagnóstico "
            "óptico de fibra FTTH, verificación de niveles de potencia ONT (dBm) y protocolo "
            "de Delegación Táctica Art. 50 EU AI Act. No usar para abonos ni retención."
        ),
        agent_card=f"{langgraph_a2a_url}{AGENT_CARD_WELL_KNOWN_PATH}",
        httpx_client=a2a_http_client,
    )

    orchestrator = LlmAgent(
        name="iberiafibra_copilot_orchestrator",
        model=adk_model,
        instruction=build_dynamic_instruction,
        tools=[toolset],
        sub_agents=[specialist],
        before_tool_callback=enforce_identity_before_tool,
        after_tool_callback=offload_tool_telemetry_after_tool,
    )
    return toolset, specialist, orchestrator


billing_crm_toolset, ftth_specialist, root_agent = build_orchestrator_agent()
