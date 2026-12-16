"""Unified FastMCP 3.4+ tool suite for IberiaFibra Telecom contact center operations.

Exposes four domain-bounded tool groups over Streamable HTTP (``/mcp``):
1. ``network-mcp``: FTTH optical telemetry inspection and remote ONT port resets.
2. ``knowledge-mcp``: Spanish Telco regulatory scripts (Ley 10/2025 LSAC, Ley 11/2022).
3. ``billing-mcp``: RBAC-enforced courtesy credits, PCI-DSS v4.0.1 payment links,
   and LSAC-compliant churn/NBO scoring.
4. ``crm-bridge-mcp``: Headless Salesforce Agentforce Agent API v1 integration with
   deterministic REST API fallback.

Every tool enforces zero-trust RS256 operator JWT verification, cross-account
isolation against the session's FPE-pseudonymized customer identifier, and
end-to-end W3C ``traceparent`` propagation into Grafana Cloud OpenTelemetry spans.
"""

import asyncio
import functools
import logging
import uuid
from collections.abc import AsyncIterator, Mapping
from typing import Annotated, Any, Final, Literal

import httpx
import jwt
from copilot_security.auth import OperatorIdentity, OperatorTokenManager
from copilot_security.pii import PIISanitizer
from copilot_security.telemetry import (
    extract_trace_context,
    init_grafana_otel,
    inject_trace_headers,
    record_tool_span,
)
from fastmcp import FastMCP
from fastmcp.server.dependencies import get_http_headers
from fastmcp.server.lifespan import lifespan
from opentelemetry.context import Context
from pydantic import BaseModel, ConfigDict, Field

from app.config import get_settings

logger = logging.getLogger("iberiafibra.mcp")

settings = get_settings()

TIER1_MAX_COURTESY_CREDIT_EUR: Final[float] = 15.0
SALESFORCE_API_VERSION: Final[str] = "v62.0"
SALESFORCE_AGENT_API_BASE: Final[str] = "https://api.salesforce.com/einstein/ai-agent/v1"

_HTTP_TIMEOUT: Final[httpx.Timeout] = httpx.Timeout(
    connect=3.0,
    read=15.0,
    write=5.0,
    pool=3.0,
)
_AGENTFORCE_TIMEOUT: Final[httpx.Timeout] = httpx.Timeout(
    connect=3.0,
    read=30.0,
    write=5.0,
    pool=3.0,
)
_HTTP_LIMITS: Final[httpx.Limits] = httpx.Limits(
    max_connections=50,
    max_keepalive_connections=20,
)

tracer = init_grafana_otel("iberiafibra-mcp-suite")
_HTTP_CLIENT: httpx.AsyncClient | None = None


@functools.lru_cache(maxsize=1)
def _get_token_manager() -> OperatorTokenManager:
    """Lazily instantiate the RS256 JWT verifier from environment configuration."""
    raw_public_key = settings.operator_jwt_public_key.strip()
    if not raw_public_key:
        raise RuntimeError("Missing required environment variable: OPERATOR_JWT_PUBLIC_KEY.")
    return OperatorTokenManager(public_key_pem=raw_public_key.replace("\\n", "\n"))


@functools.lru_cache(maxsize=1)
def _get_sanitizer() -> PIISanitizer:
    """Lazily instantiate the three-tier PII sanitizer."""
    return PIISanitizer(
        project_id=settings.google_cloud_project,
        kms_key_name=settings.kms_fpe_key,
        wrapped_key_b64=settings.dlp_wrapped_key_b64,
        enable_remote_dlp=settings.enable_remote_dlp,
    )


def _get_http_client() -> httpx.AsyncClient:
    """Return the shared pooled AsyncClient, creating one lazily if outside lifespan."""
    global _HTTP_CLIENT
    if _HTTP_CLIENT is None or _HTTP_CLIENT.is_closed:
        _HTTP_CLIENT = httpx.AsyncClient(timeout=_HTTP_TIMEOUT, limits=_HTTP_LIMITS)
    return _HTTP_CLIENT


@lifespan
async def _mcp_lifespan(_server: FastMCP) -> AsyncIterator[dict[str, Any]]:
    """Validate security configuration on startup and tear down shared HTTP pools on exit."""
    global _HTTP_CLIENT
    _get_token_manager()
    _get_sanitizer()
    _HTTP_CLIENT = httpx.AsyncClient(timeout=_HTTP_TIMEOUT, limits=_HTTP_LIMITS)
    try:
        yield {"http_client": _HTTP_CLIENT}
    finally:
        if _HTTP_CLIENT is not None and not _HTTP_CLIENT.is_closed:
            await _HTTP_CLIENT.aclose()
            _HTTP_CLIENT = None


mcp = FastMCP(name="iberiafibra-mcp-suite", lifespan=_mcp_lifespan)
app = mcp.http_app(stateless_http=True)


def _get_header_case_insensitive(headers: Mapping[str, str], target_name: str) -> str:
    """Retrieve an HTTP header value regardless of ASGI header casing."""
    target_lower = target_name.lower()
    for key, value in headers.items():
        if key.lower() == target_lower:
            return value
    return ""


def _authorize_request() -> tuple[OperatorIdentity, Context]:
    """Verify the signed operator JWT assertion and extract W3C trace context.

    Raises:
        PermissionError: If ``X-Operator-Assertion`` is missing, expired, or invalid.
    """
    headers = get_http_headers(include_all=True)
    parent_ctx = extract_trace_context(headers)
    assertion = _get_header_case_insensitive(headers, "x-operator-assertion").strip()
    if not assertion:
        raise PermissionError("UNAUTHORIZED: missing X-Operator-Assertion header.")

    try:
        identity = _get_token_manager().verify_assertion(assertion)
    except jwt.PyJWTError as exc:
        raise PermissionError(
            f"UNAUTHORIZED: invalid operator assertion ({type(exc).__name__})."
        ) from exc

    return identity, parent_ctx


# Domain network-mcp (FTTH Optical Diagnostics & Remote Remediation)
@mcp.tool()
async def check_ftth_telemetry(
    target_customer_id: str = Field(..., min_length=4, max_length=64, description="FPE customerID"),
) -> dict[str, Any]:
    """Query ONT optical power levels and 24-hour FTTH micro-outage counters."""
    identity, parent_ctx = _authorize_request()
    with record_tool_span(tracer, "check_ftth_telemetry", parent_context=parent_ctx) as span:
        span.set_attributes({"mcp.domain": "network", "operator.role": identity.role})
        if target_customer_id != identity.verified_customer_id:
            span.set_attribute("tool.outcome", "DENIED_CROSS_ACCOUNT")
            return {"status": "DENIED_CROSS_ACCOUNT"}

        span.set_attribute("tool.outcome", "DEGRADED_OPTICAL_SIGNAL")
        return {
            "status": "DEGRADED_OPTICAL_SIGNAL",
            "customer_ref": identity.verified_customer_id,
            "olt_node": "OLT-MAD-04",
            "ont_rx_dbm": -29.4,
            "optical_threshold_dbm": -27.0,
            "drops_24h": 4,
            "recommended_step": "Delegación Táctica para reinicio guiado ONT y verificación 24h.",
        }


@mcp.tool()
async def reset_ont_port(
    target_customer_id: str = Field(..., min_length=4, max_length=64, description="FPE customerID"),
) -> dict[str, str]:
    """Trigger a remote optical port bounce on the subscriber's ONT."""
    identity, parent_ctx = _authorize_request()
    with record_tool_span(tracer, "reset_ont_port", parent_context=parent_ctx) as span:
        span.set_attributes({"mcp.domain": "network", "operator.role": identity.role})
        if target_customer_id != identity.verified_customer_id:
            span.set_attribute("tool.outcome", "DENIED_CROSS_ACCOUNT")
            return {"status": "DENIED_CROSS_ACCOUNT"}

        span.set_attribute("tool.outcome", "RESET_TRIGGERED")
        return {
            "status": "RESET_TRIGGERED",
            "executed_by": identity.operator_id,
            "estimated_sync_seconds": "45",
        }


# Domain knowledge-mcp (Spanish Regulatory SLAs & Technical Scripts)
@mcp.tool()
async def lookup_telco_policy(
    topic: Literal["lsac_sla", "ftth_reset_script", "portability_rights"],
) -> dict[str, str]:
    """Retrieve official IberiaFibra technical scripts and Spanish statutory SLA rules."""
    identity, parent_ctx = _authorize_request()
    with record_tool_span(tracer, "lookup_telco_policy", parent_context=parent_ctx) as span:
        span.set_attributes(
            {
                "mcp.domain": "knowledge",
                "operator.role": identity.role,
                "knowledge.topic": topic,
            }
        )
        policies: dict[str, tuple[str, str]] = {
            "lsac_sla": (
                "Ley 10/2025 (LSAC)",
                "Ley 10/2025: 2 horas para incidencias en continuidad de servicio básico, 5 días "
                "en cobros indebidos y 15 días hábiles en reclamaciones generales. Emitir siempre "
                "clave identificativa.",
            ),
            "ftth_reset_script": (
                "Procedimiento Técnico FTTH-ONT-01",
                "Solicitar al cliente comprobar el LED LOS rojo en la ONT, desconectar alimentación"
                " 15 segundos y reconectar verificando encendido fijo verde en PON.",
            ),
            "portability_rights": (
                "Ley 11/2022 art. 70.2",
                "Ley 11/2022 art. 70.2: una deuda o permanencia pendiente no puede bloquear la "
                "portabilidad; puede reclamarse posteriormente según contrato.",
            ),
        }
        legal_reference, policy_text = policies[topic]
        return {
            "topic": topic,
            "legal_reference": legal_reference,
            "policy_text": policy_text,
        }


# Domain billing-mcp + Churn/NBO Scoring
class CreditRequest(BaseModel):
    """Validated courtesy credit request payload."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    target_customer_id: str = Field(..., min_length=4, max_length=64, description="FPE customer ID")
    amount_eur: float = Field(..., gt=0.0, le=200.0, description="Requested bill credit in EUR")
    reason: str = Field(..., min_length=5, max_length=300, description="Auditable justification")


@mcp.tool()
async def apply_courtesy_credit(req: CreditRequest) -> dict[str, Any]:
    """Apply a billing courtesy credit enforcing account ownership and Tier-1 RBAC caps."""
    identity, parent_ctx = _authorize_request()
    with record_tool_span(tracer, "apply_courtesy_credit", parent_context=parent_ctx) as span:
        span.set_attributes({"mcp.domain": "billing", "operator.role": identity.role})
        if req.target_customer_id != identity.verified_customer_id:
            span.set_attribute("tool.outcome", "DENIED_CROSS_ACCOUNT")
            return {"status": "DENIED_CROSS_ACCOUNT"}

        normalized_amount = round(req.amount_eur, 2)
        if normalized_amount > TIER1_MAX_COURTESY_CREDIT_EUR and identity.role != "supervisor":
            span.set_attribute("tool.outcome", "REQUIRES_SUPERVISOR_APPROVAL")
            return {
                "status": "REQUIRES_SUPERVISOR_APPROVAL",
                "max_tier1_eur": TIER1_MAX_COURTESY_CREDIT_EUR,
                "requested_eur": normalized_amount,
                "message": (
                    f"Abono de {normalized_amount:.2f} EUR supera límite Tier-1 "
                    f"({TIER1_MAX_COURTESY_CREDIT_EUR:.0f} EUR)."
                ),
            }

        span.set_attribute("tool.outcome", "APPLIED")
        return {
            "status": "APPLIED",
            "credit_id": f"CRD-{uuid.uuid4().hex[:8].upper()}",
            "approved_by": identity.operator_id,
            "role": identity.role,
            "amount_eur": normalized_amount,
            "sanitized_reason": _get_sanitizer().redact_local(req.reason),
        }


@mcp.tool()
async def create_pci_payment_link(channel: Literal["sms", "web_chat"]) -> dict[str, Any]:
    """Generate an out-of-band PCI-DSS v4.0.1 tokenized payment checkout URL."""
    identity, parent_ctx = _authorize_request()
    with record_tool_span(tracer, "create_pci_payment_link", parent_context=parent_ctx) as span:
        span.set_attributes(
            {
                "mcp.domain": "billing",
                "operator.role": identity.role,
                "pci.channel": channel,
            }
        )
        return {
            "status": "LINK_DISPATCHED",
            "channel": channel,
            "payment_url": f"https://pagos.iberiafibra.es/checkout/{uuid.uuid4().hex[:12]}",
            "customer_ref": identity.verified_customer_id,
            "expires_in_seconds": 900,
        }


@mcp.tool()
async def evaluate_churn_and_nbo(
    call_intent: Literal[
        "outage_complaint",
        "billing_dispute",
        "portability_retention",
        "upgrade_inquiry",
    ],
    arpu_eur: float = Field(..., ge=0.0, le=1000.0, description="Monthly ARPU in EUR"),
    ftth_incidents_30d: int = Field(..., ge=0, le=100, description="FTTH incidents in 30 days"),
    returned_bills: int = Field(..., ge=0, le=24, description="Returned direct-debit bills count"),
) -> dict[str, Any]:
    """Score churn propensity and Next-Best-Offer while enforcing Ley 10/2025 upsell bans."""
    identity, parent_ctx = _authorize_request()
    with record_tool_span(tracer, "evaluate_churn_and_nbo", parent_context=parent_ctx) as span:
        span.set_attributes(
            {
                "mcp.domain": "billing",
                "operator.role": identity.role,
                "churn.call_intent": call_intent,
            }
        )
        # Statutory guardrail: Ley 10/2025 forbids commercial cross-selling during complaint/outage
        if call_intent in ("outage_complaint", "billing_dispute"):
            span.set_attribute("tool.outcome", "SUPPRESSED_BY_LSAC")
            return {
                "status": "SUPPRESSED_BY_LSAC",
                "churn_probability": None,
                "nbo_offer": None,
                "reason": "Ley 10/2025 prohíbe venta cruzada durante reclamaciones o averías.",
            }

        if settings.churn_ml_url:
            try:
                client = _get_http_client()
                response = await client.post(
                    f"{settings.churn_ml_url}/predict",
                    headers=inject_trace_headers(),
                    json={
                        "arpu": arpu_eur,
                        "incidents": ftth_incidents_30d,
                        "returned_bills": returned_bills,
                    },
                    timeout=1.2,
                )
                if response.status_code == 200:
                    payload = response.json()
                    if isinstance(payload, dict) and "churn_probability" in payload:
                        span.set_attribute("tool.outcome", "OK_ML_SERVICE")
                        return payload
            except (httpx.HTTPError, ValueError) as exc:
                logger.warning(
                    "Churn ML service unavailable (%s); falling back to deterministic scorer.",
                    type(exc).__name__,
                )

        risk = min(0.95, round(0.18 + ftth_incidents_30d * 0.22 + returned_bills * 0.25, 2))
        offer = (
            "Descuento 25% durante 6 meses + Router WiFi 7"
            if risk >= 0.6
            else "Bono 50 GB móviles 3 meses"
        )
        span.set_attribute("tool.outcome", "OK_HEURISTIC_FALLBACK")
        return {"status": "OK", "churn_probability": risk, "nbo_offer": offer}


# Domain crm-bridge-mcp (Salesforce Agentforce Agent API v1 + REST Fallback)
def _extract_agentforce_reply(payload: Mapping[str, Any]) -> str:
    """Safely extract the assistant reply text from a Salesforce Agent API v1 response."""
    messages = payload.get("messages")
    if not isinstance(messages, list) or not messages:
        return "Caso registrado en Agentforce."
    first_item = messages[0]
    if not isinstance(first_item, Mapping):
        return str(first_item)
    raw_msg = first_item.get("message", "Caso registrado en Agentforce.")
    if isinstance(raw_msg, Mapping):
        return str(raw_msg.get("text", "Caso registrado en Agentforce."))
    return str(raw_msg)


async def _cleanup_agentforce_session(
    client: httpx.AsyncClient,
    session_id: str,
    headers: dict[str, str],
) -> None:
    """Best-effort async session teardown without delaying the MCP response."""
    try:
        await client.delete(
            f"{SALESFORCE_AGENT_API_BASE}/sessions/{session_id}",
            headers=headers,
            timeout=5.0,
        )
    except httpx.HTTPError as cleanup_exc:
        logger.debug(
            "Best-effort Agentforce session cleanup failed (%s).",
            type(cleanup_exc).__name__,
        )


@mcp.tool()
async def escalate_case_to_salesforce(
    subject: Annotated[str, Field(min_length=3, max_length=200, description="Case subject")],
    summary: Annotated[
        str, Field(min_length=5, max_length=2000, description="Redacted case summary")
    ],
    category: Annotated[
        Literal["FTTH_OUTAGE", "BILLING_DISPUTE", "RETENTION_ESCALATION"],
        Field(description="Escalation category"),
    ],
) -> dict[str, str]:
    """Register a regulatory claim or escalation in Salesforce Agent API v1 with REST fallback."""
    identity, parent_ctx = _authorize_request()
    with record_tool_span(tracer, "escalate_case_to_salesforce", parent_context=parent_ctx) as span:
        span.set_attributes(
            {
                "mcp.domain": "crm-bridge",
                "operator.role": identity.role,
                "crm.category": category,
            }
        )
        sanitizer = _get_sanitizer()
        safe_subject = sanitizer.redact_local(subject)
        safe_summary = sanitizer.redact_local(summary)
        claim_key = f"IBF-{uuid.uuid4().hex[:8].upper()}"

        sf_my_domain = settings.sf_my_domain.strip().removeprefix("https://").rstrip("/")
        sf_agent_id = settings.sf_agent_id.strip()
        sf_client_id = settings.sf_client_id.strip().strip('"').strip("'")
        sf_client_secret = settings.sf_client_secret.strip().strip('"').strip("'")

        if not settings.salesforce_configured:
            span.set_attribute("crm.mode", "LOCAL_SANDBOX_SIMULATION")
            return {
                "mode": "LOCAL_SANDBOX_SIMULATION",
                "claim_key": claim_key,
                "customer_ref": identity.verified_customer_id,
            }

        client = _get_http_client()
        try:
            token_resp = await client.post(
                f"https://{sf_my_domain}/services/oauth2/token",
                data={
                    "grant_type": "client_credentials",
                    "client_id": sf_client_id,
                    "client_secret": sf_client_secret,
                },
            )
            if token_resp.status_code >= 400:
                logger.error(
                    "Salesforce OAuth2 token error (%s): %s",
                    token_resp.status_code,
                    token_resp.text[:300],
                )
            token_resp.raise_for_status()
            sf_token = str(token_resp.json()["access_token"])
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            span.set_attribute("crm.mode", "DEGRADED_OFFLINE_CLAIM_KEY")
            return {
                "mode": "DEGRADED_OFFLINE_CLAIM_KEY",
                "claim_key": claim_key,
                "customer_ref": identity.verified_customer_id,
                "warning": (
                    f"Salesforce OAuth2 no disponible ({type(exc).__name__}); "
                    "clave Ley 10/2025 emitida localmente."
                ),
            }

        sf_headers = {
            "Authorization": f"Bearer {sf_token}",
            "Content-Type": "application/json",
        }

        if sf_agent_id:
            session_id: str | None = None
            try:
                session_resp = await client.post(
                    f"{SALESFORCE_AGENT_API_BASE}/agents/{sf_agent_id}/sessions",
                    headers=sf_headers,
                    timeout=_AGENTFORCE_TIMEOUT,
                    json={
                        "externalSessionKey": str(uuid.uuid4()),
                        "instanceConfig": {"endpoint": f"https://{sf_my_domain}"},
                        "bypassUser": True,
                    },
                )
                if session_resp.status_code in (200, 201):
                    session_id = str(session_resp.json()["sessionId"])
                    msg_resp = await client.post(
                        f"{SALESFORCE_AGENT_API_BASE}/sessions/{session_id}/messages",
                        headers=sf_headers,
                        timeout=_AGENTFORCE_TIMEOUT,
                        json={
                            "message": {
                                "sequenceId": 1,
                                "type": "Text",
                                "text": (
                                    f"Crear caso {category} | Clave {claim_key} | "
                                    f"Cliente {identity.verified_customer_id} | "
                                    f"{safe_subject}: {safe_summary}"
                                ),
                            }
                        },
                    )
                    if msg_resp.status_code == 200:
                        reply = _extract_agentforce_reply(msg_resp.json())
                        span.set_attribute("crm.mode", "AGENTFORCE_AGENT_API")
                        logger.info(
                            "Salesforce Agentforce case created | claim_key=%s | session=%s",
                            claim_key,
                            session_id,
                        )
                        return {
                            "mode": "AGENTFORCE_AGENT_API",
                            "claim_key": claim_key,
                            "result": reply,
                        }
                else:
                    logger.warning(
                        "Salesforce Agentforce session init returned HTTP %s: %s",
                        session_resp.status_code,
                        session_resp.text[:200],
                    )
            except (httpx.HTTPError, KeyError, ValueError) as exc:
                logger.warning(
                    "Salesforce Agent API v1 unavailable (%s: %s); "
                    "switching to deterministic REST fallback.",
                    type(exc).__name__,
                    str(exc)[:160],
                )
            finally:
                if session_id is not None:
                    asyncio.create_task(
                        _cleanup_agentforce_session(client, session_id, sf_headers)
                    )

        try:
            rest_resp = await client.post(
                f"https://{sf_my_domain}/services/data/{SALESFORCE_API_VERSION}/sobjects/Case",
                headers=sf_headers,
                json={
                    "Subject": f"[{claim_key}] {safe_subject}"[:255],
                    "Description": f"[{identity.verified_customer_id}] {safe_summary}",
                    "Origin": "Phone",
                    "Priority": "High" if category == "RETENTION_ESCALATION" else "Medium",
                    "Type": category,
                },
            )
            rest_resp.raise_for_status()
            span.set_attribute("crm.mode", "SALESFORCE_REST_FALLBACK")
            return {
                "mode": "SALESFORCE_REST_FALLBACK",
                "claim_key": claim_key,
                "case_id": str(rest_resp.json()["id"]),
            }
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            logger.error("Salesforce REST Case creation failed (%s).", type(exc).__name__)
            span.set_attribute("crm.mode", "DEGRADED_OFFLINE_CLAIM_KEY")
            return {
                "mode": "DEGRADED_OFFLINE_CLAIM_KEY",
                "claim_key": claim_key,
                "customer_ref": identity.verified_customer_id,
            }


def main() -> None:
    """CLI entrypoint for the IberiaFibra MCP HTTP server."""
    mcp.run(
        transport="http",
        host=settings.host,
        port=settings.port,
        stateless_http=True,
    )


if __name__ == "__main__":
    main()
