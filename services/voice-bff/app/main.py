"""FastAPI WebSocket Backend-for-Frontend (BFF) for IberiaFibra Tactical Copilot.

Bridges the TypeScript operator console with two real-time execution planes:
    1. **Shadow Copilot Mode (Default):** Streams redacted operator/subscriber turns
       to the Google ADK 2.15+ orchestrator (``/assist``) to surface silent tactical
       decision cards without speaking to the subscriber.
    2. **Tactical Delegation Mode:** Opens a bidirectional duplex audio stream with
       **Gemini 3.8 Live API** (``gemini-3.8-live``) after emitting the mandatory
       EU AI Act Art. 50 transparency disclosure, supporting instant human *barge-in*
       (<150 ms audio flush) and ``SessionResumptionConfig`` recovery across ``GoAway``
       or transient ``1011`` disconnects.

Security, Compliance & Async Closure:
    - **Three-Tier PII & PCI-DSS v4.0.1 Hygiene:** Pseudonymizes subscriber DNI/NIE once
      per session via Cloud DLP FPE, blocks PAN card digits before any LLM or log sink,
      and applies local regex redaction to telemetry and Pub/Sub payloads.
    - **Fail-Closed Model Armor:** Screens a 4-turn sliding transcript window with
      preventive Base64 expansion prior to ADK or Live API dispatch.
    - **Zero-Trust Identity Propagation:** Mints short-lived RS256 operator JWT assertions
      and propagates W3C ``traceparent`` context across downstream services.
    - **Zero-ACW Closure:** Publishes redacted call transcripts to Cloud Pub/Sub on
      disconnect to trigger Salesforce case logging and +24h FCR verification.
"""

import asyncio
import base64
import binascii
import json
import logging
from collections.abc import AsyncIterator
from typing import Any, Final, Literal, Protocol

import google.cloud.pubsub_v1 as pubsub_v1
import google.genai as genai
import httpx
from copilot_security.auth import OperatorIdentity, OperatorTokenManager, RoleType
from copilot_security.model_armor import ModelArmorGuard
from copilot_security.pii import PIISanitizer
from copilot_security.telemetry import (
    init_grafana_otel,
    record_redacted_llm_span,
    shutdown_telemetry,
)
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.genai import types
from google.oauth2.id_token import fetch_id_token
from opentelemetry import propagate

from app.config import get_settings

logger = logging.getLogger("iberiafibra.voice_bff")

settings = get_settings()

DEFAULT_LIVE_MODEL: Final[str] = "gemini-3.8-live"
DEFAULT_ADK_URL: Final[str] = "http://localhost:8003"
VALID_ROLES: Final[frozenset[str]] = frozenset({"tier1_operator", "supervisor", "service_system"})
VALID_MODES: Final[frozenset[str]] = frozenset({"SHADOW_COPILOT", "TACTICAL_DELEGATION"})
MAX_LIVE_RECONNECTS: Final[int] = 2
LIVE_RECONNECT_BACKOFF_SECONDS: Final[float] = 1.5

TACTICAL_DELEGATION_SYSTEM_PROMPT: Final[str] = (
    "You are the Tactical Delegation voice assistant for IberiaFibra Telecom in Spain. "
    "Speak clearly, empathetically, and concisely in Spanish when addressing the subscriber, "
    "guiding them step-by-step through deterministic checks (such as ONT optical LED "
    "verification) or reading statutory claim details. Never ask for or repeat payment "
    "card numbers (PAN) or CVV codes over voice."
)

ART50_DISCLOSURE_NOTICE: Final[str] = (
    "Aviso Legal (EU AI Act Art. 50): A partir de este momento será atendido por el asistente "
    "de voz con inteligencia artificial de IberiaFibra para realizar esta verificación guiada."
)


class LiveSessionProtocol(Protocol):
    """Structural protocol for Gemini Live API bidirectional async sessions."""

    async def send_realtime_input(self, *, audio: types.Blob) -> None: ...

    async def send_client_content(
        self,
        *,
        turns: types.Content,
        turn_complete: bool = True,
    ) -> None: ...

    def receive(self) -> AsyncIterator[Any]: ...


app = FastAPI(title="IberiaFibra Voice BFF", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.on_event("shutdown")
def _on_shutdown() -> None:
    shutdown_telemetry()


tracer = init_grafana_otel("iberiafibra-voice-bff")

PRIVATE_KEY_PEM: Final[str] = settings.operator_jwt_private_key
PUBLIC_KEY_PEM: Final[str] = settings.operator_jwt_public_key

token_manager = OperatorTokenManager(
    public_key_pem=PUBLIC_KEY_PEM,
    private_key_pem=PRIVATE_KEY_PEM,
)
armor = ModelArmorGuard(
    project_id=settings.google_cloud_project,
    location=settings.model_armor_location,
    template_id=settings.model_armor_template,
    enabled=settings.enable_model_armor,
)
sanitizer = PIISanitizer(
    project_id=settings.google_cloud_project,
    kms_key_name=settings.kms_fpe_key,
    wrapped_key_b64=settings.dlp_wrapped_key_b64,
    enable_remote_dlp=settings.enable_remote_dlp,
)

_pubsub_publisher: pubsub_v1.PublisherClient | None = None


def _get_pubsub_publisher() -> pubsub_v1.PublisherClient:
    """Lazily initialize and reuse a singleton Cloud Pub/Sub publisher client."""
    global _pubsub_publisher
    if _pubsub_publisher is None:
        _pubsub_publisher = pubsub_v1.PublisherClient()
    return _pubsub_publisher


class CallSessionState:
    """In-memory per-call state maintained for the lifetime of an operator WebSocket."""

    def __init__(self, session_id: str, identity: OperatorIdentity, assertion_jwt: str) -> None:
        self.session_id: str = session_id
        self.identity: OperatorIdentity = identity
        self.assertion_jwt: str = assertion_jwt
        self.mode: Literal["SHADOW_COPILOT", "TACTICAL_DELEGATION"] = "SHADOW_COPILOT"
        self.resumption_handle: str | None = None
        self.transcript_window: list[str] = []
        self.art50_disclosed: bool = False
        self.latest_claim_key: str | None = None
        self.latest_call_intent: str = "general_inquiry"
        self.acw_published: bool = False
        self.degraded_audio_notified: bool = False
        self.subscriber_context: dict[str, Any] = {}


def _sync_publish_pubsub(payload_bytes: bytes) -> None:
    """Publish a serialized JSON payload synchronously to the ``call-events`` topic."""
    project_id = settings.google_cloud_project
    if not project_id:
        logger.warning("Skipping Pub/Sub publish: GOOGLE_CLOUD_PROJECT is not configured.")
        return
    publisher = _get_pubsub_publisher()
    topic_path = publisher.topic_path(project_id, "call-events")
    publisher.publish(topic_path, payload_bytes).result(timeout=5.0)


async def _publish_zero_acw_event(state: CallSessionState) -> None:
    """Emit a redacted call-ended event to Cloud Pub/Sub without blocking the event loop."""
    if state.acw_published:
        return
    state.acw_published = True

    if not settings.enable_pubsub:
        return

    redacted_lines = [sanitizer.redact_local(line) for line in state.transcript_window]
    payload = json.dumps(
        {
            "session_id": state.session_id,
            "customer_id": state.identity.verified_customer_id,
            "operator_id": state.identity.operator_id,
            "operator_role": state.identity.role,
            "call_intent": state.latest_call_intent,
            "redacted_transcript": redacted_lines,
            "art50_disclosed": state.art50_disclosed,
            "claim_key": state.latest_claim_key,
        }
    ).encode("utf-8")

    try:
        await asyncio.to_thread(_sync_publish_pubsub, payload)
    except Exception as exc:
        logger.error(
            "Failed to publish Zero-ACW event for session '%s' (%s).",
            state.session_id,
            type(exc).__name__,
        )


async def _query_adk_copilot(state: CallSessionState, text_turn: str) -> dict[str, Any]:
    """Query the Google ADK tactical orchestrator with a 45s read timeout for cold starts."""
    adk_url = settings.adk_orchestrator_url.rstrip("/")
    headers: dict[str, str] = {"Content-Type": "application/json"}
    propagate.inject(headers)

    if settings.use_gcp_iam_tokens:
        iam_token = await asyncio.to_thread(fetch_id_token, GoogleAuthRequest(), adk_url)
        headers["Authorization"] = f"Bearer {iam_token}"

    timeout = httpx.Timeout(connect=5.0, read=65.0, write=5.0, pool=5.0)
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.post(
            f"{adk_url}/assist",
            headers=headers,
            json={
                "session_id": state.session_id,
                "operator_id": state.identity.operator_id,
                "verified_customer_id": state.identity.verified_customer_id,
                "operator_assertion_jwt": state.assertion_jwt,
                "operator_role": state.identity.role,
                "utterance": text_turn,
                "subscriber_context": state.subscriber_context,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {"suggestion": str(data)}


def _normalize_role(raw_role: str) -> RoleType:
    """Validate and narrow the requested operator role against allowed RBAC roles."""
    if raw_role == "supervisor":
        return "supervisor"
    if raw_role == "service_system":
        return "service_system"
    return "tier1_operator"


def _create_genai_client(api_key: str) -> genai.Client:
    """Instantiate Google Gen AI SDK pinned to v1beta for Gemini Live API compatibility."""
    return genai.Client(
        api_key=api_key,
        vertexai=False,
        http_options={"api_version": "v1beta"},
    )


def _build_live_config(resumption_handle: str | None) -> types.LiveConnectConfig:
    """Create a Gemini Live API session configuration compatible with Gemini 3.8 Live."""
    return types.LiveConnectConfig(
        response_modalities=[types.Modality.AUDIO],
        speech_config=types.SpeechConfig(
            language_code="es-ES",
        ),
        output_audio_transcription=types.AudioTranscriptionConfig(),
        session_resumption=types.SessionResumptionConfig(
            handle=resumption_handle,
        ),
        system_instruction=types.Content(
            parts=[types.Part.from_text(text=TACTICAL_DELEGATION_SYSTEM_PROMPT)]
        ),
    )


@app.get("/health")
@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    """Cloud Run readiness and liveness probe."""
    return {
        "status": "ok",
        "live_model": settings.gemini_live_model,
        "adk_url": settings.adk_orchestrator_url,
        "model_armor_enabled": armor.enabled,
        "remote_dlp_enabled": sanitizer.enable_remote_dlp,
    }


@app.websocket("/ws/operator/{session_id}")
async def operator_voice_ws(websocket: WebSocket, session_id: str) -> None:
    """Handle a duplex operator WebSocket session for Shadow Copilot and Tactical Delegation."""
    await websocket.accept()

    raw_dni = websocket.query_params.get("customer_dni", "12345678Z")
    fpe_customer = sanitizer.fpe_pseudonymize(raw_dni)
    role = _normalize_role(websocket.query_params.get("role", "tier1_operator"))
    operator_id = websocket.query_params.get("operator_id", "OP-ES-042")

    identity = OperatorIdentity(
        operator_id=operator_id,
        role=role,
        verified_customer_id=fpe_customer,
        session_id=session_id,
    )
    assertion_jwt = token_manager.mint_assertion(identity)
    state = CallSessionState(
        session_id=session_id,
        identity=identity,
        assertion_jwt=assertion_jwt,
    )

    await websocket.send_json(
        {
            "type": "session_initialized",
            "session_id": session_id,
            "fpe_customer_id": fpe_customer,
            "role": identity.role,
            "jwt_preview": f"{assertion_jwt[:28]}...",
        }
    )

    api_key = settings.gemini_api_key.strip()
    live_model = settings.gemini_live_model
    live_enabled = settings.enable_live_voice
    client = _create_genai_client(api_key) if (api_key and live_enabled) else None

    async def handle_upstream_only() -> None:
        while True:
            raw_msg = await websocket.receive_text()
            event = _parse_client_event(raw_msg)
            if event is None:
                continue
            if event.get("type") == "reconnect_live" and client is not None:
                return
            await _process_operator_event(websocket, state, event, live_session=None)
            if state.mode == "TACTICAL_DELEGATION" and client is not None:
                return

    try:
        if client is None:
            await websocket.send_json(
                {
                    "type": "voice_status",
                    "status": "degraded",
                    "reason": "GEMINI_API_KEY no configurada o ENABLE_LIVE_VOICE=false.",
                }
            )
            await handle_upstream_only()
            return

        reconnect_attempts = 0
        while True:
            if state.mode == "SHADOW_COPILOT" and reconnect_attempts > 0:
                await websocket.send_json(
                    {
                        "type": "voice_status",
                        "status": "CONNECTED",
                        "model": f"{live_model} (standby)",
                    }
                )
                await handle_upstream_only()
                reconnect_attempts = 0
                continue

            config = _build_live_config(state.resumption_handle)
            try:
                async with client.aio.live.connect(model=live_model, config=config) as live_session:
                    reconnect_attempts = 0
                    state.degraded_audio_notified = False
                    await websocket.send_json(
                        {"type": "voice_status", "status": "CONNECTED", "model": live_model}
                    )

                    async def upstream_loop(active_live: LiveSessionProtocol) -> None:
                        while True:
                            raw_msg = await websocket.receive_text()
                            event = _parse_client_event(raw_msg)
                            if event is None:
                                continue
                            if event.get("type") == "reconnect_live":
                                raise ConnectionResetError("Manual Live reconnect requested")
                            await _process_operator_event(
                                websocket,
                                state,
                                event,
                                live_session=active_live,
                            )

                    async def downstream_loop(active_live: LiveSessionProtocol) -> None:
                        async for response in active_live.receive():
                            if response.go_away:
                                await websocket.send_json(
                                    {
                                        "type": "live_go_away",
                                        "time_left": str(response.go_away.time_left),
                                    }
                                )
                            if (
                                response.session_resumption_update
                                and response.session_resumption_update.new_handle
                            ):
                                state.resumption_handle = (
                                    response.session_resumption_update.new_handle
                                )
                            if response.server_content:
                                if getattr(response.server_content, "interrupted", False):
                                    await websocket.send_json({"type": "audio_flush"})
                                if (
                                    state.mode == "TACTICAL_DELEGATION"
                                    and response.server_content.output_transcription
                                    and response.server_content.output_transcription.text
                                ):
                                    resp_text = response.server_content.output_transcription.text
                                    await websocket.send_json(
                                        {
                                            "type": "ai_caption",
                                            "text": resp_text,
                                        }
                                    )
                                if response.server_content.model_turn:
                                    if state.mode != "TACTICAL_DELEGATION":
                                        continue
                                    for part in response.server_content.model_turn.parts:
                                        if part.inline_data and part.inline_data.data:
                                            b64_audio = base64.b64encode(
                                                part.inline_data.data
                                            ).decode("ascii")
                                            await websocket.send_json(
                                                {"type": "audio_out", "pcm24k_b64": b64_audio}
                                            )
                                        elif part.text:
                                            await websocket.send_json(
                                                {"type": "ai_caption", "text": part.text}
                                            )
                        raise ConnectionResetError("Gemini Live downstream iterator ended")

                    upstream_task = asyncio.create_task(upstream_loop(live_session))
                    downstream_task = asyncio.create_task(downstream_loop(live_session))
                    done, pending = await asyncio.wait(
                        {upstream_task, downstream_task},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task in pending:
                        task.cancel()
                    for task in done:
                        exc = task.exception()
                        if exc is not None:
                            raise exc
                    break

            except WebSocketDisconnect:
                raise
            except Exception as exc:
                reconnect_attempts += 1
                err_code = getattr(exc, "code", None)
                err_msg = str(getattr(exc, "message", exc))[:220]
                # Discard potentially stale/rejected resumption handle on 1008 or reconnect failure
                if reconnect_attempts > 1 or err_code == 1008:
                    state.resumption_handle = None
                logger.warning(
                    "Gemini Live stream interrupted on session '%s' (%s | code=%s: %s); "
                    "attempt %d/%d.",
                    session_id,
                    type(exc).__name__,
                    err_code,
                    err_msg,
                    reconnect_attempts,
                    MAX_LIVE_RECONNECTS,
                )
                if reconnect_attempts > MAX_LIVE_RECONNECTS:
                    await websocket.send_json(
                        {
                            "type": "voice_status",
                            "status": "DEGRADED",
                            "detail": f"{type(exc).__name__}: {exc}",
                        }
                    )
                    await websocket.send_json(
                        {
                            "type": "tactical_card",
                            "severity": "WARNING",
                            "title": "Voice Stream Degraded to Text Mode",
                            "body": (
                                f"Live audio channel unavailable ({type(exc).__name__} "
                                f"{err_code or ''}: {err_msg}); continuing in text-assisted "
                                "Shadow Copilot mode with full MCP/ADK tools."
                            ),
                        }
                    )
                    await handle_upstream_only()
                    reconnect_attempts = 0
                    continue

                await websocket.send_json(
                    {
                        "type": "live_reconnecting",
                        "attempt": reconnect_attempts,
                        "max_attempts": MAX_LIVE_RECONNECTS,
                        "has_resumption_handle": state.resumption_handle is not None,
                    }
                )
                await asyncio.sleep(LIVE_RECONNECT_BACKOFF_SECONDS)

    except WebSocketDisconnect:
        logger.info("Operator WebSocket disconnected for session '%s'.", session_id)
    finally:
        await _publish_zero_acw_event(state)


def _parse_client_event(raw_msg: str) -> dict[str, Any] | None:
    """Safely parse a JSON client frame into a dictionary."""
    try:
        parsed = json.loads(raw_msg)
    except json.JSONDecodeError:
        logger.warning("Ignored malformed JSON frame from operator console.")
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


async def _process_operator_event(
    websocket: WebSocket,
    state: CallSessionState,
    event: dict[str, Any],
    live_session: LiveSessionProtocol | None,
) -> None:
    """Route a single operator console event through security checks and ADK/Live handlers."""
    evt_type = str(event.get("type", ""))

    if evt_type == "set_mode":
        requested_mode = str(event.get("mode", ""))
        if requested_mode not in VALID_MODES:
            return
        state.mode = (
            "TACTICAL_DELEGATION" if requested_mode == "TACTICAL_DELEGATION" else "SHADOW_COPILOT"
        )
        if state.mode == "TACTICAL_DELEGATION" and not state.art50_disclosed:
            state.art50_disclosed = True
            await websocket.send_json(
                {
                    "type": "legal_disclosure_required",
                    "text": ART50_DISCLOSURE_NOTICE,
                }
            )
        await websocket.send_json({"type": "mode_changed", "mode": state.mode})

    elif evt_type == "operator_barge_in":
        state.mode = "SHADOW_COPILOT"
        await websocket.send_json({"type": "audio_flush"})
        await websocket.send_json({"type": "mode_changed", "mode": "SHADOW_COPILOT"})

    elif evt_type == "audio_chunk" and state.mode == "TACTICAL_DELEGATION":
        if live_session is None:
            if not state.degraded_audio_notified:
                state.degraded_audio_notified = True
                await websocket.send_json(
                    {
                        "type": "tactical_card",
                        "severity": "WARNING",
                        "title": "Audio no enviado (Canal Live desconectado)",
                        "body": (
                            "El canal de voz Gemini Live está en modo degradado. Pulsa "
                            "'Reconectar' o escribe el turno en el cuadro de texto."
                        ),
                    }
                )
            return
        encoded_pcm = str(event.get("pcm_b64", ""))
        if not encoded_pcm:
            return
        try:
            raw_pcm = base64.b64decode(encoded_pcm, validate=True)
        except (ValueError, binascii.Error):
            logger.warning("Dropped invalid base64 audio chunk on session '%s'.", state.session_id)
            return
        await live_session.send_realtime_input(
            audio=types.Blob(data=raw_pcm, mime_type="audio/pcm;rate=16000")
        )

    elif evt_type == "set_subscriber_context":
        raw_ctx = event.get("context")
        if isinstance(raw_ctx, dict):
            state.subscriber_context = raw_ctx
        return

    elif evt_type == "transcript_turn":
        speaker = str(event.get("speaker", "customer"))
        text_turn = str(event.get("text", "")).strip()
        if not text_turn:
            return

        # Level-3 PCI-DSS v4.0.1 gate: block PAN card sequences before any logging or model call.
        if sanitizer.contains_payment_card(text_turn):
            await websocket.send_json(
                {
                    "type": "tactical_card",
                    "severity": "CRITICAL",
                    "title": "PCI-DSS v4.0.1 Card Block",
                    "body": (
                        "Payment card number pattern detected and blocked before model ingestion. "
                        "Dispatch an out-of-band tokenized payment link instead."
                    ),
                }
            )
            return

        candidate_turn = f"{speaker}: {text_turn}"
        candidate_window = [*state.transcript_window[-3:], candidate_turn]

        with tracer.start_as_current_span("bff.transcript_turn") as span:
            span.set_attributes(
                {
                    "copilot.mode": state.mode,
                    "copilot.speaker": speaker,
                }
            )
            guard = await armor.ascreen_text("\n".join(candidate_window))
            if not guard.allowed:
                span.set_attribute("copilot.guardrail_blocked", guard.reason)
                await websocket.send_json(
                    {
                        "type": "guardrail_blocked",
                        "reason": guard.reason,
                        "redacted_input": sanitizer.redact_local(text_turn),
                    }
                )
                return

            state.transcript_window.append(candidate_turn)
            lowered = text_turn.lower()
            if any(k in lowered for k in ("abono", "factura", "devol", "cobro", "euro")):
                state.latest_call_intent = "billing_dispute"
            elif any(k in lowered for k in ("portab", "baja", "operador", "permanencia")):
                state.latest_call_intent = "portability_retention"
            elif any(k in lowered for k in ("fibra", "los", "ont", "corte", "router", "internet")):
                state.latest_call_intent = "ftth_outage"

            if state.mode == "TACTICAL_DELEGATION" and live_session is not None:
                await live_session.send_client_content(
                    turns=types.Content(role="user", parts=[types.Part.from_text(text=text_turn)]),
                    turn_complete=True,
                )
            else:
                await _dispatch_shadow_copilot_turn(websocket, state, text_turn)


async def _dispatch_shadow_copilot_turn(
    websocket: WebSocket,
    state: CallSessionState,
    text_turn: str,
) -> None:
    """Invoke ADK orchestrator in Shadow Copilot mode and emit an enriched tactical card."""
    severity: Literal["INFO", "WARNING", "CRITICAL"] = "INFO"
    title = "Tarjeta Táctica Co-piloto (ADK + A2A + MCP)"
    claim_key: str | None = None
    requires_supervisor = False

    try:
        adk_result = await _query_adk_copilot(state, text_turn)
        suggestion = str(adk_result.get("suggestion", "")).strip() or (
            "No se requiere acción táctica adicional."
        )
        raw_severity = str(adk_result.get("severity", "INFO"))
        if raw_severity in ("INFO", "WARNING", "CRITICAL"):
            severity = raw_severity  # type: ignore[assignment]
        requires_supervisor = bool(adk_result.get("requires_supervisor", False))
        raw_claim = adk_result.get("claim_key")
        if raw_claim:
            claim_key = str(raw_claim)
            state.latest_claim_key = claim_key
        if requires_supervisor:
            title = "Aprobación HITL de Supervisor Requerida (>15,00 EUR)"
            severity = "WARNING"
    except httpx.HTTPStatusError as exc:
        severity = "WARNING"
        suggestion = (
            f"Modo respaldo local activo (orquestador HTTP {exc.response.status_code}). "
            "Verifique el estado del abonado y respete los plazos de la Ley 10/2025."
        )
    except Exception as exc:
        severity = "WARNING"
        suggestion = (
            f"Modo respaldo local activo (orquestador no disponible: {type(exc).__name__}). "
            "Verifique el estado del abonado y respete los plazos de la Ley 10/2025."
        )

    record_redacted_llm_span(tracer, state.session_id, "adk-copilot", text_turn, suggestion)

    card_payload: dict[str, Any] = {
        "type": "tactical_card",
        "severity": severity,
        "title": title,
        "body": suggestion,
        "requires_supervisor": requires_supervisor,
    }
    if claim_key:
        card_payload["claim_key"] = claim_key

    await websocket.send_json(card_payload)
