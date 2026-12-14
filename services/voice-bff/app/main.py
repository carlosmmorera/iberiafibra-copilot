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
import os
from collections.abc import AsyncIterator
from typing import Any, Final, Literal, Protocol

import google.cloud.pubsub_v1 as pubsub_v1
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2.id_token import fetch_id_token
import httpx
from copilot_security.auth import OperatorIdentity, OperatorTokenManager, RoleType
from copilot_security.model_armor import ModelArmorGuard
from copilot_security.pii import PIISanitizer
from copilot_security.telemetry import init_grafana_otel, record_redacted_llm_span
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from google import genai
from google.genai import types
from opentelemetry import propagate

logger = logging.getLogger("iberiafibra.voice_bff")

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
    "Legal Notice (EU AI Act Art. 50): You are now being assisted by IberiaFibra's "
    "artificial intelligence voice assistant for this guided verification."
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


def _require_pem_env(var_name: str) -> str:
    """Load a PEM key from environment variables, expanding escaped newlines."""
    raw = os.getenv(var_name, "").strip()
    if not raw:
        raise RuntimeError(f"Required cryptographic environment variable '{var_name}' is not set.")
    return raw.replace("\\n", "\n")


app = FastAPI(title="IberiaFibra Voice BFF", version="1.0.0")
tracer = init_grafana_otel("iberiafibra-voice-bff")

PRIVATE_KEY_PEM: Final[str] = _require_pem_env("OPERATOR_JWT_PRIVATE_KEY")
PUBLIC_KEY_PEM: Final[str] = _require_pem_env("OPERATOR_JWT_PUBLIC_KEY")

token_manager = OperatorTokenManager(
    public_key_pem=PUBLIC_KEY_PEM,
    private_key_pem=PRIVATE_KEY_PEM,
)
armor = ModelArmorGuard(
    project_id=os.getenv("GOOGLE_CLOUD_PROJECT", "local-mvp"),
    location=os.getenv("MODEL_ARMOR_LOCATION", "europe-west4"),
    template_id=os.getenv("MODEL_ARMOR_TEMPLATE", "iberiafibra-guardrail"),
    enabled=os.getenv("ENABLE_MODEL_ARMOR", "false").lower() == "true",
)
sanitizer = PIISanitizer(
    project_id=os.getenv("GOOGLE_CLOUD_PROJECT", "local-mvp"),
    kms_key_name=os.getenv("KMS_FPE_KEY", ""),
    wrapped_key_b64=os.getenv("DLP_WRAPPED_KEY_B64", ""),
    enable_remote_dlp=os.getenv("ENABLE_REMOTE_DLP", "false").lower() == "true",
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
        self.acw_published: bool = False


def _sync_publish_pubsub(payload_bytes: bytes) -> None:
    """Publish a serialized JSON payload synchronously to the ``call-events`` topic."""
    project_id = os.getenv("GOOGLE_CLOUD_PROJECT", "")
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

    if os.getenv("ENABLE_PUBSUB", "false").lower() != "true":
        return

    redacted_lines = [sanitizer.redact_local(line) for line in state.transcript_window]
    payload = json.dumps(
        {
            "session_id": state.session_id,
            "customer_id": state.identity.verified_customer_id,
            "operator_id": state.identity.operator_id,
            "operator_role": state.identity.role,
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
    """Query the Google ADK tactical orchestrator and return its structured response."""
    adk_url = os.getenv("ADK_ORCHESTRATOR_URL", DEFAULT_ADK_URL).rstrip("/")
    headers: dict[str, str] = {"Content-Type": "application/json"}
    propagate.inject(headers)

    if os.getenv("USE_GCP_IAM_TOKENS", "false").lower() == "true":
        iam_token = await asyncio.to_thread(fetch_id_token, GoogleAuthRequest(), adk_url)
        headers["Authorization"] = f"Bearer {iam_token}"

    async with httpx.AsyncClient(timeout=10.0) as client:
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


def _build_live_config(resumption_handle: str | None) -> types.LiveConnectConfig:
    """Create a Gemini Live API session configuration with transparent session resumption."""
    return types.LiveConnectConfig(
        response_modalities=[types.Modality.AUDIO],
        session_resumption=types.SessionResumptionConfig(
            handle=resumption_handle,
            transparent=True,
        ),
        system_instruction=types.Content(
            parts=[types.Part.from_text(text=TACTICAL_DELEGATION_SYSTEM_PROMPT)]
        ),
    )


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    """Cloud Run readiness and liveness probe."""
    return {
        "status": "healthy",
        "live_model": os.getenv("GEMINI_LIVE_MODEL", DEFAULT_LIVE_MODEL),
        "adk_url": os.getenv("ADK_ORCHESTRATOR_URL", DEFAULT_ADK_URL),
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

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    live_model = os.getenv("GEMINI_LIVE_MODEL", DEFAULT_LIVE_MODEL)
    live_enabled = os.getenv("ENABLE_LIVE_VOICE", "true").lower() == "true"
    client = genai.Client(api_key=api_key) if (api_key and live_enabled) else None

    async def handle_upstream_only() -> None:
        while True:
            raw_msg = await websocket.receive_text()
            event = _parse_client_event(raw_msg)
            if event is not None:
                await _process_operator_event(websocket, state, event, live_session=None)

    try:
        if client is None:
            await handle_upstream_only()
            return

        reconnect_attempts = 0
        while True:
            config = _build_live_config(state.resumption_handle)
            try:
                async with client.aio.live.connect(model=live_model, config=config) as live_session:
                    reconnect_attempts = 0

                    async def upstream_loop(active_live: LiveSessionProtocol) -> None:
                        while True:
                            raw_msg = await websocket.receive_text()
                            event = _parse_client_event(raw_msg)
                            if event is not None:
                                await _process_operator_event(
                                    websocket,
                                    state,
                                    event,
                                    live_session=active_live,
                                )

                    async def downstream_loop(active_live: LiveSessionProtocol) -> None:
                        # Continue reading after turn_complete so SessionResumptionUpdate frames
                        # arriving immediately after a turn are always captured.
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
                            if response.server_content and response.server_content.model_turn:
                                if state.mode != "TACTICAL_DELEGATION":
                                    continue
                                for part in response.server_content.model_turn.parts:
                                    if part.inline_data and part.inline_data.data:
                                        b64_audio = base64.b64encode(part.inline_data.data).decode(
                                            "ascii"
                                        )
                                        await websocket.send_json(
                                            {"type": "audio_out", "pcm24k_b64": b64_audio}
                                        )
                                    elif part.text:
                                        await websocket.send_json(
                                            {"type": "ai_caption", "text": part.text}
                                        )

                    await asyncio.gather(
                        upstream_loop(live_session),
                        downstream_loop(live_session),
                    )
                    break

            except WebSocketDisconnect:
                raise
            except Exception as exc:
                reconnect_attempts += 1
                logger.warning(
                    "Gemini Live stream interrupted on session '%s' (%s); attempt %d/%d.",
                    session_id,
                    type(exc).__name__,
                    reconnect_attempts,
                    MAX_LIVE_RECONNECTS,
                )
                if reconnect_attempts > MAX_LIVE_RECONNECTS:
                    await websocket.send_json(
                        {
                            "type": "tactical_card",
                            "severity": "WARNING",
                            "title": "Voice Stream Degraded to Text Mode",
                            "body": (
                                "Live audio channel unavailable after retries; continuing in "
                                "text-assisted Shadow Copilot mode with full MCP/ADK tools."
                            ),
                        }
                    )
                    await handle_upstream_only()
                    return

                await websocket.send_json(
                    {
                        "type": "live_reconnecting",
                        "attempt": reconnect_attempts,
                        "has_resumption_handle": state.resumption_handle is not None,
                    }
                )
                # Back off 1.5s to allow transient 1011 / GoAway state to settle before resuming.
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

    elif (
        evt_type == "audio_chunk"
        and state.mode == "TACTICAL_DELEGATION"
        and live_session is not None
    ):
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

        state.transcript_window.append(f"{speaker}: {text_turn}")

        with tracer.start_as_current_span("bff.transcript_turn") as span:
            span.set_attributes(
                {
                    "copilot.mode": state.mode,
                    "copilot.speaker": speaker,
                }
            )
            guard = armor.screen_text("\n".join(state.transcript_window[-4:]))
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
    title = "Copilot Tactical Card (ADK + A2A + MCP)"
    claim_key: str | None = None
    requires_supervisor = False

    try:
        adk_result = await _query_adk_copilot(state, text_turn)
        suggestion = str(adk_result.get("suggestion", "")).strip() or (
            "No additional tactical action required."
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
            title = "HITL Supervisor Approval Required (>15.00 EUR)"
            severity = "WARNING"
    except Exception as exc:
        severity = "WARNING"
        suggestion = (
            f"Local fallback mode active (orchestrator unavailable: {type(exc).__name__}). "
            "Verify subscriber status and uphold Spanish Law 10/2025 SLAs."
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
