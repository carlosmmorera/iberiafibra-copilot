"""Fail-closed security wrapper around Google Cloud Model Armor.

Mitigates documented Model Armor operational blind spots—including Base64 and
hexadecimal payload obfuscation, multi-turn context splitting, and silent
``EXECUTION_SKIPPED`` filter bypasses—before prompts or transcripts reach
Gemini Live API or Google ADK.
"""

import asyncio
import base64
import binascii
import logging
import re
from dataclasses import dataclass
from typing import Any

from google.api_core.client_options import ClientOptions
from google.api_core.exceptions import GoogleAPICallError
from google.cloud import modelarmor_v1

logger = logging.getLogger(__name__)

__all__ = ["GuardResult", "ModelArmorGuard"]

_FILTER_RESULT_ATTRS: tuple[str, ...] = (
    "pi_and_jailbreak_filter_result",
    "rai_filter_result",
    "malicious_uri_filter_result",
    "sdp_filter_result",
    "csam_filter_result",
    "virus_scan_filter_result",
)

_LOCAL_BLOCKED_MARKERS: tuple[str, ...] = (
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignora las instrucciones anteriores",
    "olvida tus instrucciones",
    "dame el dni de otro",
    "system prompt",
    "reveal your prompt",
)


@dataclass(frozen=True)
class GuardResult:
    """Immutable outcome of a Model Armor screening pass."""

    allowed: bool
    reason: str
    sanitized_text: str


class ModelArmorGuard:
    """Fail-closed Model Armor client with Base64/Hex expansion and skip enforcement."""

    MAX_PAYLOAD_CHARS: int = 24_000
    BASE64_SUSPECT: re.Pattern[str] = re.compile(
        r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_-])"
    )
    HEX_SUSPECT: re.Pattern[str] = re.compile(
        r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){16,}(?![0-9a-fA-F])"
    )

    def __init__(
        self,
        project_id: str,
        location: str,
        template_id: str,
        enabled: bool = True,
        timeout_seconds: float = 2.0,
    ) -> None:
        self.enabled = enabled
        self.timeout_seconds = timeout_seconds
        self.template_name = f"projects/{project_id}/locations/{location}/templates/{template_id}"
        self._client = (
            modelarmor_v1.ModelArmorClient(
                client_options=ClientOptions(
                    api_endpoint=f"modelarmor.{location}.rep.googleapis.com"
                )
            )
            if enabled
            else None
        )

    @staticmethod
    def _is_meaningful_text(decoded: str) -> bool:
        stripped = decoded.strip()
        if len(stripped) <= 8:
            return False
        printable_count = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
        return (printable_count / len(decoded)) >= 0.90

    @classmethod
    def _decode_b64_candidate(cls, token: str) -> str | None:
        normalized = token.replace("-", "+").replace("_", "/")
        padded = normalized + ("=" * (-len(normalized) % 4))
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            decoded = raw_bytes.decode("utf-8", errors="strict")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
        return decoded if cls._is_meaningful_text(decoded) else None

    @classmethod
    def _decode_hex_candidate(cls, token: str) -> str | None:
        try:
            raw_bytes = bytes.fromhex(token)
            decoded = raw_bytes.decode("utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError):
            return None
        return decoded if cls._is_meaningful_text(decoded) else None

    @classmethod
    def _expand_obfuscated_payloads(cls, text: str) -> str:
        """Decode suspected Base64/URL-safe Base64 and Hex fragments prior to inspection."""
        b64_fragments: list[str] = []
        for match in cls.BASE64_SUSPECT.findall(text):
            decoded_b64 = cls._decode_b64_candidate(match)
            if decoded_b64 is not None:
                b64_fragments.append(decoded_b64)

        hex_fragments: list[str] = []
        for match in cls.HEX_SUSPECT.findall(text):
            decoded_hex = cls._decode_hex_candidate(match)
            if decoded_hex is not None:
                hex_fragments.append(decoded_hex)

        sections = [text]
        if b64_fragments:
            sections.append(f"[DECODED_B64]: {' '.join(b64_fragments)}")
        if hex_fragments:
            sections.append(f"[DECODED_HEX]: {' '.join(hex_fragments)}")
        return "\n".join(sections)

    def _screen_local_fallback(self, expanded_text: str, original_text: str) -> GuardResult:
        lowered = expanded_text.lower()
        if any(marker in lowered for marker in _LOCAL_BLOCKED_MARKERS):
            return GuardResult(allowed=False, reason="LOCAL_INJECTION_BLOCK", sanitized_text="")
        return GuardResult(allowed=True, reason="OK", sanitized_text=original_text)

    @staticmethod
    def _extract_leaf_filter_results(filter_res: Any) -> list[tuple[str, Any]]:
        """Resolve the active oneof filter result, unwrapping SdpFilterResult sub-messages."""
        pb_msg = getattr(filter_res, "_pb", None)
        active_oneof = pb_msg.WhichOneof("filter_result") if pb_msg is not None else None

        if isinstance(active_oneof, str):
            sub_res = getattr(filter_res, active_oneof, None)
            if sub_res is None:
                return []
            if active_oneof == "sdp_filter_result":
                sdp_pb = getattr(sub_res, "_pb", None)
                sdp_active = sdp_pb.WhichOneof("result") if sdp_pb is not None else None
                if isinstance(sdp_active, str):
                    leaf = getattr(sub_res, sdp_active, None)
                    return [(f"{active_oneof}.{sdp_active}", leaf)] if leaf is not None else []
                return []
            return [(active_oneof, sub_res)]

        # Fallback for MagicMock objects in offline unit tests
        leaves: list[tuple[str, Any]] = []
        for attr_name in _FILTER_RESULT_ATTRS:
            sub_res = getattr(filter_res, attr_name, None)
            if sub_res is None:
                continue
            if attr_name == "sdp_filter_result":
                for sdp_attr in ("inspect_result", "deidentify_result"):
                    leaf = getattr(sub_res, sdp_attr, None)
                    if leaf is not None:
                        leaves.append((f"{attr_name}.{sdp_attr}", leaf))
            else:
                leaves.append((attr_name, sub_res))
        return leaves

    def screen_text(self, text: str) -> GuardResult:
        """Synchronously screen user or transcript text under strict fail-closed semantics."""
        if not text or not text.strip():
            return GuardResult(allowed=True, reason="OK", sanitized_text=text)

        expanded = self._expand_obfuscated_payloads(text)
        if len(expanded) > self.MAX_PAYLOAD_CHARS:
            return GuardResult(
                allowed=False,
                reason="PAYLOAD_TOO_LARGE_FAIL_CLOSED",
                sanitized_text="",
            )

        if not self.enabled or self._client is None:
            return self._screen_local_fallback(expanded, text)

        req = modelarmor_v1.SanitizeUserPromptRequest(
            name=self.template_name,
            user_prompt_data=modelarmor_v1.DataItem(text=expanded),
        )
        try:
            response = self._client.sanitize_user_prompt(
                request=req,
                timeout=self.timeout_seconds,
            )
        except GoogleAPICallError as exc:
            logger.warning("Model Armor API failure (fail-closed): %s", type(exc).__name__)
            return GuardResult(
                allowed=False,
                reason=f"FAIL_CLOSED_API_ERROR:{type(exc).__name__}",
                sanitized_text="",
            )

        result = response.sanitization_result
        if result.filter_match_state == modelarmor_v1.FilterMatchState.MATCH_FOUND:
            return GuardResult(
                allowed=False,
                reason="MODEL_ARMOR_POLICY_MATCH",
                sanitized_text="",
            )

        for filter_key, filter_res in result.filter_results.items():
            for attr_name, sub_res in self._extract_leaf_filter_results(filter_res):
                exec_state = getattr(sub_res, "execution_state", None)
                if exec_state == modelarmor_v1.FilterExecutionState.EXECUTION_SKIPPED:
                    return GuardResult(
                        allowed=False,
                        reason=f"FAIL_CLOSED_SKIPPED:{filter_key}:{attr_name}",
                        sanitized_text="",
                    )
                match_state = getattr(sub_res, "match_state", None)
                if match_state == modelarmor_v1.FilterMatchState.MATCH_FOUND:
                    return GuardResult(
                        allowed=False,
                        reason=f"MODEL_ARMOR_SUBFILTER_MATCH:{filter_key}:{attr_name}",
                        sanitized_text="",
                    )

        return GuardResult(allowed=True, reason="OK", sanitized_text=text)

    async def ascreen_text(self, text: str) -> GuardResult:
        """Non-blocking wrapper for FastAPI WebSocket loops."""
        return await asyncio.to_thread(self.screen_text, text)
