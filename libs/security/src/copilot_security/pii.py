"""Three-tier Personally Identifiable Information (PII) sanitization utilities.

Implements IberiaFibra's defense-in-depth PII protection strategy:
    * Tier 1: Deterministic local regex redaction prior to structured logging,
      OpenTelemetry span emission, or MLflow trace capture.
    * Tier 2: Deterministic Format-Preserving Encryption (FFX-FPE) via Google Cloud
      DLP and KMS-wrapped keys for cross-system CRM/MCP lookups without exposing raw IDs.
    * Tier 3: PCI-DSS v4.0.1 Primary Account Number (PAN) detection to block payment
      card data from entering voice streams, LLM prompts, or transcripts.
"""

import base64
import binascii
import hashlib
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass
from enum import StrEnum
from typing import ClassVar, Final

from google.api_core.exceptions import GoogleAPIError
from google.cloud import dlp_v2

__all__ = [
    "DLPTransformationError",
    "PIIPatterns",
    "PIISanitizer",
    "RedactionToken",
]

DEFAULT_DLP_LOCATION: Final[str] = "europe-west1"
DEFAULT_CACHE_MAXSIZE: Final[int] = 512
_LOCAL_FPE_DOMAIN_TAG: Final[bytes] = b"iberiafibra-local-fpe-v1"


class DLPTransformationError(RuntimeError):
    """Raised when Google Cloud DLP fails to pseudonymize a sensitive identifier."""


class RedactionToken(StrEnum):
    """Standardized replacement tokens for Tier-1 local PII redaction."""

    PCI_PAN = "[PCI_PAN_REDACTED]"
    IBAN = "[IBAN_REDACTED]"
    DNI_NIE = "[DNI_REDACTED]"
    PHONE = "[PHONE_REDACTED]"


@dataclass(frozen=True, slots=True)
class PIIPatterns:
    """Compiled regular expressions for Spanish PII and PCI-DSS card detection."""

    DNI_NIE: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:[XYZ]\d{7}|\d{8})[ -]?[A-HJ-NP-TV-Z]\b",
        re.IGNORECASE,
    )
    IBAN_ES: ClassVar[re.Pattern[str]] = re.compile(
        r"\bES\d{2}(?:[ -]?\d){20}\b",
        re.IGNORECASE,
    )
    PAN_CARD: ClassVar[re.Pattern[str]] = re.compile(
        r"\b\d(?:[ -]?\d){12,18}\b",
    )
    PHONE_ES: ClassVar[re.Pattern[str]] = re.compile(
        r"\b(?:\+34[ -]?|0034[ -]?)?[6789](?:[ -]?\d){8}\b",
    )


class PIISanitizer:
    """Three-tier PII sanitizer combining local regex redaction and Cloud DLP FPE.

    Attributes:
        parent: Fully qualified Google Cloud DLP parent resource path.
        kms_key_name: Cloud KMS CryptoKey resource name wrapping the FPE key.
        enable_remote_dlp: Whether remote Cloud DLP FPE calls are enabled.
    """

    def __init__(
        self,
        project_id: str,
        kms_key_name: str,
        wrapped_key_b64: str,
        location: str = DEFAULT_DLP_LOCATION,
        enable_remote_dlp: bool = True,
        *,
        cache_maxsize: int = DEFAULT_CACHE_MAXSIZE,
        dlp_client: dlp_v2.DlpServiceClient | None = None,
    ) -> None:
        """Initialize the sanitizer and validate cryptographic configuration.

        Args:
            project_id: Google Cloud project identifier hosting the DLP service.
            kms_key_name: Full resource name of the Cloud KMS key used to unwrap the FPE key.
            wrapped_key_b64: Base64-encoded AES key wrapped with the specified KMS key.
            location: Google Cloud region for DLP processing (defaults to ``europe-west1``).
            enable_remote_dlp: Enables Cloud DLP FPE calls when True; uses a deterministic
                non-reversible local pseudonymizer when False (local MVP/sandbox mode).
            cache_maxsize: Maximum number of pseudonymized identifiers cached in memory.
            dlp_client: Optional pre-configured ``DlpServiceClient`` for dependency injection.

        Raises:
            ValueError: If ``cache_maxsize`` is invalid, ``wrapped_key_b64`` is malformed,
                or required GCP/KMS parameters are missing when ``enable_remote_dlp`` is True.
        """
        if cache_maxsize < 1:
            raise ValueError("cache_maxsize must be at least 1.")

        self.parent: Final[str] = f"projects/{project_id}/locations/{location}"
        self.kms_key_name: Final[str] = kms_key_name
        self.enable_remote_dlp: Final[bool] = enable_remote_dlp
        self._wrapped_key: Final[bytes] = self._decode_wrapped_key(wrapped_key_b64)
        self._cache_maxsize: Final[int] = cache_maxsize
        self._fpe_cache: OrderedDict[str, str] = OrderedDict()
        self._cache_lock: Final[threading.Lock] = threading.Lock()

        if self.enable_remote_dlp:
            if not project_id.strip():
                raise ValueError("project_id is required when enable_remote_dlp is True.")
            if not self.kms_key_name.strip():
                raise ValueError("kms_key_name is required when enable_remote_dlp is True.")
            if not self._wrapped_key:
                raise ValueError("wrapped_key_b64 is required when enable_remote_dlp is True.")
            self._dlp: dlp_v2.DlpServiceClient | None = (
                dlp_client if dlp_client is not None else dlp_v2.DlpServiceClient()
            )
        else:
            self._dlp = None

    @staticmethod
    def _decode_wrapped_key(wrapped_key_b64: str) -> bytes:
        """Decode a base64-encoded KMS wrapped key with strict validation."""
        if not wrapped_key_b64:
            return b""
        try:
            return base64.b64decode(wrapped_key_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Invalid base64 encoding for wrapped_key_b64.") from exc

    @staticmethod
    def redact_local(text: str) -> str:
        """Apply Tier-1 redaction to strip PII/PCI data before logging or tracing.

        Patterns are applied in specificity order (IBAN and Spanish phone numbers
        before generic 13-19 digit PAN sequences) to prevent partial redaction collisions.

        Args:
            text: Raw utterance, prompt, or log message.

        Returns:
            Sanitized string with sensitive sequences replaced by standardized tokens.
        """
        if not text:
            return text

        cleaned = PIIPatterns.IBAN_ES.sub(RedactionToken.IBAN, text)
        cleaned = PIIPatterns.PHONE_ES.sub(RedactionToken.PHONE, cleaned)
        cleaned = PIIPatterns.PAN_CARD.sub(RedactionToken.PCI_PAN, cleaned)
        cleaned = PIIPatterns.DNI_NIE.sub(RedactionToken.DNI_NIE, cleaned)
        return cleaned

    @staticmethod
    def is_valid_luhn(card_number: str) -> bool:
        """Validate a digit sequence against the ISO/IEC 7812-1 Luhn checksum.

        Args:
            card_number: Candidate card number string (spaces and hyphens ignored).

        Returns:
            True if the sequence contains 13 to 19 digits and satisfies the Luhn check.
        """
        digits = [int(ch) for ch in card_number if ch.isdigit()]
        if not 13 <= len(digits) <= 19:
            return False

        checksum = 0
        for idx, digit in enumerate(reversed(digits)):
            if idx % 2 == 1:
                doubled = digit * 2
                checksum += doubled - 9 if doubled > 9 else doubled
            else:
                checksum += digit
        return checksum % 10 == 0

    @classmethod
    def contains_payment_card(cls, text: str, *, strict_luhn: bool = False) -> bool:
        """Check for PCI-DSS v4.0.1 Primary Account Numbers (PAN) in text.

        Spanish IBAN sequences are excluded prior to scanning so spaced IBANs
        do not trigger false-positive payment card blocks.

        Args:
            text: Input text or transcript turn to inspect.
            strict_luhn: When True, requires candidate sequences to pass Luhn checksum
                validation to suppress non-card numeric false positives.

        Returns:
            True if a payment card sequence is detected, False otherwise.
        """
        if not text:
            return False

        without_iban = PIIPatterns.IBAN_ES.sub("", text)
        matches = PIIPatterns.PAN_CARD.findall(without_iban)
        if not matches:
            return False
        if not strict_luhn:
            return True
        return any(cls.is_valid_luhn(candidate) for candidate in matches)

    @property
    def cache_size(self) -> int:
        """Return the current number of entries stored in the FPE session cache."""
        with self._cache_lock:
            return len(self._fpe_cache)

    def clear_cache(self) -> None:
        """Purge all cached FPE tokens from memory."""
        with self._cache_lock:
            self._fpe_cache.clear()

    def fpe_pseudonymize(self, value: str) -> str:
        """Apply Tier-2 deterministic FPE pseudonymization for CRM and MCP lookups.

        Results are cached in an instance-scoped, thread-safe bounded LRU cache to
        minimize Cloud DLP API latency and per-request billing overhead.

        Args:
            value: Raw customer identifier (e.g., DNI, NIE, or IBAN).

        Returns:
            Format-preserving alphanumeric pseudonym safe for downstream tool calls.

        Raises:
            ValueError: If ``value`` is empty after normalization.
            DLPTransformationError: If the remote Cloud DLP API request fails.
        """
        normalized = re.sub(r"[\s-]+", "", value.strip().upper())
        if not normalized:
            raise ValueError("Cannot pseudonymize an empty identifier.")

        with self._cache_lock:
            cached = self._fpe_cache.get(normalized)
            if cached is not None:
                self._fpe_cache.move_to_end(normalized)
                return cached

        pseudonym = self._compute_pseudonym(normalized)

        with self._cache_lock:
            self._fpe_cache[normalized] = pseudonym
            self._fpe_cache.move_to_end(normalized)
            while len(self._fpe_cache) > self._cache_maxsize:
                self._fpe_cache.popitem(last=False)

        return pseudonym

    def _compute_pseudonym(self, normalized: str) -> str:
        """Generate a pseudonym via Cloud DLP FFX-FPE or local deterministic hashing."""
        if not self.enable_remote_dlp or self._dlp is None:
            digest = (
                hashlib.sha256(_LOCAL_FPE_DOMAIN_TAG + normalized.encode("utf-8"))
                .hexdigest()[:8]
                .upper()
            )
            return f"FPE{digest}"

        request = dlp_v2.DeidentifyContentRequest(
            parent=self.parent,
            item=dlp_v2.ContentItem(value=normalized),
            deidentify_config=dlp_v2.DeidentifyConfig(
                info_type_transformations=dlp_v2.InfoTypeTransformations(
                    transformations=[
                        dlp_v2.InfoTypeTransformations.InfoTypeTransformation(
                            primitive_transformation=dlp_v2.PrimitiveTransformation(
                                crypto_replace_ffx_fpe_config=dlp_v2.CryptoReplaceFfxFpeConfig(
                                    crypto_key=dlp_v2.CryptoKey(
                                        kms_wrapped=dlp_v2.KmsWrappedCryptoKey(
                                            wrapped_key=self._wrapped_key,
                                            crypto_key_name=self.kms_key_name,
                                        )
                                    ),
                                    common_alphabet=(
                                        dlp_v2.CryptoReplaceFfxFpeConfig.FfxCommonNativeAlphabet.ALPHA_NUMERIC
                                    ),
                                )
                            )
                        )
                    ]
                )
            ),
        )
        try:
            response = self._dlp.deidentify_content(request=request)
        except GoogleAPIError as exc:
            raise DLPTransformationError("Cloud DLP FPE pseudonymization request failed.") from exc

        return str(response.item.value)
