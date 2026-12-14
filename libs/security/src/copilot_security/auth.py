"""RS256 JWT assertion issuance and verification for zero-trust service propagation.

Mints short-lived operator identity assertions at the FastAPI Voice BFF boundary
and verifies them inside FastMCP tool servers (``X-Operator-Assertion``) so RBAC
and account ownership depend strictly on cryptographic claims rather than LLM prompts.
"""

import time
import uuid
from dataclasses import dataclass
from typing import Literal

import jwt
from jwt.exceptions import PyJWTError

__all__ = [
    "OperatorIdentity",
    "OperatorTokenManager",
    "RoleType",
    "TokenVerificationError",
]

RoleType = Literal["tier1_operator", "supervisor", "service_system"]

_ROLE_MAP: dict[str, RoleType] = {
    "tier1_operator": "tier1_operator",
    "supervisor": "supervisor",
    "service_system": "service_system",
}

_REQUIRED_CLAIMS: tuple[str, ...] = (
    "sub",
    "role",
    "customer_id",
    "sid",
    "aud",
    "iss",
    "iat",
    "exp",
)


class TokenVerificationError(PermissionError):
    """Raised when an operator JWT assertion is missing, expired, malformed, or untrusted."""


def _normalize_pem(pem: str) -> str:
    """Normalize escaped newlines and surrounding whitespace in PEM key material."""
    return pem.strip().replace("\\n", "\n")


@dataclass(frozen=True)
class OperatorIdentity:
    """Verified operator and FPE-pseudonymized customer context bound to a call session."""

    operator_id: str
    role: RoleType
    verified_customer_id: str
    session_id: str
    token_id: str = ""

    def __post_init__(self) -> None:
        if not self.operator_id.strip():
            raise ValueError("operator_id no puede estar vacío.")
        if self.role not in _ROLE_MAP:
            raise ValueError(f"Rol de operador no soportado: {self.role!r}")
        if not self.verified_customer_id.strip():
            raise ValueError("verified_customer_id no puede estar vacío.")
        if not self.session_id.strip():
            raise ValueError("session_id no puede estar vacío.")

    @property
    def is_supervisor(self) -> bool:
        """Return ``True`` if the identity holds HITL supervisor privileges."""
        return self.role == "supervisor"

    def can_approve_credit(self, amount_eur: float, tier1_limit_eur: float = 15.0) -> bool:
        """Evaluate whether the operator role can authorize a courtesy credit amount."""
        if amount_eur <= 0:
            return False
        if self.role == "supervisor":
            return True
        if self.role == "tier1_operator":
            return amount_eur <= tier1_limit_eur
        return False


class OperatorTokenManager:
    """Mints and verifies RS256 JWT assertions propagated across BFF, ADK, and FastMCP."""

    MAX_TTL_SECONDS: int = 3600

    def __init__(
        self,
        public_key_pem: str,
        private_key_pem: str | None = None,
        audience: str = "iberiafibra-mcp",
        issuer: str = "iberiafibra-bff",
        leeway_seconds: int = 5,
    ) -> None:
        normalized_pub = _normalize_pem(public_key_pem)
        if not normalized_pub:
            raise ValueError("Se requiere una clave pública RS256 válida.")
        self.public_key_pem: str = normalized_pub
        self.private_key_pem: str | None = (
            _normalize_pem(private_key_pem) if private_key_pem else None
        )
        self.audience: str = audience
        self.issuer: str = issuer
        self.leeway_seconds: int = leeway_seconds

    def mint_assertion(self, identity: OperatorIdentity, ttl_seconds: int = 300) -> str:
        """Sign a short-lived RS256 JWT assertion binding operator role and FPE customer ID."""
        if not self.private_key_pem:
            raise ValueError("Falta clave privada RS256 para firmar aserciones.")
        if ttl_seconds <= 0 or ttl_seconds > self.MAX_TTL_SECONDS:
            raise ValueError(f"ttl_seconds debe estar entre 1 y {self.MAX_TTL_SECONDS} segundos.")

        now = int(time.time())
        jti = identity.token_id or uuid.uuid4().hex
        payload: dict[str, str | int] = {
            "sub": identity.operator_id.strip(),
            "role": identity.role,
            "customer_id": identity.verified_customer_id.strip(),
            "sid": identity.session_id.strip(),
            "jti": jti,
            "aud": self.audience,
            "iss": self.issuer,
            "iat": now,
            "nbf": now,
            "exp": now + ttl_seconds,
        }
        return str(jwt.encode(payload, self.private_key_pem, algorithm="RS256"))

    def verify_assertion(self, token: str) -> OperatorIdentity:
        """Validate signature, claims, audience, issuer, and role of an RS256 assertion."""
        cleaned_token = token.strip()
        if cleaned_token.lower().startswith("bearer "):
            cleaned_token = cleaned_token[7:].strip()
        if not cleaned_token:
            raise TokenVerificationError("Token de aserción vacío.")

        try:
            decoded = jwt.decode(
                cleaned_token,
                self.public_key_pem,
                algorithms=["RS256"],
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway_seconds,
                options={"require": list(_REQUIRED_CLAIMS)},
            )
        except PyJWTError as exc:
            raise TokenVerificationError(
                f"Aserción JWT inválida o expirada: {type(exc).__name__}"
            ) from exc

        raw_role = str(decoded.get("role", ""))
        validated_role = _ROLE_MAP.get(raw_role)
        if validated_role is None:
            raise TokenVerificationError(f"Claim 'role' no autorizado en JWT: {raw_role!r}")

        try:
            return OperatorIdentity(
                operator_id=str(decoded["sub"]),
                role=validated_role,
                verified_customer_id=str(decoded["customer_id"]),
                session_id=str(decoded["sid"]),
                token_id=str(decoded.get("jti", "")),
            )
        except ValueError as exc:
            raise TokenVerificationError(f"Claims de identidad malformados: {exc}") from exc
