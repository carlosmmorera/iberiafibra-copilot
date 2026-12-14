"""OpenTelemetry GenAI instrumentation and W3C trace propagation for Grafana Cloud.

Implements GenAI semantic conventions with mandatory local PII redaction,
idempotent TracerProvider lifecycle management, W3C ``traceparent`` helpers,
and high-cardinality guards to stay within Grafana Cloud Free quotas.
"""

import atexit
import json
import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Final

from copilot_security.pii import PIISanitizer
from opentelemetry import propagate, trace
from opentelemetry.context import Context
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import Status, StatusCode

__all__ = [
    "extract_trace_context",
    "filter_low_cardinality_attributes",
    "init_grafana_otel",
    "inject_trace_headers",
    "record_redacted_llm_span",
    "record_tool_span",
    "shutdown_telemetry",
]

_MAX_SPAN_TEXT_CHARS: Final[int] = 4096

_HIGH_CARDINALITY_KEYS: Final[frozenset[str]] = frozenset(
    {
        "session_id",
        "customer_id",
        "verified_customer_id",
        "operator_id",
        "token_id",
        "jti",
        "trace_id",
        "span_id",
        "conversation_id",
    }
)

_PROVIDER: TracerProvider | None = None


def _truncate_and_redact(text: str, max_chars: int = _MAX_SPAN_TEXT_CHARS) -> str:
    """Redact Spanish PII/PCI tokens locally and bound payload length for OTLP export."""
    redacted = PIISanitizer.redact_local(text)
    if len(redacted) <= max_chars:
        return redacted
    return f"{redacted[:max_chars]}...[TRUNCATED]"


def init_grafana_otel(service_name: str, environment: str | None = None) -> trace.Tracer:
    """Initialize idempotent OTLP tracing toward Grafana Cloud with GenAI recording enabled."""
    global _PROVIDER
    if _PROVIDER is not None:
        return trace.get_tracer(service_name)

    endpoint = os.getenv("GRAFANA_OTLP_ENDPOINT", "").strip().rstrip("/")
    auth_header = os.getenv("GRAFANA_OTLP_AUTH", "").strip()
    deploy_env = environment or os.getenv("DEPLOYMENT_ENV", "mvp")

    resource = Resource.create(
        {
            "service.name": service_name,
            "service.namespace": "iberiafibra-copilot",
            "deployment.environment": deploy_env,
            "agento11y.record": "true",
        }
    )
    provider = TracerProvider(resource=resource)

    if endpoint and auth_header:
        exporter = OTLPSpanExporter(
            endpoint=f"{endpoint}/v1/traces",
            headers={"Authorization": auth_header},
            timeout=5.0,
        )
        processor = BatchSpanProcessor(
            exporter,
            max_queue_size=1024,
            max_export_batch_size=128,
            schedule_delay_millis=2000,
        )
        provider.add_span_processor(processor)

    trace.set_tracer_provider(provider)
    _PROVIDER = provider
    atexit.register(shutdown_telemetry)
    return trace.get_tracer(service_name)


def shutdown_telemetry() -> None:
    """Flush pending OTLP spans cleanly on worker or Cloud Run container shutdown."""
    global _PROVIDER
    if _PROVIDER is not None:
        _PROVIDER.shutdown()
        _PROVIDER = None


def filter_low_cardinality_attributes(
    attributes: Mapping[str, str | int | float | bool],
) -> dict[str, str | int | float | bool]:
    """Strip session/customer identifiers before exporting metrics to Grafana Cloud Free."""
    return {
        key: value for key, value in attributes.items() if key.lower() not in _HIGH_CARDINALITY_KEYS
    }


def inject_trace_headers(headers: dict[str, str] | None = None) -> dict[str, str]:
    """Inject W3C ``traceparent``/``tracestate`` headers into outbound HTTP/A2A/MCP calls."""
    carrier: dict[str, str] = dict(headers) if headers is not None else {}
    propagate.inject(carrier)
    return carrier


def extract_trace_context(headers: Mapping[str, str]) -> Context:
    """Extract W3C distributed trace context from inbound FastAPI/FastMCP request headers."""
    return propagate.extract(dict(headers))


def record_redacted_llm_span(
    tracer: trace.Tracer,
    conversation_id: str,
    model_name: str,
    user_text: str,
    assistant_text: str,
    *,
    input_tokens: int | None = None,
    output_tokens: int | None = None,
    error: BaseException | None = None,
) -> None:
    """Emit an OpenTelemetry GenAI chat span with PII-redacted messages and optional usage."""
    safe_user = _truncate_and_redact(user_text)
    safe_assistant = _truncate_and_redact(assistant_text)

    attributes: dict[str, str | int | float | bool] = {
        "agento11y.record": True,
        "gen_ai.operation.name": "chat",
        "gen_ai.provider.name": "google",
        "gen_ai.request.model": model_name,
        "gen_ai.conversation.id": conversation_id,
        "gen_ai.input.messages": json.dumps(
            [{"role": "user", "parts": [{"type": "text", "content": safe_user}]}],
            ensure_ascii=False,
        ),
        "gen_ai.output.messages": json.dumps(
            [{"role": "assistant", "parts": [{"type": "text", "content": safe_assistant}]}],
            ensure_ascii=False,
        ),
    }
    if input_tokens is not None:
        attributes["gen_ai.usage.input_tokens"] = input_tokens
    if output_tokens is not None:
        attributes["gen_ai.usage.output_tokens"] = output_tokens

    with tracer.start_as_current_span(f"chat {model_name}", kind=trace.SpanKind.CLIENT) as span:
        span.set_attributes(attributes)
        if error is not None:
            span.record_exception(error)
            span.set_status(Status(StatusCode.ERROR, type(error).__name__))


@contextmanager
def record_tool_span(
    tracer: trace.Tracer,
    tool_name: str,
    parent_context: Context | None = None,
) -> Iterator[trace.Span]:
    """Instrument MCP or A2A tool executions under GenAI conventions with error capture."""
    with tracer.start_as_current_span(
        f"execute_tool {tool_name}",
        context=parent_context,
        kind=trace.SpanKind.INTERNAL,
    ) as span:
        span.set_attributes(
            {
                "agento11y.record": True,
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": tool_name,
            }
        )
        try:
            yield span
        except Exception as exc:
            span.record_exception(exc)
            span.set_status(Status(StatusCode.ERROR, type(exc).__name__))
            raise
