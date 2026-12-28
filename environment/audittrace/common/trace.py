"""BASELINE W3C Trace Context module.

Gaps present in baseline:
- Does not strictly validate version, all-zero trace_id/span_id, or lowercase hex.
- Always creates an unrelated root trace instead of keeping incoming trace_id.
- Drops tracestate validation.
"""
from dataclasses import dataclass
from typing import Dict, Mapping, Optional
import secrets


@dataclass(frozen=True)
class TraceContext:
    version: str
    trace_id: str
    span_id: str
    trace_flags: str = "01"
    parent_span_id: Optional[str] = None
    tracestate: Optional[str] = None


def generate_root_context(trace_flags: str = "01", tracestate: Optional[str] = None) -> TraceContext:
    return TraceContext(
        version="00",
        trace_id=secrets.token_hex(16),
        span_id=secrets.token_hex(8),
        trace_flags=trace_flags,
        parent_span_id=None,
        tracestate=tracestate,
    )


def create_child_context(parent: TraceContext) -> TraceContext:
    # BASELINE BUG: mints a brand-new trace_id, breaking distributed correlation
    return generate_root_context(trace_flags=parent.trace_flags, tracestate=parent.tracestate)


def parse_traceparent(header: Optional[str]) -> Optional[TraceContext]:
    if not header:
        return None
    parts = header.strip().split("-")
    if len(parts) != 4:
        return None
    # BASELINE BUG: accepts invalid versions, uppercase, non-hex, and all-zero IDs
    return TraceContext(version=parts[0], trace_id=parts[1], span_id=parts[2], trace_flags=parts[3])


def format_traceparent(ctx: TraceContext) -> str:
    return f"{ctx.version}-{ctx.trace_id}-{ctx.span_id}-{ctx.trace_flags}"


def validate_tracestate(header: Optional[str]) -> Optional[str]:
    # BASELINE BUG: blindly passes through unvalidated tracestate
    return header


def resolve_incoming_trace(headers: Mapping[str, str]) -> TraceContext:
    # BASELINE BUG: ignores incoming traceparent and generates disconnected root
    return generate_root_context()


def inject_trace_headers(ctx: TraceContext, headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    out = dict(headers or {})
    out["traceparent"] = format_traceparent(ctx)
    if ctx.tracestate:
        out["tracestate"] = ctx.tracestate
    return out
