"""M1 Checkpoint: W3C Trace Context validation & propagation."""
from audittrace.common.trace import (
    create_child_context,
    format_traceparent,
    parse_traceparent,
    resolve_incoming_trace,
    validate_tracestate,
)


def test_cp_m1_valid_and_invalid_headers():
    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    ctx = parse_traceparent(tp)
    assert ctx is not None and format_traceparent(ctx) == tp
    assert parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01") is None
    assert parse_traceparent("00-" + "0" * 32 + "-00f067aa0ba902b7-01") is None
    child = create_child_context(ctx)
    assert child.trace_id == ctx.trace_id and child.span_id != ctx.span_id
    assert validate_tracestate("fin=ok,team=core") == "fin=ok,team=core"
    assert validate_tracestate("invalid") is None
    resolved = resolve_incoming_trace({"traceparent": tp})
    assert resolved.trace_id == ctx.trace_id and resolved.parent_span_id == ctx.span_id
