"""M3 Checkpoint: Bounded-label Prometheus metrics & histogram exposition."""
import pytest
from audittrace.common.metrics import MetricRegistry, escape_label_value


def test_cp_m3_bounded_metrics_and_histogram():
    assert escape_label_value('x"y\\z\n') == 'x\\"y\\\\z\\n'
    reg = MetricRegistry()
    reg.register_counter("audittrace_requests_total", "req")
    with pytest.raises(ValueError):
        reg.inc_counter("audittrace_requests_total", labels={"service": "gateway", "trace_id": "abc"})
    reg.register_histogram("audittrace_request_duration_seconds", "lat", buckets=(0.1, 0.5))
    reg.observe_histogram("audittrace_request_duration_seconds", 0.2, {"service": "gateway", "route": "/v1"})
    out = reg.render_prometheus()
    assert 'le="+Inf"' in out and "_sum{" in out and "_count{" in out
