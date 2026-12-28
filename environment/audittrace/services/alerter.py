"""Service 4: Multi-Window SLO Burn-Rate & Audit Alert Engine (baseline)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from typing import Any, Dict, List, Optional, Set, Tuple
import json
import time

from audittrace.common.logging_utils import StructuredLogger
from audittrace.common.metrics import MetricRegistry
from audittrace.common.trace import format_traceparent, resolve_incoming_trace


class AlerterApp:
    def __init__(self) -> None:
        self.lock = Lock()
        self.alerts: List[Dict[str, Any]] = []
        self.seen_fingerprints: Set[str] = set()
        self.logger = StructuredLogger("alerter")
        self.metrics = MetricRegistry()
        self.metrics.register_counter("audittrace_requests_total", "Total HTTP requests handled")
        self.metrics.register_counter("audittrace_alerts_emitted_total", "Total unique alerts emitted")
        self.metrics.register_histogram("audittrace_request_duration_seconds", "HTTP request latency in seconds")

    def evaluate(self, payload: Dict[str, Any], headers: Dict[str, str]) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        t0 = time.monotonic()
        ctx = resolve_incoming_trace(headers)
        # BASELINE BUG: ignores SLO burn rates, audit chain failure, discrepancy spike, and dedup
        self.metrics.inc_counter(
            "audittrace_requests_total",
            labels={"service": "alerter", "route": "/v1/alerts/evaluate", "method": "POST", "status_class": "2xx"},
        )
        self.metrics.observe_histogram(
            "audittrace_request_duration_seconds",
            time.monotonic() - t0,
            labels={"service": "alerter", "route": "/v1/alerts/evaluate"},
        )
        return 200, {"emitted": [], "total_alerts": len(self.alerts), "trace_id": ctx.trace_id, "span_id": ctx.span_id}, {"traceparent": format_traceparent(ctx)}

    def reset(self) -> None:
        with self.lock:
            self.alerts.clear()
            self.seen_fingerprints.clear()

    def get_alerts(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [dict(a) for a in self.alerts]


def create_alerter_server(port: int = 0) -> Tuple[ThreadingHTTPServer, AlerterApp]:
    alert_app = AlerterApp()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, code: int, body: Dict[str, Any], extra_headers: Optional[Dict[str, str]] = None) -> None:
            raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"status": "ok", "service": "alerter"})
            elif self.path == "/metrics":
                data = alert_app.metrics.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif self.path == "/v1/alerts":
                self._send_json(200, {"alerts": alert_app.get_alerts()})
            elif self.path == "/v1/logs":
                self._send_json(200, {"records": alert_app.logger.get_records()})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path == "/v1/alerts/evaluate":
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                code, body, hdrs = alert_app.evaluate(payload, dict(self.headers.items()))
                self._send_json(code, body, hdrs)
            elif self.path == "/v1/alerts/reset":
                alert_app.reset()
                self._send_json(200, {"reset": True})
            else:
                self._send_json(404, {"error": "not found"})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return server, alert_app
