"""Service 3: Settlement Reconciliation & Discrepancy Tracer (baseline)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
import json
import time
import urllib.request

from audittrace.common.logging_utils import StructuredLogger
from audittrace.common.metrics import MetricRegistry
from audittrace.common.trace import (
    create_child_context,
    format_traceparent,
    inject_trace_headers,
    resolve_incoming_trace,
)


class ReconcilerApp:
    def __init__(self, gateway_url: str, ledger_url: str) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.ledger_url = ledger_url.rstrip("/")
        self.logger = StructuredLogger("reconciler")
        self.metrics = MetricRegistry()
        self.metrics.register_counter("audittrace_requests_total", "Total HTTP requests handled")
        self.metrics.register_counter(
            "audittrace_reconcile_discrepancies_total", "Total reconciliation discrepancies detected"
        )
        self.metrics.register_histogram("audittrace_request_duration_seconds", "HTTP request latency in seconds")

    def _fetch_json(self, url: str, ctx) -> Dict[str, Any]:
        req = urllib.request.Request(url, headers=inject_trace_headers(create_child_context(ctx)))
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def run_reconcile(
        self, payload: Dict[str, Any], headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        t0 = time.monotonic()
        ctx = resolve_incoming_trace(headers)
        # BASELINE BUG: stub returns zero discrepancies instead of comparing gateway/ledger/bank
        result = {
            "batch_id": payload.get("batch_id", "unknown"),
            "trace_id": ctx.trace_id,
            "span_id": ctx.span_id,
            "matched_count": 0,
            "discrepancies": [],
            "audit_chain": {"valid": True, "checked": 0, "broken_seq": None, "broken_trace_id": None, "reason": None},
        }
        self.metrics.inc_counter(
            "audittrace_requests_total",
            labels={"service": "reconciler", "route": "/v1/reconcile/run", "method": "POST", "status_class": "2xx"},
        )
        self.metrics.observe_histogram(
            "audittrace_request_duration_seconds",
            time.monotonic() - t0,
            labels={"service": "reconciler", "route": "/v1/reconcile/run"},
        )
        return 200, result, {"traceparent": format_traceparent(ctx)}


def create_reconciler_server(
    gateway_url: str, ledger_url: str, port: int = 0
) -> Tuple[ThreadingHTTPServer, ReconcilerApp]:
    rec_app = ReconcilerApp(gateway_url, ledger_url)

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
                self._send_json(200, {"status": "ok", "service": "reconciler"})
            elif self.path == "/metrics":
                data = rec_app.metrics.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif self.path == "/v1/logs":
                self._send_json(200, {"records": rec_app.logger.get_records()})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path == "/v1/reconcile/run":
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                code, body, hdrs = rec_app.run_reconcile(payload, dict(self.headers.items()))
                self._send_json(code, body, hdrs)
            else:
                self._send_json(404, {"error": "not found"})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return server, rec_app
