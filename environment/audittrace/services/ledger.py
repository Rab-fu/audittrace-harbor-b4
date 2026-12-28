"""Service 2: Double-Entry Core Ledger Service (baseline)."""
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple
import json
import time

from audittrace.common.audit_chain import append_audit_entry, verify_chain
from audittrace.common.logging_utils import StructuredLogger
from audittrace.common.metrics import MetricRegistry
from audittrace.common.trace import (
    format_traceparent,
    resolve_incoming_trace,
)


class LedgerApp:
    def __init__(self) -> None:
        self.lock = Lock()
        self.entries: List[Dict[str, Any]] = []
        self.idempotency_map: Dict[str, Dict[str, Any]] = {}
        self.logger = StructuredLogger("ledger")
        self.metrics = MetricRegistry()
        self.metrics.register_counter("audittrace_requests_total", "Total HTTP requests handled")
        self.metrics.register_counter("audittrace_ledger_postings_total", "Total ledger postings recorded")
        self.metrics.register_histogram("audittrace_request_duration_seconds", "HTTP request latency in seconds")

    def post_entry(self, payload: Dict[str, Any], headers: Dict[str, str]) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        t0 = time.monotonic()
        ctx = resolve_incoming_trace(headers)
        resp_headers = {"traceparent": format_traceparent(ctx)}

        tx_id = str(payload.get("tx_id", "")).strip()
        idem_key = str(payload.get("idempotency_key", tx_id)).strip()
        currency = str(payload.get("currency", "CNY")).upper()
        postings = payload.get("postings") or []
        amount_cents = int(payload.get("amount_cents", 0))

        # BASELINE BUG: does not validate double-entry debit/credit balance or idempotency properly
        if not tx_id:
            return 400, {"error": "tx_id required"}, resp_headers

        with self.lock:
            entry = append_audit_entry(
                self.entries,
                {
                    "tx_id": tx_id,
                    "idempotency_key": idem_key,
                    "trace_id": ctx.trace_id,
                    "span_id": ctx.span_id,
                    "amount_cents": amount_cents,
                    "currency": currency,
                    "postings": postings,
                    "timestamp": payload.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                },
            )
            self.idempotency_map[idem_key] = entry

        self.logger.log(
            "INFO",
            "ledger_posted",
            f"Posted tx {tx_id}",
            trace_id=ctx.trace_id,
            span_id=ctx.span_id,
            fields={"tx_id": tx_id, "amount_cents": amount_cents, "currency": currency},
        )
        self.metrics.inc_counter(
            "audittrace_ledger_postings_total",
            labels={"service": "ledger", "currency": currency, "outcome": "posted"},
        )
        self.metrics.inc_counter(
            "audittrace_requests_total",
            labels={"service": "ledger", "route": "/v1/ledger/post", "method": "POST", "status_class": "2xx"},
        )
        self.metrics.observe_histogram(
            "audittrace_request_duration_seconds",
            time.monotonic() - t0,
            labels={"service": "ledger", "route": "/v1/ledger/post"},
        )
        return 201, {"entry": entry, "trace_id": ctx.trace_id, "span_id": ctx.span_id, "duplicate": False}, resp_headers

    def verify(self, headers: Dict[str, str]) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        ctx = resolve_incoming_trace(headers)
        with self.lock:
            result = verify_chain(self.entries)
        return 200, result, {"traceparent": format_traceparent(ctx)}

    def get_entries(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [dict(e) for e in self.entries]


def create_ledger_server(app: Optional[LedgerApp] = None, port: int = 0) -> Tuple[ThreadingHTTPServer, LedgerApp]:
    ledger_app = app or LedgerApp()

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
                self._send_json(200, {"status": "ok", "service": "ledger"})
            elif self.path == "/metrics":
                data = ledger_app.metrics.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif self.path == "/v1/ledger/entries":
                self._send_json(200, {"entries": ledger_app.get_entries()})
            elif self.path == "/v1/ledger/verify":
                code, body, hdrs = ledger_app.verify(dict(self.headers.items()))
                self._send_json(code, body, hdrs)
            elif self.path == "/v1/logs":
                self._send_json(200, {"records": ledger_app.logger.get_records()})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path == "/v1/ledger/post":
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                code, body, hdrs = ledger_app.post_entry(payload, dict(self.headers.items()))
                self._send_json(code, body, hdrs)
            else:
                self._send_json(404, {"error": "not found"})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return server, ledger_app
