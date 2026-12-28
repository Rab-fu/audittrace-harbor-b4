"""Service 1: Payment Intake Gateway Service (baseline)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple
import json
import time
import urllib.error
import urllib.request

from audittrace.common.logging_utils import StructuredLogger
from audittrace.common.metrics import MetricRegistry
from audittrace.common.trace import (
    create_child_context,
    format_traceparent,
    inject_trace_headers,
    resolve_incoming_trace,
)


class GatewayApp:
    def __init__(self, ledger_base_url: str) -> None:
        self.ledger_base_url = ledger_base_url.rstrip("/")
        self.lock = Lock()
        self.settlements: List[Dict[str, Any]] = []
        self.logger = StructuredLogger("gateway")
        self.metrics = MetricRegistry()
        self.metrics.register_counter("audittrace_requests_total", "Total HTTP requests handled")
        self.metrics.register_histogram("audittrace_request_duration_seconds", "HTTP request latency in seconds")

    def submit_settlement(
        self, payload: Dict[str, Any], headers: Dict[str, str]
    ) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        t0 = time.monotonic()
        ctx = resolve_incoming_trace(headers)
        child_ctx = create_child_context(ctx)

        tx_id = str(payload.get("tx_id", "")).strip()
        amount_cents = int(payload.get("amount_cents", 0))
        currency = str(payload.get("currency", "CNY")).upper()
        if not tx_id or amount_cents <= 0:
            return 400, {"error": "invalid settlement"}, {"traceparent": format_traceparent(ctx)}

        ledger_payload = {
            "tx_id": tx_id,
            "idempotency_key": payload.get("idempotency_key", tx_id),
            "amount_cents": amount_cents,
            "currency": currency,
            "postings": [
                {"account": payload.get("debit_account", "acct_clearing"), "debit_cents": amount_cents, "credit_cents": 0},
                {"account": payload.get("credit_account", "acct_merchant"), "debit_cents": 0, "credit_cents": amount_cents},
            ],
        }

        out_headers = inject_trace_headers(child_ctx, {"Content-Type": "application/json"})
        req = urllib.request.Request(
            f"{self.ledger_base_url}/v1/ledger/post",
            data=json.dumps(ledger_payload).encode("utf-8"),
            headers=out_headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                ledger_body = json.loads(resp.read().decode("utf-8"))
                status_code = resp.status
        except urllib.error.HTTPError as exc:
            status_code = exc.code
            ledger_body = json.loads(exc.read().decode("utf-8") or "{}")

        record = {
            "tx_id": tx_id,
            "amount_cents": amount_cents,
            "currency": currency,
            "trace_id": ctx.trace_id,
            "gateway_span_id": ctx.span_id,
            "ledger_trace_id": ledger_body.get("trace_id"),
            "ledger_span_id": ledger_body.get("span_id"),
            "status_code": status_code,
        }
        with self.lock:
            self.settlements.append(record)

        self.logger.log(
            "INFO",
            "settlement_received",
            f"Received settlement {tx_id} from {payload.get('payer_email', '')}",
            trace_id=ctx.trace_id,
            span_id=ctx.span_id,
            fields={
                "tx_id": tx_id,
                "amount_cents": amount_cents,
                "payer_email": payload.get("payer_email", ""),
                "payer_phone": payload.get("payer_phone", ""),
                "bank_card": payload.get("bank_card", ""),
            },
        )
        status_class = f"{status_code // 100}xx"
        self.metrics.inc_counter(
            "audittrace_requests_total",
            labels={"service": "gateway", "route": "/v1/settlements", "method": "POST", "status_class": status_class},
        )
        self.metrics.observe_histogram(
            "audittrace_request_duration_seconds",
            time.monotonic() - t0,
            labels={"service": "gateway", "route": "/v1/settlements"},
        )
        return (
            status_code,
            {
                "tx_id": tx_id,
                "trace_id": ctx.trace_id,
                "span_id": ctx.span_id,
                "ledger": ledger_body,
            },
            {"traceparent": format_traceparent(ctx)},
        )

    def get_settlements(self) -> List[Dict[str, Any]]:
        with self.lock:
            return [dict(s) for s in self.settlements]


def create_gateway_server(ledger_base_url: str, port: int = 0) -> Tuple[ThreadingHTTPServer, GatewayApp]:
    gw_app = GatewayApp(ledger_base_url)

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
                self._send_json(200, {"status": "ok", "service": "gateway"})
            elif self.path == "/metrics":
                data = gw_app.metrics.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            elif self.path == "/v1/settlements":
                self._send_json(200, {"settlements": gw_app.get_settlements()})
            elif self.path == "/v1/logs":
                self._send_json(200, {"records": gw_app.logger.get_records()})
            else:
                self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path == "/v1/settlements":
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                code, body, hdrs = gw_app.submit_settlement(payload, dict(self.headers.items()))
                self._send_json(code, body, hdrs)
            else:
                self._send_json(404, {"error": "not found"})

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    return server, gw_app
