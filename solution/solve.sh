#!/usr/bin/env bash
set -euo pipefail

# Reference solution for AuditTrace Harbor B4 task.
# Implements all 5 interlocking milestones (M1 -> M5) cleanly using Python 3.12 stdlib.

APP_DIR="${APP_DIR:-/app}"

cat > "${APP_DIR}/audittrace/common/trace.py" <<'EOF'
"""W3C Trace Context v1 propagation utilities."""
from dataclasses import dataclass
from typing import Dict, Mapping, Optional
import re
import secrets

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_HEX2 = re.compile(r"^[0-9a-f]{2}$")
_ZERO32 = "0" * 32
_ZERO16 = "0" * 16
_TRACESTATE_ENTRY = re.compile(r"^[a-z0-9][a-z0-9_\-\*/@]{0,255}=[^\s,=]{1,256}$")


@dataclass(frozen=True)
class TraceContext:
    version: str
    trace_id: str
    span_id: str
    trace_flags: str = "01"
    parent_span_id: Optional[str] = None
    tracestate: Optional[str] = None


def generate_root_context(trace_flags: str = "01", tracestate: Optional[str] = None) -> TraceContext:
    flags = trace_flags if isinstance(trace_flags, str) and _HEX2.match(trace_flags) else "01"
    tid = secrets.token_hex(16)
    while tid == _ZERO32:
        tid = secrets.token_hex(16)
    sid = secrets.token_hex(8)
    while sid == _ZERO16:
        sid = secrets.token_hex(8)
    return TraceContext(
        version="00",
        trace_id=tid,
        span_id=sid,
        trace_flags=flags,
        parent_span_id=None,
        tracestate=validate_tracestate(tracestate),
    )


def create_child_context(parent: TraceContext) -> TraceContext:
    sid = secrets.token_hex(8)
    while sid == _ZERO16 or sid == parent.span_id:
        sid = secrets.token_hex(8)
    return TraceContext(
        version="00",
        trace_id=parent.trace_id,
        span_id=sid,
        trace_flags=parent.trace_flags,
        parent_span_id=parent.span_id,
        tracestate=validate_tracestate(parent.tracestate),
    )


def validate_tracestate(header: Optional[str]) -> Optional[str]:
    if not header or not isinstance(header, str):
        return None
    raw = header.strip()
    if not raw or len(raw) > 512:
        return None
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts or len(parts) > 32:
        return None
    for part in parts:
        if not _TRACESTATE_ENTRY.match(part):
            return None
    return ",".join(parts)


def parse_traceparent(header: Optional[str]) -> Optional[TraceContext]:
    if not header or not isinstance(header, str):
        return None
    parts = header.strip().split("-")
    if len(parts) != 4:
        return None
    version, trace_id, span_id, flags = parts
    if version != "00":
        return None
    if not _HEX32.match(trace_id) or trace_id == _ZERO32:
        return None
    if not _HEX16.match(span_id) or span_id == _ZERO16:
        return None
    if not _HEX2.match(flags):
        return None
    return TraceContext(version=version, trace_id=trace_id, span_id=span_id, trace_flags=flags)


def format_traceparent(ctx: TraceContext) -> str:
    return f"{ctx.version}-{ctx.trace_id}-{ctx.span_id}-{ctx.trace_flags}"


def _header_get_ci(headers: Mapping[str, str], target: str) -> Optional[str]:
    low = target.lower()
    for k, v in (headers or {}).items():
        if k.lower() == low:
            return v
    return None


def resolve_incoming_trace(headers: Mapping[str, str]) -> TraceContext:
    raw_tp = _header_get_ci(headers, "traceparent")
    raw_ts = validate_tracestate(_header_get_ci(headers, "tracestate"))
    parsed = parse_traceparent(raw_tp)
    if parsed is None:
        return generate_root_context(tracestate=raw_ts)
    parent = TraceContext(
        version=parsed.version,
        trace_id=parsed.trace_id,
        span_id=parsed.span_id,
        trace_flags=parsed.trace_flags,
        parent_span_id=None,
        tracestate=raw_ts,
    )
    return create_child_context(parent)


def inject_trace_headers(ctx: TraceContext, headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    out = dict(headers or {})
    out["traceparent"] = format_traceparent(ctx)
    if ctx.tracestate:
        ts = validate_tracestate(ctx.tracestate)
        if ts:
            out["tracestate"] = ts
    return out
EOF

cat > "${APP_DIR}/audittrace/common/pii.py" <<'EOF'
"""PII redaction engine preserving trace correlation identifiers and numeric amounts."""
from typing import Any
import re

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]*@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
_CN_ID_RE = re.compile(r"(?<!\d)([1-9]\d{2})\d{11}(\d{3}[\dXx])(?!\d)")
_IBAN_RE = re.compile(r"\b([A-Z]{2}\d{2})[A-Z0-9]{8,26}([A-Z0-9]{4})\b")
_CN_PHONE_RE = re.compile(r"(?<!\d)(?:\+?86[\s\-]?)?(1[3-9]\d)[\s\-]?\d{4}[\s\-]?(\d{4})(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")

_SAFE_KEYS = {
    "trace_id",
    "span_id",
    "parent_span_id",
    "tx_id",
    "batch_id",
    "amount_cents",
    "debit_cents",
    "credit_cents",
    "seq",
    "entry_hash",
    "prev_hash",
    "broken_seq",
    "broken_trace_id",
    "trace_ids",
}

_SENSITIVE_KEY_EXACT = {
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "cvv",
    "pin",
    "id_card",
    "idcard",
    "national_id",
    "bank_card",
    "card_number",
    "payer_email",
    "email",
    "payer_phone",
    "phone",
    "mobile",
    "iban",
}


def _mask_card_match(match: re.Match) -> str:
    digits = re.sub(r"\D", "", match.group(0))
    if 13 <= len(digits) <= 19:
        return f"[CARD_****{digits[-4:]}]"
    return match.group(0)


def mask_text(text: str) -> str:
    if not isinstance(text, str) or not text:
        return text
    s = _EMAIL_RE.sub(r"\1***@\2", text)
    s = _CN_ID_RE.sub(r"\1***********\2", s)
    s = _IBAN_RE.sub(r"\1****\2", s)
    s = _CN_PHONE_RE.sub(r"\1****\2", s)
    s = _CARD_RE.sub(_mask_card_match, s)
    return s


def _is_sensitive_key(key_name: str) -> bool:
    if not key_name:
        return False
    low = key_name.lower()
    if low in _SAFE_KEYS:
        return False
    if low in _SENSITIVE_KEY_EXACT:
        return True
    parts = set(re.split(r"[^a-z0-9]+", low))
    return bool(parts & {"password", "secret", "token", "cvv", "pin", "authorization", "apikey"})


def redact_value(val: Any, key_name: str = "") -> Any:
    low = (key_name or "").lower()
    if low in _SAFE_KEYS:
        return val
    if _is_sensitive_key(low):
        if isinstance(val, str):
            masked = mask_text(val)
            return masked if masked != val else "[REDACTED]"
        if val is None or val == "":
            return val
        return "[REDACTED]"
    if isinstance(val, str):
        return mask_text(val)
    if isinstance(val, dict):
        return {k: redact_value(v, str(k)) for k, v in val.items()}
    if isinstance(val, list):
        return [redact_value(item, key_name) for item in val]
    return val


def contains_unmasked_pii(obj: Any) -> bool:
    if isinstance(obj, str):
        # Evaluate each match individually so already-masked tokens cannot hide adjacent unmasked PII
        if _EMAIL_RE.search(obj):
            return True
        if _CN_ID_RE.search(obj):
            return True
        if _CN_PHONE_RE.search(obj):
            return True
        for m in _CARD_RE.finditer(obj):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19:
                return True
        if _IBAN_RE.search(obj):
            return True
        return False
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _SAFE_KEYS:
                continue
            if contains_unmasked_pii(v):
                return True
        return False
    if isinstance(obj, list):
        return any(contains_unmasked_pii(item) for item in obj)
    return False
EOF

cat > "${APP_DIR}/audittrace/common/logging_utils.py" <<'EOF'
"""Structured JSON logger with W3C trace correlation and mandatory PII redaction."""
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, List, Optional
import json

from audittrace.common.pii import mask_text, redact_value


class StructuredLogger:
    def __init__(self, service: str) -> None:
        self.service = service
        self._lock = Lock()
        self._records: List[str] = []

    def log(
        self,
        level: str,
        event: str,
        message: str,
        trace_id: Optional[str] = None,
        span_id: Optional[str] = None,
        fields: Optional[Dict[str, Any]] = None,
    ) -> str:
        safe_fields = redact_value(fields or {})
        doc = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": level.upper(),
            "service": self.service,
            "event": event,
            "trace_id": trace_id,
            "span_id": span_id,
            "message": mask_text(str(message)),
            "fields": safe_fields,
        }
        line = json.dumps(doc, ensure_ascii=False)
        with self._lock:
            self._records.append(line)
        return line

    def get_records(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [json.loads(line) for line in self._records]

    def get_raw_lines(self) -> List[str]:
        with self._lock:
            return list(self._records)
EOF

cat > "${APP_DIR}/audittrace/common/metrics.py" <<'EOF'
"""Prometheus text exposition registry with strict bounded label cardinality."""
from threading import Lock
from typing import Dict, Iterable, List, Optional, Tuple

from audittrace.config import (
    ALLOWED_METRIC_LABELS,
    DEFAULT_HISTOGRAM_BUCKETS,
    FORBIDDEN_CARDINALITY_LABELS,
)


def escape_label_value(val: str) -> str:
    return str(val).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def sanitize_labels(labels: Optional[Dict[str, str]]) -> Dict[str, str]:
    clean: Dict[str, str] = {}
    for raw_k, raw_v in (labels or {}).items():
        k = str(raw_k)
        if k in FORBIDDEN_CARDINALITY_LABELS:
            raise ValueError(f"Forbidden high-cardinality or PII metric label: {k}")
        if k not in ALLOWED_METRIC_LABELS:
            raise ValueError(f"Metric label not in bounded allow-list: {k}")
        clean[k] = str(raw_v)
    return clean


def _format_labels(labels: Tuple[Tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    body = ",".join(f'{k}="{escape_label_value(v)}"' for k, v in labels)
    return "{" + body + "}"


class MetricRegistry:
    def __init__(self) -> None:
        self._lock = Lock()
        self._counters: Dict[str, Tuple[str, Dict[Tuple[str, str], float]]] = {}
        self._gauges: Dict[str, Tuple[str, Dict[Tuple[str, str], float]]] = {}
        self._histograms: Dict[str, Tuple[str, Tuple[float, ...], Dict[Tuple[str, str], List[float]]]] = {}

    def register_counter(self, name: str, help_text: str) -> None:
        with self._lock:
            self._counters.setdefault(name, (help_text, {}))

    def inc_counter(self, name: str, amount: float = 1.0, labels: Optional[Dict[str, str]] = None) -> None:
        if amount < 0:
            raise ValueError("Counter increment must be non-negative")
        clean = sanitize_labels(labels)
        key = tuple(sorted(clean.items()))
        with self._lock:
            if name not in self._counters:
                self._counters[name] = (name, {})
            _, bucket = self._counters[name]
            bucket[key] = bucket.get(key, 0.0) + float(amount)

    def register_gauge(self, name: str, help_text: str) -> None:
        with self._lock:
            self._gauges.setdefault(name, (help_text, {}))

    def set_gauge(self, name: str, value: float, labels: Optional[Dict[str, str]] = None) -> None:
        clean = sanitize_labels(labels)
        key = tuple(sorted(clean.items()))
        with self._lock:
            if name not in self._gauges:
                self._gauges[name] = (name, {})
            _, bucket = self._gauges[name]
            bucket[key] = float(value)

    def register_histogram(
        self, name: str, help_text: str, buckets: Iterable[float] = DEFAULT_HISTOGRAM_BUCKETS
    ) -> None:
        with self._lock:
            self._histograms.setdefault(name, (help_text, tuple(sorted(buckets)), {}))

    def observe_histogram(self, name: str, value: float, labels: Optional[Dict[str, str]] = None) -> None:
        clean = sanitize_labels(labels)
        key = tuple(sorted(clean.items()))
        with self._lock:
            if name not in self._histograms:
                self._histograms[name] = (name, DEFAULT_HISTOGRAM_BUCKETS, {})
            _, _, samples = self._histograms[name]
            samples.setdefault(key, []).append(float(value))

    def render_prometheus(self) -> str:
        lines: List[str] = []
        with self._lock:
            for name, (help_text, bucket) in sorted(self._counters.items()):
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} counter")
                for lbls, val in sorted(bucket.items()):
                    lines.append(f"{name}{_format_labels(lbls)} {val}")
            for name, (help_text, bucket) in sorted(self._gauges.items()):
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} gauge")
                for lbls, val in sorted(bucket.items()):
                    lines.append(f"{name}{_format_labels(lbls)} {val}")
            for name, (help_text, bounds, samples) in sorted(self._histograms.items()):
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} histogram")
                for lbls, vals in sorted(samples.items()):
                    for b in bounds:
                        c = sum(1 for v in vals if v <= b)
                        bl = tuple(sorted(dict(lbls, le=str(b)).items()))
                        lines.append(f"{name}_bucket{_format_labels(bl)} {c}")
                    inf_lbls = tuple(sorted(dict(lbls, le="+Inf").items()))
                    lines.append(f"{name}_bucket{_format_labels(inf_lbls)} {len(vals)}")
                    lines.append(f"{name}_sum{_format_labels(lbls)} {sum(vals):.6f}")
                    lines.append(f"{name}_count{_format_labels(lbls)} {len(vals)}")
        return "\n".join(lines) + "\n"
EOF

cat > "${APP_DIR}/audittrace/common/audit_chain.py" <<'EOF'
"""Tamper-evident SHA-256 audit hash chain for double-entry ledger records."""
from typing import Any, Dict, List, Optional
import hashlib
import json

from audittrace.config import GENESIS_PREV_HASH

_HASH_FIELDS = (
    "prev_hash",
    "seq",
    "tx_id",
    "trace_id",
    "amount_cents",
    "currency",
    "postings",
    "timestamp",
)


def compute_entry_hash(entry: Dict[str, Any]) -> str:
    canonical_obj = {field: entry.get(field) for field in _HASH_FIELDS}
    raw = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def append_audit_entry(entries: List[Dict[str, Any]], payload: Dict[str, Any]) -> Dict[str, Any]:
    seq = len(entries)
    prev_hash = GENESIS_PREV_HASH if seq == 0 else entries[-1]["entry_hash"]
    entry = dict(payload)
    entry["seq"] = seq
    entry["prev_hash"] = prev_hash
    entry["entry_hash"] = compute_entry_hash(entry)
    entries.append(entry)
    return entry


def verify_chain(
    entries: List[Dict[str, Any]],
    expected_count: Optional[int] = None,
    expected_head_hash: Optional[str] = None,
) -> Dict[str, Any]:
    expected_prev = GENESIS_PREV_HASH
    for idx, entry in enumerate(entries):
        seq = entry.get("seq")
        if seq != idx:
            return {
                "valid": False,
                "checked": idx + 1,
                "broken_seq": idx,
                "broken_trace_id": entry.get("trace_id"),
                "reason": f"sequence mismatch: expected {idx}, got {seq}",
            }
        if entry.get("prev_hash") != expected_prev:
            return {
                "valid": False,
                "checked": idx + 1,
                "broken_seq": idx,
                "broken_trace_id": entry.get("trace_id"),
                "reason": "prev_hash link broken",
            }
        recomputed = compute_entry_hash(entry)
        if entry.get("entry_hash") != recomputed:
            return {
                "valid": False,
                "checked": idx + 1,
                "broken_seq": idx,
                "broken_trace_id": entry.get("trace_id"),
                "reason": "entry_hash mismatch (tampered payload)",
            }
        expected_prev = recomputed

    if expected_count is not None:
        if len(entries) < expected_count:
            return {
                "valid": False,
                "checked": len(entries),
                "broken_seq": len(entries),
                "broken_trace_id": None,
                "reason": f"tail truncated: expected {expected_count} entries, got {len(entries)}",
            }
        if len(entries) > expected_count:
            return {
                "valid": False,
                "checked": len(entries),
                "broken_seq": expected_count,
                "broken_trace_id": entries[expected_count].get("trace_id"),
                "reason": f"unexpected trailing entries: expected {expected_count}, got {len(entries)}",
            }

    if expected_head_hash is not None:
        actual_head = entries[-1].get("entry_hash") if entries else GENESIS_PREV_HASH
        if actual_head != expected_head_hash:
            return {
                "valid": False,
                "checked": len(entries),
                "broken_seq": len(entries) - 1 if entries else 0,
                "broken_trace_id": entries[-1].get("trace_id") if entries else None,
                "reason": "head_hash mismatch (tail truncated or replaced)",
            }

    return {
        "valid": True,
        "checked": len(entries),
        "broken_seq": None,
        "broken_trace_id": None,
        "reason": None,
    }
EOF

cat > "${APP_DIR}/audittrace/services/ledger.py" <<'EOF'
"""Service 2: Double-Entry Core Ledger Service (reference implementation)."""
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple
import json
import time

from audittrace.common.audit_chain import append_audit_entry, verify_chain
from audittrace.common.logging_utils import StructuredLogger
from audittrace.common.metrics import MetricRegistry
from audittrace.common.trace import format_traceparent, resolve_incoming_trace
from audittrace.config import GENESIS_PREV_HASH


class LedgerApp:
    def __init__(self) -> None:
        self.lock = Lock()
        self.entries: List[Dict[str, Any]] = []
        self._committed_count: int = 0
        self._committed_head_hash: str = GENESIS_PREV_HASH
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

        if not tx_id:
            self.metrics.inc_counter(
                "audittrace_requests_total",
                labels={"service": "ledger", "route": "/v1/ledger/post", "method": "POST", "status_class": "4xx"},
            )
            return 400, {"error": "tx_id required", "trace_id": ctx.trace_id, "span_id": ctx.span_id}, resp_headers

        if not isinstance(postings, list) or len(postings) < 2:
            self.metrics.inc_counter(
                "audittrace_requests_total",
                labels={"service": "ledger", "route": "/v1/ledger/post", "method": "POST", "status_class": "4xx"},
            )
            return 400, {"error": "double-entry requires at least 2 postings", "trace_id": ctx.trace_id, "span_id": ctx.span_id}, resp_headers

        debit_sum = sum(int(p.get("debit_cents", 0)) for p in postings)
        credit_sum = sum(int(p.get("credit_cents", 0)) for p in postings)
        if debit_sum <= 0 or debit_sum != credit_sum or (amount_cents > 0 and amount_cents != debit_sum):
            self.metrics.inc_counter(
                "audittrace_ledger_postings_total",
                labels={"service": "ledger", "currency": currency, "outcome": "rejected"},
            )
            self.metrics.inc_counter(
                "audittrace_requests_total",
                labels={"service": "ledger", "route": "/v1/ledger/post", "method": "POST", "status_class": "4xx"},
            )
            return (
                400,
                {"error": "unbalanced double-entry postings", "debit_sum": debit_sum, "credit_sum": credit_sum, "trace_id": ctx.trace_id, "span_id": ctx.span_id},
                resp_headers,
            )

        with self.lock:
            if idem_key in self.idempotency_map:
                existing = self.idempotency_map[idem_key]
                self.metrics.inc_counter(
                    "audittrace_ledger_postings_total",
                    labels={"service": "ledger", "currency": currency, "outcome": "duplicate"},
                )
                self.metrics.inc_counter(
                    "audittrace_requests_total",
                    labels={"service": "ledger", "route": "/v1/ledger/post", "method": "POST", "status_class": "2xx"},
                )
                return 200, {"entry": existing, "trace_id": ctx.trace_id, "span_id": ctx.span_id, "duplicate": True}, resp_headers

            entry = append_audit_entry(
                self.entries,
                {
                    "tx_id": tx_id,
                    "idempotency_key": idem_key,
                    "trace_id": ctx.trace_id,
                    "span_id": ctx.span_id,
                    "amount_cents": debit_sum,
                    "currency": currency,
                    "postings": postings,
                    "timestamp": payload.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                },
            )
            self.idempotency_map[idem_key] = entry
            self._committed_count = len(self.entries)
            self._committed_head_hash = entry["entry_hash"]

        self.logger.log(
            "INFO",
            "ledger_posted",
            f"Posted tx {tx_id}",
            trace_id=ctx.trace_id,
            span_id=ctx.span_id,
            fields={"tx_id": tx_id, "amount_cents": debit_sum, "currency": currency, "seq": entry["seq"]},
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
            result = verify_chain(
                self.entries,
                expected_count=self._committed_count,
                expected_head_hash=self._committed_head_hash,
            )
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
EOF

cat > "${APP_DIR}/audittrace/services/reconciler.py" <<'EOF'
"""Service 3: Settlement Reconciliation & Discrepancy Tracer (reference implementation)."""
from collections import Counter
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

        gw_data = self._fetch_json(f"{self.gateway_url}/v1/settlements", ctx).get("settlements", [])
        ledger_data = self._fetch_json(f"{self.ledger_url}/v1/ledger/entries", ctx).get("entries", [])
        audit_chain = self._fetch_json(f"{self.ledger_url}/v1/ledger/verify", ctx)
        bank_entries = payload.get("bank_entries") or []

        discrepancies: List[Dict[str, Any]] = []
        matched_count = 0

        ledger_counts = Counter(e["tx_id"] for e in ledger_data)
        bank_counts = Counter(b["tx_id"] for b in bank_entries)
        ledger_by_tx: Dict[str, Dict[str, Any]] = {}
        for e in ledger_data:
            ledger_by_tx.setdefault(e["tx_id"], e)
        bank_by_tx: Dict[str, Dict[str, Any]] = {}
        for b in bank_entries:
            bank_by_tx.setdefault(b["tx_id"], b)
        gw_by_tx: Dict[str, Dict[str, Any]] = {}
        for g in gw_data:
            gw_by_tx.setdefault(g["tx_id"], g)

        # Duplicate detection in ledger or bank
        for tx_id, cnt in sorted(ledger_counts.items()):
            if cnt > 1:
                discrepancies.append({
                    "type": "duplicate_tx",
                    "tx_id": tx_id,
                    "source": "ledger",
                    "count": cnt,
                    "trace_id": ledger_by_tx[tx_id].get("trace_id"),
                })
        for tx_id, cnt in sorted(bank_counts.items()):
            if cnt > 1:
                origin = ledger_by_tx.get(tx_id) or gw_by_tx.get(tx_id) or {}
                discrepancies.append({
                    "type": "duplicate_tx",
                    "tx_id": tx_id,
                    "source": "bank",
                    "count": cnt,
                    "trace_id": origin.get("trace_id", ctx.trace_id),
                })

        # Gateway vs Ledger
        for tx_id, g in sorted(gw_by_tx.items()):
            if tx_id not in ledger_by_tx:
                discrepancies.append({
                    "type": "missing_in_ledger",
                    "tx_id": tx_id,
                    "gateway_amount_cents": g.get("amount_cents"),
                    "trace_id": g.get("trace_id", ctx.trace_id),
                })

        # Ledger vs Bank
        for tx_id, le in sorted(ledger_by_tx.items()):
            be = bank_by_tx.get(tx_id)
            if not be:
                discrepancies.append({
                    "type": "missing_in_bank",
                    "tx_id": tx_id,
                    "ledger_amount_cents": le.get("amount_cents"),
                    "trace_id": le.get("trace_id", ctx.trace_id),
                })
                continue
            l_amt, b_amt = int(le.get("amount_cents", 0)), int(be.get("amount_cents", 0))
            l_cur, b_cur = str(le.get("currency", "")).upper(), str(be.get("currency", "")).upper()
            has_err = False
            if l_amt != b_amt:
                discrepancies.append({
                    "type": "amount_mismatch",
                    "tx_id": tx_id,
                    "ledger_amount_cents": l_amt,
                    "bank_amount_cents": b_amt,
                    "trace_id": le.get("trace_id", ctx.trace_id),
                })
                has_err = True
            if l_cur != b_cur:
                discrepancies.append({
                    "type": "currency_mismatch",
                    "tx_id": tx_id,
                    "ledger_currency": l_cur,
                    "bank_currency": b_cur,
                    "trace_id": le.get("trace_id", ctx.trace_id),
                })
                has_err = True
            if not has_err:
                matched_count += 1

        # Bank orphan not in ledger (if not already in gateway missing_in_ledger)
        for tx_id, be in sorted(bank_by_tx.items()):
            if tx_id not in ledger_by_tx and tx_id not in gw_by_tx:
                discrepancies.append({
                    "type": "missing_in_ledger",
                    "tx_id": tx_id,
                    "bank_amount_cents": be.get("amount_cents"),
                    "trace_id": ctx.trace_id,
                })

        for d in discrepancies:
            self.metrics.inc_counter(
                "audittrace_reconcile_discrepancies_total",
                labels={"service": "reconciler", "discrepancy_type": d["type"]},
            )

        self.logger.log(
            "INFO" if not discrepancies else "WARN",
            "reconcile_completed",
            f"Reconciled batch {payload.get('batch_id', 'unknown')}: {matched_count} matched, {len(discrepancies)} discrepancies",
            trace_id=ctx.trace_id,
            span_id=ctx.span_id,
            fields={"batch_id": payload.get("batch_id", "unknown"), "matched_count": matched_count, "discrepancy_count": len(discrepancies)},
        )
        self.metrics.inc_counter(
            "audittrace_requests_total",
            labels={"service": "reconciler", "route": "/v1/reconcile/run", "method": "POST", "status_class": "2xx"},
        )
        self.metrics.observe_histogram(
            "audittrace_request_duration_seconds",
            time.monotonic() - t0,
            labels={"service": "reconciler", "route": "/v1/reconcile/run"},
        )
        result = {
            "batch_id": payload.get("batch_id", "unknown"),
            "trace_id": ctx.trace_id,
            "span_id": ctx.span_id,
            "matched_count": matched_count,
            "discrepancies": discrepancies,
            "audit_chain": audit_chain,
        }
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
EOF

cat > "${APP_DIR}/audittrace/services/alerter.py" <<'EOF'
"""Service 4: Multi-Window SLO Burn-Rate & Audit Alert Engine (reference implementation)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from typing import Any, Dict, List, Optional, Set, Tuple
import hashlib
import json
import time

from audittrace.common.logging_utils import StructuredLogger
from audittrace.common.metrics import MetricRegistry
from audittrace.common.pii import mask_text, redact_value
from audittrace.common.trace import format_traceparent, resolve_incoming_trace
from audittrace.config import ERROR_BUDGET, FAST_BURN_THRESHOLD, SLOW_BURN_THRESHOLD


def compute_burn_rate(error_rate: float, error_budget: float = ERROR_BUDGET) -> float:
    if error_budget <= 0:
        return 0.0
    return float(error_rate) / float(error_budget)


def make_fingerprint(alert_name: str, severity: str, scope: str) -> str:
    raw = f"{alert_name}|{severity}|{scope}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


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

    def _emit_if_new(self, candidate: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        fp = candidate["fingerprint"]
        with self.lock:
            if fp in self.seen_fingerprints:
                return None
            self.seen_fingerprints.add(fp)
            self.alerts.append(candidate)
        self.metrics.inc_counter(
            "audittrace_alerts_emitted_total",
            labels={"service": "alerter", "severity": candidate["severity"], "alert_name": candidate["alert_name"]},
        )
        return candidate

    def evaluate(self, payload: Dict[str, Any], headers: Dict[str, str]) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        t0 = time.monotonic()
        ctx = resolve_incoming_trace(headers)
        error_budget = float(payload.get("error_budget", ERROR_BUDGET))
        error_rates = payload.get("error_rates") or {}
        emitted: List[Dict[str, Any]] = []

        br_5m = compute_burn_rate(float(error_rates.get("5m", 0.0)), error_budget)
        br_1h = compute_burn_rate(float(error_rates.get("1h", 0.0)), error_budget)
        br_30m = compute_burn_rate(float(error_rates.get("30m", 0.0)), error_budget)
        br_6h = compute_burn_rate(float(error_rates.get("6h", 0.0)), error_budget)

        # Fast-burn multi-window alert
        if br_5m > FAST_BURN_THRESHOLD and br_1h > FAST_BURN_THRESHOLD:
            cand = {
                "alert_name": "slo_fast_burn",
                "severity": "critical",
                "fingerprint": make_fingerprint("slo_fast_burn", "critical", str(payload.get("service", "core"))),
                "summary": mask_text(f"Fast SLO burn rate exceeded: 5m={br_5m:.2f}x, 1h={br_1h:.2f}x"),
                "trace_id": ctx.trace_id,
                "details": redact_value({"burn_rate_5m": round(br_5m, 2), "burn_rate_1h": round(br_1h, 2), "threshold": FAST_BURN_THRESHOLD}),
                "runbook": "runbooks/slo-fast-burn.md",
            }
            saved = self._emit_if_new(cand)
            if saved:
                emitted.append(saved)

        # Slow-burn multi-window alert
        if br_30m > SLOW_BURN_THRESHOLD and br_6h > SLOW_BURN_THRESHOLD:
            cand = {
                "alert_name": "slo_slow_burn",
                "severity": "warning",
                "fingerprint": make_fingerprint("slo_slow_burn", "warning", str(payload.get("service", "core"))),
                "summary": mask_text(f"Slow SLO burn rate exceeded: 30m={br_30m:.2f}x, 6h={br_6h:.2f}x"),
                "trace_id": ctx.trace_id,
                "details": redact_value({"burn_rate_30m": round(br_30m, 2), "burn_rate_6h": round(br_6h, 2), "threshold": SLOW_BURN_THRESHOLD}),
                "runbook": "runbooks/slo-slow-burn.md",
            }
            saved = self._emit_if_new(cand)
            if saved:
                emitted.append(saved)

        # Audit chain integrity failure alert
        audit_chain = payload.get("audit_chain")
        if isinstance(audit_chain, dict) and audit_chain.get("valid") is False:
            broken_seq = audit_chain.get("broken_seq")
            cand = {
                "alert_name": "audit_chain_broken",
                "severity": "critical",
                "fingerprint": make_fingerprint("audit_chain_broken", "critical", str(broken_seq)),
                "summary": mask_text(f"Audit hash chain broken at seq={broken_seq}"),
                "trace_id": ctx.trace_id,
                "details": redact_value({
                    "broken_seq": broken_seq,
                    "broken_trace_id": audit_chain.get("broken_trace_id"),
                    "reason": audit_chain.get("reason"),
                }),
                "runbook": "runbooks/audit-chain-integrity.md",
            }
            saved = self._emit_if_new(cand)
            if saved:
                emitted.append(saved)

        # Reconciliation discrepancy spike alert
        discrepancies = payload.get("discrepancies") or []
        if len(discrepancies) >= 2:
            batch_id = str(payload.get("batch_id", "default"))
            trace_ids = sorted({str(d.get("trace_id")) for d in discrepancies if d.get("trace_id")})
            cand = {
                "alert_name": "reconcile_discrepancy_spike",
                "severity": "warning",
                "fingerprint": make_fingerprint("reconcile_discrepancy_spike", "warning", batch_id),
                "summary": mask_text(f"Reconciliation discrepancy spike in {batch_id}: {len(discrepancies)} issues"),
                "trace_id": ctx.trace_id,
                "details": redact_value({
                    "batch_id": batch_id,
                    "discrepancy_count": len(discrepancies),
                    "trace_ids": trace_ids,
                    "note": payload.get("note", ""),
                }),
                "runbook": "runbooks/reconcile-discrepancy.md",
            }
            saved = self._emit_if_new(cand)
            if saved:
                emitted.append(saved)

        self.logger.log(
            "WARN" if emitted else "INFO",
            "alerts_evaluated",
            f"Evaluated alerts: {len(emitted)} newly emitted",
            trace_id=ctx.trace_id,
            span_id=ctx.span_id,
            fields={"emitted_count": len(emitted), "total_alerts": len(self.alerts)},
        )
        self.metrics.inc_counter(
            "audittrace_requests_total",
            labels={"service": "alerter", "route": "/v1/alerts/evaluate", "method": "POST", "status_class": "2xx"},
        )
        self.metrics.observe_histogram(
            "audittrace_request_duration_seconds",
            time.monotonic() - t0,
            labels={"service": "alerter", "route": "/v1/alerts/evaluate"},
        )
        return (
            200,
            {"emitted": emitted, "total_alerts": len(self.alerts), "trace_id": ctx.trace_id, "span_id": ctx.span_id},
            {"traceparent": format_traceparent(ctx)},
        )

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
EOF

echo "[solve.sh] Reference solution applied cleanly to ${APP_DIR}/audittrace"
