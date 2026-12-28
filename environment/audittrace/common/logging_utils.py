"""BASELINE Structured JSON Logger.

Gaps present in baseline:
- Drops trace_id/span_id correlation fields when logging.
- Does NOT run PII redaction on message or fields.
"""
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, List, Optional
import json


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
        # BASELINE BUG: omits trace_id/span_id correlation and PII redaction
        doc = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": level.upper(),
            "service": self.service,
            "event": event,
            "message": message,
            "fields": fields or {},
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
