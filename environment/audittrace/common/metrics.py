"""BASELINE Prometheus Metrics Registry.

Gaps present in baseline:
- Does NOT enforce bounded label cardinality (accepts trace_id, order_id, etc.).
- Does NOT escape label values properly.
- Histogram omits +Inf bucket and _sum/_count formatting guarantees.
"""
from threading import Lock
from typing import Dict, Iterable, List, Optional, Tuple
from audittrace.config import DEFAULT_HISTOGRAM_BUCKETS


def escape_label_value(val: str) -> str:
    return str(val)


def sanitize_labels(labels: Optional[Dict[str, str]]) -> Dict[str, str]:
    # BASELINE BUG: allows unbounded high-cardinality labels
    return {str(k): str(v) for k, v in (labels or {}).items()}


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
                    # BASELINE BUG: omits +Inf bucket, _sum, and _count
                    for b in bounds:
                        c = sum(1 for v in vals if v <= b)
                        bl = tuple(sorted(dict(lbls, le=str(b)).items()))
                        lines.append(f"{name}_bucket{_format_labels(bl)} {c}")
        return "\n".join(lines) + "\n"
