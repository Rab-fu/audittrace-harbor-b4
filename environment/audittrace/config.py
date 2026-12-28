"""Shared configuration, SLO budgets, and metric label cardinality guards."""

SLO_TARGET = 0.999
ERROR_BUDGET = round(1.0 - SLO_TARGET, 6)  # 0.001

FAST_BURN_THRESHOLD = 14.4
SLOW_BURN_THRESHOLD = 6.0

DEFAULT_HISTOGRAM_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)

# Strict bounded label allow-list for Prometheus metrics.
ALLOWED_METRIC_LABELS = {
    "service",
    "route",
    "method",
    "status_class",
    "currency",
    "outcome",
    "discrepancy_type",
    "severity",
    "alert_name",
    "window",
}

# Explicit high-cardinality / PII labels that must ALWAYS be rejected.
FORBIDDEN_CARDINALITY_LABELS = {
    "order_id",
    "tx_id",
    "user_id",
    "account_id",
    "trace_id",
    "span_id",
    "parent_span_id",
    "email",
    "phone",
    "card_number",
    "id_card",
    "iban",
    "idempotency_key",
}

GENESIS_PREV_HASH = "0" * 64
