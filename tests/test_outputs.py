"""Harbor grading test suite for AuditTrace (M1 -> M5 + full 4-service E2E)."""
from pathlib import Path
import json
import pytest

from audittrace.common.audit_chain import append_audit_entry, compute_entry_hash, verify_chain
from audittrace.common.logging_utils import StructuredLogger
from audittrace.common.metrics import MetricRegistry, escape_label_value, sanitize_labels
from audittrace.common.pii import contains_unmasked_pii, mask_text, redact_value
from audittrace.common.trace import (
    create_child_context,
    format_traceparent,
    generate_root_context,
    parse_traceparent,
    resolve_incoming_trace,
    validate_tracestate,
)
from audittrace.services.cluster import http_json, http_text, start_cluster


# ---------- M1: W3C Trace Context ----------

def test_m1_parse_valid_traceparent():
    tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    ctx = parse_traceparent(tp)
    assert ctx is not None
    assert ctx.version == "00"
    assert ctx.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
    assert ctx.span_id == "00f067aa0ba902b7"
    assert ctx.trace_flags == "01"
    assert format_traceparent(ctx) == tp


@pytest.mark.parametrize(
    "bad_header",
    [
        "",
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        "00-short-00f067aa0ba902b7-01",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-zz",
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
    ],
)
def test_m1_reject_invalid_traceparent(bad_header):
    assert parse_traceparent(bad_header) is None


def test_m1_child_context_preserves_trace_id_and_rotates_span():
    parent = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
    child = create_child_context(parent)
    assert child.trace_id == parent.trace_id
    assert child.trace_flags == parent.trace_flags
    assert child.parent_span_id == parent.span_id
    assert child.span_id != parent.span_id


def test_m1_resolve_incoming_and_tracestate():
    ctx = resolve_incoming_trace({
        "Traceparent": "00-11111111111111111111111111111111-2222222222222222-01",
        "Tracestate": "fin=acct,vendor=ok",
    })
    assert ctx.trace_id == "11111111111111111111111111111111"
    assert ctx.parent_span_id == "2222222222222222"
    assert ctx.tracestate == "fin=acct,vendor=ok"

    fallback = resolve_incoming_trace({"traceparent": "ff-bad"})
    assert fallback.trace_id != "0" * 32
    assert len(fallback.trace_id) == 32
    assert validate_tracestate("bad entry without equals") is None
    assert validate_tracestate("a=" + "x" * 600) is None


# ---------- M2: PII Redaction & Structured JSON Logging ----------

def test_m2_mask_all_pii_types():
    sample = (
        "user alice.smith@example.com phone 13812345678 id 11010119900307123X "
        "card 6222 0200 1234 5678 901 iban DE89370400440532013000"
    )
    masked = mask_text(sample)
    assert "alice.smith@example.com" not in masked
    assert "a***@example.com" in masked
    assert "13812345678" not in masked
    assert "138****5678" in masked
    assert "11010119900307123X" not in masked
    assert "110***********123X" in masked
    assert "6222 0200 1234 5678 901" not in masked
    assert "[CARD_****8901]" in masked
    assert "DE89370400440532013000" not in masked
    assert "DE89****3000" in masked


def test_m2_redact_preserves_trace_ids_and_amounts():
    tid = "12345678901234561234567890123456"  # valid hex trace_id that is all digits
    sid = "1234567890123456"  # valid 16-digit span_id matching 16-digit card length!
    payload = {
        "trace_id": tid,
        "span_id": sid,
        "amount_cents": 123456789012345,
        "payer_email": "bob@corp.test",
        "api_key": "super_secret_token_xyz",
        "nested": {"phone": "13987654321", "bank_card": "4242424242424242"},
    }
    redacted = redact_value(payload)
    assert redacted["trace_id"] == tid
    assert redacted["span_id"] == sid
    assert redacted["amount_cents"] == 123456789012345
    assert redacted["payer_email"] == "b***@corp.test"
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["nested"]["phone"] == "139****4321"
    assert "[CARD_****4242]" in redacted["nested"]["bank_card"]
    assert contains_unmasked_pii(redacted) is False


def test_m2_structured_logger_emits_correlated_redacted_json():
    logger = StructuredLogger("gateway")
    raw = logger.log(
        "info",
        "settlement_received",
        "From carol@example.org card 4242424242424242",
        trace_id="1" * 32,
        span_id="2" * 16,
        fields={"trace_id": "1" * 32, "payer_phone": "13700009999", "secret": "s3cr3t"},
    )
    doc = json.loads(raw)
    assert doc["service"] == "gateway"
    assert doc["trace_id"] == "1" * 32
    assert doc["span_id"] == "2" * 16
    assert "carol@example.org" not in doc["message"]
    assert "4242424242424242" not in doc["message"]
    assert doc["fields"]["secret"] == "[REDACTED]"
    assert doc["fields"]["payer_phone"] == "137****9999"


# ---------- M3: Bounded Prometheus Metrics ----------

@pytest.mark.parametrize(
    "bad_label",
    ["trace_id", "span_id", "order_id", "tx_id", "user_id", "account_id", "email", "phone", "unknown_label"],
)
def test_m3_rejects_unbounded_and_unknown_labels(bad_label):
    reg = MetricRegistry()
    reg.register_counter("audittrace_requests_total", "req")
    with pytest.raises(ValueError):
        reg.inc_counter("audittrace_requests_total", labels={"service": "gateway", bad_label: "val"})


def test_m3_prometheus_escaping_and_histogram_tail():
    assert escape_label_value('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
    assert sanitize_labels({"service": "gateway", "route": "/v1"}) == {"service": "gateway", "route": "/v1"}

    reg = MetricRegistry()
    reg.register_histogram("audittrace_request_duration_seconds", "Latency", buckets=(0.01, 0.1))
    reg.observe_histogram("audittrace_request_duration_seconds", 0.005, {"service": "gateway", "route": "/v1"})
    reg.observe_histogram("audittrace_request_duration_seconds", 0.25, {"service": "gateway", "route": "/v1"})
    text = reg.render_prometheus()
    assert "# HELP audittrace_request_duration_seconds Latency" in text
    assert "# TYPE audittrace_request_duration_seconds histogram" in text
    assert 'le="0.01"' in text
    assert 'le="+Inf"' in text
    assert "_sum{" in text
    assert "_count{" in text


# ---------- M4: Audit Hash Chain & Tamper Detection ----------

def _make_entry_payload(tx_id: str, amount: int, trace_id: str, currency: str = "CNY"):
    return {
        "tx_id": tx_id,
        "trace_id": trace_id,
        "amount_cents": amount,
        "currency": currency,
        "postings": [
            {"account": "acct_clearing", "debit_cents": amount, "credit_cents": 0},
            {"account": "acct_merchant", "debit_cents": 0, "credit_cents": amount},
        ],
        "timestamp": "2026-12-28T12:00:00+00:00",
    }


def test_m4_audit_chain_valid_and_detects_tampering():
    chain = []
    append_audit_entry(chain, _make_entry_payload("TX-1", 1000, "a" * 32))
    append_audit_entry(chain, _make_entry_payload("TX-2", 2000, "b" * 32))
    append_audit_entry(chain, _make_entry_payload("TX-3", 3000, "c" * 32))
    assert chain[0]["prev_hash"] == "0" * 64
    assert chain[1]["prev_hash"] == chain[0]["entry_hash"]
    assert chain[0]["entry_hash"] == compute_entry_hash(chain[0])

    ok = verify_chain(chain)
    assert ok["valid"] is True and ok["checked"] == 3

    # Tamper amount in middle entry
    tampered = [dict(e) for e in chain]
    tampered[1]["amount_cents"] = 999999
    bad = verify_chain(tampered)
    assert bad["valid"] is False
    assert bad["broken_seq"] == 1
    assert bad["broken_trace_id"] == "b" * 32

    # Delete first entry
    deleted = [dict(e) for e in chain[1:]]
    bad_del = verify_chain(deleted)
    assert bad_del["valid"] is False
    assert bad_del["broken_seq"] == 0

    # Reorder entries
    reordered = [dict(chain[0]), dict(chain[2]), dict(chain[1])]
    bad_order = verify_chain(reordered)
    assert bad_order["valid"] is False


def test_m2_mixed_masked_and_unmasked_pii():
    mixed = (
        "safe=a***@example.com leak=bob.real@corp.io "
        "old_iban=DE89****3000 new_iban=FR7630006000011234567890189 "
        "old_phone=138****0000 new_phone=+86 139-8765-4321 "
        "old_card=[CARD_****1111] new_card=4242-4242-4242-4242 "
        "id=11010119900307123x"
    )
    # Must detect unmasked PII even when already-masked tokens appear earlier in the same string
    assert contains_unmasked_pii("safe=a***@example.com leak=bob.real@corp.io") is True
    assert contains_unmasked_pii("old_iban=DE89****3000 new_iban=FR7630006000011234567890189") is True
    assert contains_unmasked_pii(mixed) is True
    assert contains_unmasked_pii("safe=a***@example.com old_iban=DE89****3000") is False

    masked = mask_text(mixed)
    assert "bob.real@corp.io" not in masked
    assert "b***@corp.io" in masked
    assert "FR7630006000011234567890189" not in masked
    assert "FR76****0189" in masked
    assert "139-8765-4321" not in masked
    assert "139****4321" in masked
    assert "4242-4242-4242-4242" not in masked
    assert "[CARD_****4242]" in masked
    assert "11010119900307123x" not in masked
    assert "110***********123x" in masked
    assert contains_unmasked_pii(masked) is False

    # Mixed sensitive key containing already-masked + unmasked email
    red = redact_value({
        "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
        "payer_email": "a***@ok.com, carol@leak.test",
        "notes": ["DE89****3000", "DE89370400440532013000"],
    })
    assert "carol@leak.test" not in red["payer_email"]
    assert "c***@leak.test" in red["payer_email"]
    assert "DE89370400440532013000" not in red["notes"][1]
    assert contains_unmasked_pii(red) is False


def test_m4_audit_chain_tail_truncation_detection():
    chain = []
    append_audit_entry(chain, _make_entry_payload("TX-1", 1000, "a" * 32))
    append_audit_entry(chain, _make_entry_payload("TX-2", 2000, "b" * 32))
    append_audit_entry(chain, _make_entry_payload("TX-3", 3000, "c" * 32))
    head_hash = chain[-1]["entry_hash"]

    # Valid with matching independent anchor
    assert verify_chain(chain, expected_count=3, expected_head_hash=head_hash)["valid"] is True

    # Tail deletion caught by expected_count
    truncated = [dict(e) for e in chain[:-1]]
    res_cnt = verify_chain(truncated, expected_count=3)
    assert res_cnt["valid"] is False
    assert res_cnt["broken_seq"] == 2
    assert "tail truncated" in res_cnt["reason"]

    # Tail deletion caught by expected_head_hash alone
    res_head = verify_chain(truncated, expected_head_hash=head_hash)
    assert res_head["valid"] is False
    assert "head_hash mismatch" in res_head["reason"]

    # Full chain wipe caught
    res_empty = verify_chain([], expected_count=3, expected_head_hash=head_hash)
    assert res_empty["valid"] is False
    assert res_empty["broken_seq"] == 0

    # Unexpected extra trailing entry caught
    extended = [dict(e) for e in chain]
    append_audit_entry(extended, _make_entry_payload("TX-EXTRA", 500, "d" * 32))
    res_ext = verify_chain(extended, expected_count=3, expected_head_hash=head_hash)
    assert res_ext["valid"] is False
    assert res_ext["broken_seq"] == 3
    assert res_ext["broken_trace_id"] == "d" * 32


# ---------- M5 + Full 4-Service HTTP E2E ----------

def test_m5_full_4_service_cluster_e2e():
    data_dir = Path("/app/data") if Path("/app/data").exists() else Path(__file__).resolve().parent.parent / "environment" / "data"
    settlements = json.loads((data_dir / "sample_settlements.json").read_text(encoding="utf-8"))["settlements"]
    bank_entries = json.loads((data_dir / "bank_statements.json").read_text(encoding="utf-8"))["entries"]

    with start_cluster() as c:
        root_tid = "4bf92f3577b34da6a3ce929d0e0e4736"
        root_sid = "00f067aa0ba902b7"
        tp = f"00-{root_tid}-{root_sid}-01"

        # 1. Submit 3 settlements through gateway -> ledger with W3C propagation
        trace_by_tx = {}
        for idx, s in enumerate(settlements):
            tx_tp = f"00-{(idx + 1) * 'a' + 'b' * 31}-{root_sid}-01" if idx == 0 else tp
            code, body, hdrs = http_json("POST", f"{c['gateway_url']}/v1/settlements", s, headers={"traceparent": tx_tp})
            assert code == 201
            expected_tid = parse_traceparent(tx_tp).trace_id
            assert body["trace_id"] == expected_tid
            assert body["ledger"]["trace_id"] == expected_tid
            assert body["ledger"]["span_id"] != body["span_id"]
            assert "traceparent" in hdrs
            trace_by_tx[s["tx_id"]] = expected_tid

        # 2. Idempotency check (repeat first settlement)
        code_dup, body_dup, _ = http_json("POST", f"{c['gateway_url']}/v1/settlements", settlements[0], headers={"traceparent": tp})
        assert code_dup == 200
        assert body_dup["ledger"]["duplicate"] is True

        # 3. Reject unbalanced double-entry posting directly on ledger
        code_bad, _, _ = http_json(
            "POST",
            f"{c['ledger_url']}/v1/ledger/post",
            {
                "tx_id": "TX-UNBALANCED",
                "amount_cents": 500,
                "currency": "CNY",
                "postings": [
                    {"account": "a", "debit_cents": 500, "credit_cents": 0},
                    {"account": "b", "debit_cents": 0, "credit_cents": 300},
                ],
            },
        )
        assert code_bad == 400

        # 4. Verify PII masking in gateway logs
        _, gw_logs, _ = http_json("GET", f"{c['gateway_url']}/v1/logs")
        assert len(gw_logs["records"]) >= 3
        for rec in gw_logs["records"]:
            assert rec["trace_id"] is not None
            assert contains_unmasked_pii(rec) is False

        # 5. Reconcile against bank_statements (seeded amount_mismatch, currency_mismatch, missing_in_ledger)
        rec_code, rec_body, _ = http_json(
            "POST",
            f"{c['reconciler_url']}/v1/reconcile/run",
            {"batch_id": "BATCH-20261228-001", "bank_entries": bank_entries},
            headers={"traceparent": tp},
        )
        assert rec_code == 200
        assert rec_body["trace_id"] == root_tid
        assert rec_body["matched_count"] == 1
        assert rec_body["audit_chain"]["valid"] is True
        disc_types = {d["type"] for d in rec_body["discrepancies"]}
        assert {"amount_mismatch", "currency_mismatch", "missing_in_ledger"}.issubset(disc_types)
        for d in rec_body["discrepancies"]:
            assert d["trace_id"] and len(d["trace_id"]) == 32
            if d["tx_id"] in trace_by_tx:
                assert d["trace_id"] == trace_by_tx[d["tx_id"]]

        # 6. Check duplicate_tx & missing_in_bank detection
        dup_bank = list(bank_entries[:1]) + list(bank_entries[:1])  # TX-SYN-0001 duplicated; 0002/0003 missing in bank
        _, rec_dup, _ = http_json(
            "POST",
            f"{c['reconciler_url']}/v1/reconcile/run",
            {"batch_id": "BATCH-DUP", "bank_entries": dup_bank},
        )
        dup_types = {d["type"] for d in rec_dup["discrepancies"]}
        assert "duplicate_tx" in dup_types
        assert "missing_in_bank" in dup_types

        # 7. Check Prometheus /metrics on all 4 services
        for key in ("gateway_url", "ledger_url", "reconciler_url", "alerter_url"):
            m_code, m_text, m_hdrs = http_text(f"{c[key]}/metrics")
            assert m_code == 200
            assert "text/plain" in m_hdrs.get("Content-Type", "")
            assert "# TYPE" in m_text
            assert "trace_id=" not in m_text
            assert "order_id=" not in m_text

        # 8. Trigger SLO fast burn, slow burn, audit_chain_broken, and discrepancy spike + verify dedup & PII masking
        alert_payload = {
            "service": "ledger",
            "batch_id": "BATCH-20261228-001",
            "error_rates": {"5m": 0.02, "1h": 0.018, "30m": 0.008, "6h": 0.007},
            "audit_chain": {"valid": False, "broken_seq": 1, "broken_trace_id": "b" * 32, "reason": "tampered"},
            "discrepancies": rec_body["discrepancies"],
            "note": "Escalated to ops@example.com phone 13812345678",
        }
        a_code, a_body, _ = http_json("POST", f"{c['alerter_url']}/v1/alerts/evaluate", alert_payload, headers={"traceparent": tp})
        assert a_code == 200
        names = {a["alert_name"] for a in a_body["emitted"]}
        assert names == {"slo_fast_burn", "slo_slow_burn", "audit_chain_broken", "reconcile_discrepancy_spike"}
        for alert in a_body["emitted"]:
            assert contains_unmasked_pii(alert) is False

        # Re-evaluating same payload must deduplicate (0 newly emitted)
        _, a_repeat, _ = http_json("POST", f"{c['alerter_url']}/v1/alerts/evaluate", alert_payload, headers={"traceparent": tp})
        assert len(a_repeat["emitted"]) == 0
        assert a_repeat["total_alerts"] == 4

        # Single-window spike (5m high, 1h normal) must NOT fire fast_burn
        http_json("POST", f"{c['alerter_url']}/v1/alerts/reset")
        _, a_single, _ = http_json(
            "POST",
            f"{c['alerter_url']}/v1/alerts/evaluate",
            {"error_rates": {"5m": 0.05, "1h": 0.001, "30m": 0.02, "6h": 0.001}},
        )
        assert len(a_single["emitted"]) == 0

        # 9. Live HTTP tail-truncation check on ledger service
        c["ledger_app"].entries.pop()
        v_code, v_body, _ = http_json("GET", f"{c['ledger_url']}/v1/ledger/verify")
        assert v_code == 200
        assert v_body["valid"] is False
        assert "tail truncated" in v_body["reason"]
