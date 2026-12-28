"""M5 Checkpoint: Multi-service reconciliation discrepancies & SLO burn-rate alerts."""
from audittrace.services.cluster import http_json, start_cluster


def test_cp_m5_reconcile_and_alerts():
    with start_cluster() as c:
        tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        http_json("POST", f"{c['gateway_url']}/v1/settlements", {"tx_id": "TX-1", "amount_cents": 1000, "currency": "CNY"}, headers={"traceparent": tp})
        code, rec, _ = http_json("POST", f"{c['reconciler_url']}/v1/reconcile/run", {"batch_id": "B1", "bank_entries": [{"tx_id": "TX-1", "amount_cents": 900, "currency": "USD"}]})
        assert code == 200
        types = {d["type"] for d in rec["discrepancies"]}
        assert "amount_mismatch" in types and "currency_mismatch" in types
        _, al, _ = http_json("POST", f"{c['alerter_url']}/v1/alerts/evaluate", {
            "error_rates": {"5m": 0.02, "1h": 0.02, "30m": 0.008, "6h": 0.008},
            "audit_chain": {"valid": False, "broken_seq": 0, "broken_trace_id": "a" * 32},
            "discrepancies": rec["discrepancies"],
        })
        names = {a["alert_name"] for a in al["emitted"]}
        assert {"slo_fast_burn", "slo_slow_burn", "audit_chain_broken", "reconcile_discrepancy_spike"} == names
