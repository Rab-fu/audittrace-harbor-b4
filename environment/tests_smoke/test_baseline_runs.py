"""Non-graded smoke test proving the baseline 4-service cluster starts and answers /health."""
from audittrace.services.cluster import http_json, start_cluster


def test_baseline_cluster_health():
    with start_cluster() as c:
        for key in ("gateway_url", "ledger_url", "reconciler_url", "alerter_url"):
            code, body, _ = http_json("GET", f"{c[key]}/health")
            assert code == 200
            assert body["status"] == "ok"
