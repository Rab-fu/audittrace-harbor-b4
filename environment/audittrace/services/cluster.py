"""Orchestrates all 4 AuditTrace HTTP services on ephemeral loopback ports."""
from contextlib import contextmanager
from threading import Thread
from typing import Any, Dict, Iterator
import json
import urllib.error
import urllib.request

from audittrace.services.alerter import create_alerter_server
from audittrace.services.gateway import create_gateway_server
from audittrace.services.ledger import create_ledger_server
from audittrace.services.reconciler import create_reconciler_server


def http_json(method: str, url: str, payload: Any = None, headers: Dict[str, str] | None = None):
    hdrs = dict(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8") or "{}"
        return exc.code, json.loads(body), dict(exc.headers.items())


def http_text(url: str):
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8"), dict(resp.headers.items())


@contextmanager
def start_cluster() -> Iterator[Dict[str, Any]]:
    ledger_srv, ledger_app = create_ledger_server(port=0)
    ledger_url = f"http://127.0.0.1:{ledger_srv.server_address[1]}"

    gw_srv, gw_app = create_gateway_server(ledger_url, port=0)
    gw_url = f"http://127.0.0.1:{gw_srv.server_address[1]}"

    rec_srv, rec_app = create_reconciler_server(gw_url, ledger_url, port=0)
    rec_url = f"http://127.0.0.1:{rec_srv.server_address[1]}"

    alert_srv, alert_app = create_alerter_server(port=0)
    alert_url = f"http://127.0.0.1:{alert_srv.server_address[1]}"

    servers = [ledger_srv, gw_srv, rec_srv, alert_srv]
    threads = [Thread(target=s.serve_forever, daemon=True) for s in servers]
    for t in threads:
        t.start()

    try:
        yield {
            "ledger_url": ledger_url,
            "gateway_url": gw_url,
            "reconciler_url": rec_url,
            "alerter_url": alert_url,
            "ledger_app": ledger_app,
            "gateway_app": gw_app,
            "reconciler_app": rec_app,
            "alerter_app": alert_app,
        }
    finally:
        for s in servers:
            s.shutdown()
            s.server_close()
