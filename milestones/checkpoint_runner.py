#!/usr/bin/env python3
"""Runs M1..M5 checkpoint tests individually and writes reports/milestones_report.json."""
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import subprocess
import time

ROOT = Path(__file__).resolve().parent.parent
CP_DIR = ROOT / "milestones" / "checkpoints"
REPORT_PATH = ROOT / "reports" / "milestones_report.json"

MILESTONES = [
    ("M1", "W3C traceparent/tracestate & propagation", "test_m1_trace_propagation.py"),
    ("M2", "PII redaction & correlated JSON logging", "test_m2_pii_structured_logging.py"),
    ("M3", "Bounded-label Prometheus metrics & histogram tail", "test_m3_bounded_prometheus_metrics.py"),
    ("M4", "Double-entry ledger, idempotency & audit hash chain", "test_m4_audit_hash_chain.py"),
    ("M5", "5-class reconciliation & multi-window SLO burn alerts", "test_m5_reconcile_and_slo_alerts.py"),
]


def main():
    app_dir = os.environ.get("APP_DIR", str(ROOT / "environment"))
    env = dict(os.environ)
    env["PYTHONPATH"] = app_dir
    results = []
    all_passed = True

    for mid, title, fname in MILESTONES:
        path = CP_DIR / fname
        started = datetime.now(timezone.utc).isoformat()
        t0 = time.monotonic()
        proc = subprocess.run(
            ["pytest", "-q", str(path)],
            env=env,
            capture_output=True,
            text=True,
        )
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        passed = proc.returncode == 0
        if not passed:
            all_passed = False
        results.append({
            "milestone": mid,
            "title": title,
            "checkpoint_file": f"milestones/checkpoints/{fname}",
            "started_at": started,
            "elapsed_ms": elapsed_ms,
            "passed": passed,
            "exit_code": proc.returncode,
            "stdout_tail": (proc.stdout or "").strip()[-400:],
        })
        print(f"[{ 'PASS' if passed else 'FAIL' }] {mid}: {title} ({elapsed_ms} ms)")

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "app_dir": app_dir,
        "all_passed": all_passed,
        "milestones": results,
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if not all_passed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
