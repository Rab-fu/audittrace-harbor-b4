#!/usr/bin/env python3
"""
Records a real milestone-by-milestone solver dry-run trace against the baseline
environment, measuring wall-clock timestamps, step elapsed/wait durations,
checkpoint pass/fail progression, and reward transitions (0 -> 1).

Note: Token counts below are explicitly labeled as `estimated_tokens_from_diff`
(character/4 heuristic) since this script replays verified patches locally without
calling an external LLM billing endpoint.
"""
from datetime import datetime, timezone
from pathlib import Path
import json
import os
import re
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
TRACE_JSONL = ROOT / "reports" / "dry_run_trace.jsonl"
SUMMARY_JSON = ROOT / "reports" / "dry_run_summary.json"


def extract_heredoc(solve_text: str, rel_path: str) -> str:
    pattern = rf"cat > \"\$\{{APP_DIR\}}/{re.escape(rel_path)}\" <<'EOF'\n(.*?)\nEOF"
    m = re.search(pattern, solve_text, flags=re.S)
    if not m:
        raise RuntimeError(f"Could not extract heredoc for {rel_path} from solve.sh")
    return m.group(1) + "\n"


def run_pytest(app_dir: Path, target: Path) -> tuple[bool, int, str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(app_dir)
    t0 = time.monotonic()
    p = subprocess.run(["pytest", "-q", str(target)], env=env, capture_output=True, text=True)
    return p.returncode == 0, int((time.monotonic() - t0) * 1000), (p.stdout or "").strip()


def main():
    solve_text = (ROOT / "solution" / "solve.sh").read_text(encoding="utf-8")
    cp_dir = ROOT / "milestones" / "checkpoints"
    full_test = ROOT / "tests" / "test_outputs.py"

    stages = [
        ("baseline", [], None, "Inspect baseline cluster & verify empty submission fails verifier"),
        ("M1", ["audittrace/common/trace.py"], cp_dir / "test_m1_trace_propagation.py", "Implement W3C traceparent/tracestate & child span propagation"),
        ("M2", ["audittrace/common/pii.py", "audittrace/common/logging_utils.py"], cp_dir / "test_m2_pii_structured_logging.py", "Implement PII redaction preserving trace_id & structured JSON logger"),
        ("M3", ["audittrace/common/metrics.py"], cp_dir / "test_m3_bounded_prometheus_metrics.py", "Implement bounded-label Prometheus registry & histogram tail"),
        ("M4", ["audittrace/common/audit_chain.py", "audittrace/services/ledger.py"], cp_dir / "test_m4_audit_hash_chain.py", "Implement double-entry checks, idempotency & SHA-256 audit hash chain"),
        ("M5", ["audittrace/services/reconciler.py", "audittrace/services/alerter.py"], cp_dir / "test_m5_reconcile_and_slo_alerts.py", "Implement 5-class reconciliation tracer & multi-window SLO burn alerts"),
    ]

    events = []
    total_est_tokens = 0
    wall_start = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="audittrace_dryrun_") as tmp:
        app_dir = Path(tmp) / "app"
        shutil.copytree(ROOT / "environment" / "audittrace", app_dir / "audittrace")
        shutil.copytree(ROOT / "environment" / "data", app_dir / "data")

        for step_idx, (stage_id, files, cp_test, note) in enumerate(stages):
            ts_start = datetime.now(timezone.utc).isoformat()
            t0 = time.monotonic()
            written_chars = 0
            for rel in files:
                content = extract_heredoc(solve_text, rel)
                (app_dir / rel).write_text(content, encoding="utf-8")
                written_chars += len(content)

            est_tokens = max(0, written_chars // 4)
            total_est_tokens += est_tokens

            cp_passed = None
            cp_ms = 0
            if cp_test is not None:
                cp_passed, cp_ms, _ = run_pytest(app_dir, cp_test)

            full_passed, full_ms, full_out = run_pytest(app_dir, full_test)
            reward = 1 if full_passed else 0
            step_elapsed_ms = int((time.monotonic() - t0) * 1000)
            wait_ms = cp_ms + full_ms

            ev = {
                "step": step_idx,
                "stage": stage_id,
                "timestamp": ts_start,
                "note": note,
                "files_modified": files,
                "estimated_tokens_from_diff": est_tokens,
                "token_source": "heuristic_chars_div_4_local_replay",
                "checkpoint_passed": cp_passed,
                "checkpoint_wait_ms": cp_ms,
                "full_suite_wait_ms": full_ms,
                "total_wait_ms": wait_ms,
                "step_elapsed_ms": step_elapsed_ms,
                "reward": reward,
                "full_suite_summary": full_out.splitlines()[-1] if full_out else "",
            }
            events.append(ev)
            print(f"[STEP {step_idx} {stage_id}] cp={cp_passed} reward={reward} wait={wait_ms}ms est_tok={est_tokens} :: {ev['full_suite_summary']}")

    total_wall_ms = int((time.monotonic() - wall_start) * 1000)
    TRACE_JSONL.parent.mkdir(parents=True, exist_ok=True)
    TRACE_JSONL.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n", encoding="utf-8")

    summary = {
        "steps": len(events),
        "baseline_reward": events[0]["reward"],
        "final_reward": events[-1]["reward"],
        "all_milestones_passed": all(e["checkpoint_passed"] is True for e in events[1:]),
        "total_wall_ms": total_wall_ms,
        "total_wait_ms": sum(e["total_wait_ms"] for e in events),
        "total_estimated_tokens_from_diff": total_est_tokens,
        "token_measurement_note": "Estimated locally via chars/4 from real applied solution diffs (no external paid LLM API called).",
    }
    SUMMARY_JSON.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    assert summary["baseline_reward"] == 0 and summary["final_reward"] == 1 and summary["all_milestones_passed"]
    print(f"[OK] Dry-run trace completed: baseline reward=0 -> M1..M5 -> final reward=1 ({total_wall_ms} ms).")


if __name__ == "__main__":
    main()
