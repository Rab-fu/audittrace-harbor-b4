#!/usr/bin/env python3
"""
Mutation testing suite for AuditTrace Harbor B4 grading tests.
Applies 8 targeted realistic faults (mutants) on an isolated temp copy of the
reference solution and asserts the grading suite kills 8/8 mutants.
"""
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent
TEST_FILE = Path(os.environ.get("TEST_FILE", str(ROOT / "tests" / "test_outputs.py")))
REF_APP = Path(os.environ.get("REF_APP_DIR", str(ROOT / "tmp_ref_app")))
REPORT_JSON = ROOT / "reports" / "mutation_report.json"
REPORT_LOG = ROOT / "reports" / "mutation_report.log"

MUTANTS = [
    {
        "id": "MUT-01",
        "milestone": "M1",
        "file": "audittrace/common/trace.py",
        "description": "Accept all-zero trace_id in parse_traceparent",
        "target": "if not _HEX32.match(trace_id) or trace_id == _ZERO32:",
        "replacement": "if not _HEX32.match(trace_id):",
    },
    {
        "id": "MUT-02",
        "milestone": "M1",
        "file": "audittrace/common/trace.py",
        "description": "Break child span trace_id propagation (rotate trace_id)",
        "target": "trace_id=parent.trace_id,",
        "replacement": "trace_id=secrets.token_hex(16),",
    },
    {
        "id": "MUT-03",
        "milestone": "M2",
        "file": "audittrace/common/pii.py",
        "description": "Disable email masking in mask_text",
        "target": 's = _EMAIL_RE.sub(r"\\1***@\\2", text)',
        "replacement": "s = text",
    },
    {
        "id": "MUT-04",
        "milestone": "M2",
        "file": "audittrace/common/pii.py",
        "description": "Accidentally redact all-digit 16-char span_id as card number (remove from _SAFE_KEYS)",
        "target": '    "span_id",\n',
        "replacement": "",
    },
    {
        "id": "MUT-05",
        "milestone": "M3",
        "file": "audittrace/common/metrics.py",
        "description": "Bypass bounded label guard in sanitize_labels (return raw labels)",
        "target": "def sanitize_labels(labels: Optional[Dict[str, str]]) -> Dict[str, str]:\n    clean: Dict[str, str] = {}",
        "replacement": "def sanitize_labels(labels: Optional[Dict[str, str]]) -> Dict[str, str]:\n    return {str(k): str(v) for k, v in (labels or {}).items()}\n    clean: Dict[str, str] = {}",
    },
    {
        "id": "MUT-06",
        "milestone": "M4",
        "file": "audittrace/common/audit_chain.py",
        "description": "Break hash chain linkage in append_audit_entry (always reuse genesis prev_hash)",
        "target": '    prev_hash = GENESIS_PREV_HASH if seq == 0 else entries[-1]["entry_hash"]',
        "replacement": "    prev_hash = GENESIS_PREV_HASH",
    },
    {
        "id": "MUT-07",
        "milestone": "M4",
        "file": "audittrace/services/ledger.py",
        "description": "Skip double-entry debit/credit balance check",
        "target": "if debit_sum <= 0 or debit_sum != credit_sum or (amount_cents > 0 and amount_cents != debit_sum):",
        "replacement": "if False:",
    },
    {
        "id": "MUT-08",
        "milestone": "M5",
        "file": "audittrace/services/alerter.py",
        "description": "Trigger fast_burn on single 5m window (OR instead of AND)",
        "target": "if br_5m > FAST_BURN_THRESHOLD and br_1h > FAST_BURN_THRESHOLD:",
        "replacement": "if br_5m > FAST_BURN_THRESHOLD or br_1h > FAST_BURN_THRESHOLD:",
    },
    {
        "id": "MUT-09",
        "milestone": "M4",
        "file": "audittrace/common/audit_chain.py",
        "description": "Disable tail-truncation expected_count and expected_head_hash checks",
        "target": "if expected_count is not None:",
        "replacement": "if False:",
    },
    {
        "id": "MUT-10",
        "milestone": "M2",
        "file": "audittrace/common/pii.py",
        "description": "Re-introduce mixed-email bypass (skip email check if '***@' appears anywhere in string)",
        "target": "if _EMAIL_RE.search(obj):",
        "replacement": 'if _EMAIL_RE.search(obj) and "***@" not in obj:',
    },
]


def prepare_ref_app(dest: Path) -> None:
    shutil.copytree(ROOT / "environment" / "audittrace", dest / "audittrace")
    shutil.copytree(ROOT / "environment" / "data", dest / "data")
    env = dict(os.environ)
    env["APP_DIR"] = str(dest)
    subprocess.run(["bash", str(ROOT / "solution" / "solve.sh")], env=env, check=True)


def main():
    results = []
    lines = []
    killed = 0

    with tempfile.TemporaryDirectory(prefix="audittrace_mut_") as tmp:
        base_app = Path(tmp) / "base"
        if REF_APP.exists():
            shutil.copytree(REF_APP / "audittrace", base_app / "audittrace")
            shutil.copytree(REF_APP / "data", base_app / "data")
        else:
            prepare_ref_app(base_app)

        # Sanity: reference passes before mutating
        env = dict(os.environ)
        env["PYTHONPATH"] = str(base_app)
        pre = subprocess.run(["pytest", "-q", str(TEST_FILE)], env=env, capture_output=True, text=True)
        if pre.returncode != 0:
            raise RuntimeError(f"Reference failed before mutation tests:\n{pre.stdout}\n{pre.stderr}")
        lines.append(f"[SANITY PASS] Unmutated reference passed: {pre.stdout.strip()}")

        for m in MUTANTS:
            m_dir = Path(tmp) / m["id"]
            shutil.copytree(base_app, m_dir)
            fpath = m_dir / m["file"]
            src = fpath.read_text(encoding="utf-8")
            if m["target"] not in src:
                raise RuntimeError(f"Target snippet not found for {m['id']} in {m['file']}")
            fpath.write_text(src.replace(m["target"], m["replacement"], 1), encoding="utf-8")

            m_env = dict(os.environ)
            m_env["PYTHONPATH"] = str(m_dir)
            t0 = time.monotonic()
            proc = subprocess.run(["pytest", "-q", str(TEST_FILE)], env=m_env, capture_output=True, text=True)
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            is_killed = proc.returncode != 0
            if is_killed:
                killed += 1
            status = "KILLED" if is_killed else "SURVIVED"
            # Note first failing test line for auditability
            first_fail = next(
                (ln.strip() for ln in (proc.stdout or "").splitlines() if "FAILED " in ln or "ERROR " in ln),
                (proc.stdout or "").strip().splitlines()[-1] if (proc.stdout or "").strip() else "",
            )
            row = {
                "id": m["id"],
                "milestone": m["milestone"],
                "file": m["file"],
                "description": m["description"],
                "status": status,
                "exit_code": proc.returncode,
                "elapsed_ms": elapsed_ms,
                "trigger": first_fail[:200],
            }
            results.append(row)
            line = f"[{status}] {m['id']} ({m['milestone']}) {m['description']} ({elapsed_ms} ms) -> {first_fail[:120]}"
            lines.append(line)
            print(line)

    summary = f"MUTATION SUMMARY: {killed}/{len(MUTANTS)} KILLED ({round(killed * 100 / len(MUTANTS), 1)}%)"
    lines.append(summary)
    print(summary)

    REPORT_JSON.parent.mkdir(parents=True, exist_ok=True)
    REPORT_JSON.write_text(
        json.dumps({"total": len(MUTANTS), "killed": killed, "kill_rate": killed / len(MUTANTS), "mutants": results}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    REPORT_LOG.write_text("\n".join(lines) + "\n", encoding="utf-8")

    if killed != len(MUTANTS):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
