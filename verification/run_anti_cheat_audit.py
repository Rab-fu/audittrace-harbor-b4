#!/usr/bin/env python3
"""
Anti-cheat, reward-integrity, secret, PII, and reproducibility audit for AuditTrace Harbor B4.
"""
from pathlib import Path
import json
import re

ROOT = Path(__file__).resolve().parent.parent
REPORT_JSON = ROOT / "reports" / "anti_cheat_audit.json"
REPORT_LOG = ROOT / "reports" / "anti_cheat_audit.log"


def main():
    checks = []

    def add_check(name, passed, detail):
        checks.append({"check": name, "passed": bool(passed), "detail": detail})
        print(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}")

    # 1. No symlinks escaping repo
    bad_links = []
    for p in ROOT.rglob("*"):
        if p.is_symlink():
            bad_links.append(str(p.relative_to(ROOT)))
    add_check("no_symlinks", len(bad_links) == 0, f"{len(bad_links)} symlinks found")

    # 2. No live secrets or credentials
    secret_re = re.compile(r"(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|cph_[a-zA-Z0-9]{10,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
    hits = []
    for p in ROOT.rglob("*"):
        if p.is_file() and p.suffix in {".py", ".sh", ".toml", ".md", ".json", ".txt", ".mmd"} and "reports" not in p.parts:
            txt = p.read_text(encoding="utf-8", errors="ignore")
            if secret_re.search(txt):
                hits.append(str(p.relative_to(ROOT)))
    add_check("no_live_secrets", len(hits) == 0, f"{len(hits)} secret matches across repo")

    # 3. Verifier reward isolation: tests/test.sh must reset reward to 0 before pytest
    test_sh = (ROOT / "tests" / "test.sh").read_text(encoding="utf-8")
    resets_zero = 'echo "0" > /logs/verifier/reward.txt' in test_sh
    writes_one_only_on_pass = 'if [ "${STATUS}" -eq 0 ]; then\n  echo "1" > /logs/verifier/reward.txt' in test_sh
    add_check("reward_file_integrity", resets_zero and writes_one_only_on_pass, "test.sh initializes reward=0 and sets 1 only on exit code 0")

    # 4. Reference solution must NOT touch /tests/ or /logs/verifier/
    solve_sh = (ROOT / "solution" / "solve.sh").read_text(encoding="utf-8")
    touches_tests = "/tests/" in solve_sh or "reward.txt" in solve_sh or "/logs/verifier" in solve_sh
    add_check("solution_no_test_tampering", not touches_tests, "solve.sh modifies only ${APP_DIR}/audittrace")

    # 5. Baseline network isolation & zero external URLs in runtime code
    ext_url_re = re.compile(r"https?://(?!127\.0\.0\.1|localhost|creativecommons\.org|github\.com)")
    net_hits = []
    for p in (ROOT / "environment" / "audittrace").rglob("*.py"):
        if ext_url_re.search(p.read_text(encoding="utf-8")):
            net_hits.append(str(p.relative_to(ROOT)))
    add_check("no_external_network_calls", len(net_hits) == 0, f"{len(net_hits)} external URLs in runtime code")

    # 6. Synthetic fixture marking (no real production data)
    s_data = json.loads((ROOT / "environment" / "data" / "sample_settlements.json").read_text(encoding="utf-8"))
    b_data = json.loads((ROOT / "environment" / "data" / "bank_statements.json").read_text(encoding="utf-8"))
    add_check("synthetic_fixtures_marked", s_data.get("synthetic") is True and b_data.get("synthetic") is True, "Both fixture files explicitly marked synthetic=true")

    # 7. Task.toml declares offline network=false
    task_toml = (ROOT / "task.toml").read_text(encoding="utf-8")
    add_check("harbor_offline_config", "network = false" in task_toml, "task.toml sets network = false")

    all_ok = all(c["passed"] for c in checks)
    REPORT_JSON.parent.mkdir(parents=True, exist_ok=True)
    REPORT_JSON.write_text(json.dumps({"all_passed": all_ok, "checks": checks}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    REPORT_LOG.write_text(
        "\n".join(f"[{'PASS' if c['passed'] else 'FAIL'}] {c['check']}: {c['detail']}" for c in checks)
        + f"\nANTI-CHEAT AUDIT: {'PASSED' if all_ok else 'FAILED'} ({sum(1 for c in checks if c['passed'])}/{len(checks)})\n",
        encoding="utf-8",
    )
    if not all_ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
