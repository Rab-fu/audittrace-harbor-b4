# AuditTrace — Harbor B4 财务中台可观测性建设任务包

> **订单 #17326 交付**：为缺少追踪关联、敏感 PII 脱敏与差错定位能力的 4 服务财务结算链路（`gateway` → `ledger` → `reconciler` → `alerter`）补齐 W3C Trace Context 透传、有界标签 Prometheus 指标、不可篡改 SHA-256 审计哈希链、5 类对账差错追踪与多窗口 SLO 燃尽告警。

## 目录结构（标准 Harbor 格式）
- `task.toml` — Harbor 任务清单（离线 `network = false`、资源与超时预算）
- `instruction.md` — 完整任务规格说明（M1 → M5 强耦合契约）
- `environment/Dockerfile` — 固定 `python:3.12-slim` + `pytest==8.3.4` 可复现镜像
- `environment/audittrace/` — 4 个真实 HTTP 服务及共享模块（可启动的基线版本）
- `environment/data/` — 合成零 PII 测试数据（`sample_settlements.json`、`bank_statements.json`）
- `environment/tests_smoke/test_baseline_runs.py` — 基线健康冒烟测试
- `solution/solve.sh` — 完整参考解脚本
- `tests/test.sh` & `tests/test_outputs.py` — Harbor 判分入口（输出 `/logs/verifier/reward.txt`: `0` 或 `1`）与 27 项端到端测试
- `milestones/` — 5 里程碑拆解（`MILESTONES.md`）、依赖图（`dependency_dag.mmd`）、独立检查点（`checkpoints/test_m{1..5}_*.py`）及运行器（`checkpoint_runner.py`）
- `verification/` — 离线 Docker 复现校验、8 组变异测试（`run_mutation_tests.py`）、试做轨迹录制（`run_dry_run_trace.py`）、反作弊审计（`run_anti_cheat_audit.py`）
- `reports/` — 全部真实运行的原始日志与 JSON 报告

## 快速复现
```bash
# 1. 在离线 Docker 中构建并验证：空提交 FAIL (REWARD=0) 与参考解 PASS (REWARD=1)
bash verification/check_reproducibility.sh

# 2. 8 组变异测试（验证判分测试敏感度）
python3 verification/run_mutation_tests.py

# 3. 里程碑级试做轨迹（M0 基线 -> M1..M5 -> reward=1）
python3 verification/run_dry_run_trace.py

# 4. 反作弊、密钥、软链与离线隔离审计
python3 verification/run_anti_cheat_audit.py
```

## 验证摘要（v1.0.1，详见 `reports/`）
- **空提交基线**（离线 Docker `--network none`）：`26 failed, 3 passed` → **`REWARD=0`**（`reports/baseline_fail.log`）
- **参考解 `solve.sh`**（离线 Docker `--network none`）：`29 passed` → **`REWARD=1`**（`reports/reference_pass.log`）
- **基线冒烟测试**：`1 passed`
- **M1–M5 独立检查点**：**5/5 PASS**（`reports/milestones_report.json`）
- **10 组变异测试**：**10/10 KILLED (100.0%)**（含 `MUT-09` 尾部删除检测与 `MUT-10` 混合邮箱绕过；见 `reports/mutation_report.log`）
- **试做轨迹**：`baseline reward=0 (26 fail) → M1 (17 fail) → M2 (13 fail) → M3 (3 fail) → M4 (1 fail) → M5 (29 pass, reward=1)`（`reports/dry_run_trace.jsonl`）
- **反作弊审计**：**7/7 PASS**（`reports/anti_cheat_audit.log`）

## v1.0.1 修补说明
1. **哈希链尾部删除检测**：`verify_chain()` 新增 `expected_count` 与 `expected_head_hash` 校验，`LedgerApp` 维护独立单调锚点 `_committed_count` / `_committed_head_hash` 并在 `/v1/ledger/verify` 自动传入，实机 `entries.pop()` 立即返回 `valid: false`（`tail truncated`）。
2. **混合 PII 脱敏**：修复 `contains_unmasked_pii()` 在同一字符串同时出现已脱敏占位符（`a***@ok.com` / `DE89****3000`）与未脱敏敏感值时的整串漏报问题；调整 `mask_text()` 正则顺序使 `+86` 13 位手机号优先于银行卡号脱敏。

## 许可证
- 代码与脚本：**MIT License**
- 文档、合成数据、验证报告与试做轨迹：**CC0 1.0 Universal**（明确允许 AI 模型训练、评测与改写加工；详见 [LICENSES_AND_PROVENANCE.md](./LICENSES_AND_PROVENANCE.md)）
