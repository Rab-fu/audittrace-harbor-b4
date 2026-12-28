# AuditTrace 5 里程碑拆解与检查点（MILESTONES）

本任务为真实强耦合的 **Ultra Long Horizon** 财务中台可观测性工程，按依赖关系拆解为 **5 个里程碑**（预估人类资深工程师总耗时 8–14 小时）：

| 里程碑 | 目标与核心文件 | 依赖前置 | 预计工时 | 独立检查点 |
| --- | --- | --- | :---: | --- |
| **M1** | W3C `traceparent` / `tracestate` 严格解析、校验与 4 服务子 span 派生透传（`common/trace.py`） | 无 | 1.5–2h | `milestones/checkpoints/test_m1_trace_propagation.py` |
| **M2** | 全类型 PII 脱敏（Email/手机/身份证/银行卡/IBAN/敏感键）且**保留** `trace_id`/`span_id`/金额 + 结构化 JSON 日志（`common/pii.py`, `common/logging_utils.py`） | M1 | 1.5–2.5h | `milestones/checkpoints/test_m2_pii_structured_logging.py` |
| **M3** | 有界标签 Prometheus 指标注册表与文本导出（拦截高基数/PII 标签 + 转义 + Histogram `+Inf`/`_sum`/`_count`）（`common/metrics.py`） | M1, M2 | 1.5–2h | `milestones/checkpoints/test_m3_bounded_prometheus_metrics.py` |
| **M4** | 复式记账借贷平衡、幂等键与不可篡改 SHA-256 审计哈希链及篡改/删除/乱序定位（`common/audit_chain.py`, `services/ledger.py`） | M1, M3 | 2–3h | `milestones/checkpoints/test_m4_audit_hash_chain.py` |
| **M5** | 3 方对账 5 类差错 `trace_id` 关联 + 多窗口 SLO 燃尽告警 + 去重 + 告警零 PII（`services/reconciler.py`, `services/alerter.py`） | M1, M2, M3, M4 | 2–4h | `milestones/checkpoints/test_m5_reconcile_and_slo_alerts.py` |

## 执行说明
- 运行 `python3 milestones/checkpoint_runner.py` 可逐项验证 M1→M5 检查点并输出 JSON 报告至 `reports/milestones_report.json`。
- **关键工程耦合**：
  - 若 M2 的正则或敏感键误伤 `trace_id` / `span_id`，会同时击穿 M1 追踪关联与 M4 审计链 `broken_trace_id` 定位。
  - 若 M3 允许 `trace_id` 或 `order_id` 进入指标标签，将引发高基数爆炸并直接失败。
  - 若 M4 未做规范化 `canonical_json` 或漏检 `seq` 连续性，M5 无法在篡改发生时精确发出 `audit_chain_broken` 告警。
