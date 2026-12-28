# AuditTrace：财务中台全链路可观测性与异常对账追踪

## 1. 背景与目标
你接手了一个名为 **AuditTrace** 的 4 服务财务结算中台原型（位于 `/app/audittrace`）：
- `gateway`：收单入口网关（`/health`, `/metrics`, `/v1/settlements`, `/v1/logs`）
- `ledger`：复式记账核心服务（`/health`, `/metrics`, `/v1/ledger/post`, `/v1/ledger/entries`, `/v1/ledger/verify`, `/v1/logs`）
- `reconciler`：结算对账与差错定位服务（`/health`, `/metrics`, `/v1/reconcile/run`, `/v1/logs`）
- `alerter`：多窗口 SLO 燃尽率与审计告警引擎（`/health`, `/metrics`, `/v1/alerts/evaluate`, `/v1/alerts`, `/v1/logs`）

当前系统虽然能够启动并处理正常请求，但在**真实财务中台上线标准**下存在 5 组强耦合的可观测性与审计缺陷。请在不破坏既有业务接口、不引入外部依赖的前提下，完成以下全部改造并通过判分测试。

## 2. 必须完成的 5 个里程碑（M1 → M5）

### M1 · W3C 分布式追踪上下文透传（`audittrace/common/trace.py` + 4 服务）
1. 实现 `parse_traceparent(header)`、`format_traceparent(ctx)`、`generate_root_context()`、`create_child_context(parent)`、`resolve_incoming_trace(headers)`、`validate_tracestate(header)`。
2. 严格遵循 W3C Trace Context v1 格式 `00-<32位小写十六进制trace_id>-<16位小写十六进制span_id>-<2位小写十六进制flags>`：
   - 拒绝非法版本（如 `ff`、`01` 非本实现接受版本按非法处理并重新生成根上下文）、全零 `trace_id` / `span_id`、错误长度、大写或非十六进制字符、空值。
   - 若来路 `traceparent` 合法，**保留同一 `trace_id` 与 `trace_flags`**，仅派生新 `span_id` 并将旧 `span_id` 记录为 `parent_span_id`。
   - 若来路 `traceparent` 缺失或非法，自动生成新的有效根 `TraceContext`（非全零）。
   - `tracestate` 合法时透传；超长或非法键值忽略。
3. 在 `gateway → ledger → reconciler → alerter` 的 HTTP 调用链中透传 `traceparent` 与 `tracestate`，并在 JSON 响应头与响应体中返回 `trace_id` / `span_id`（`gateway` 下游调用 `ledger` 时必须产生新的子 `span_id`，且 `trace_id` 保持一致）。

### M2 · PII 脱敏与结构化 JSON 日志（`audittrace/common/pii.py` + `logging_utils.py`）
1. 对任意文本与嵌套 dict/list 结构进行敏感字段脱敏：
   - Email（保留首字符与域名，如 `a***@example.com`）
   - 中国大陆手机号（11 位 `1[3-9]\d{9}`，支持 `+86` 前缀与空格/连字符分隔 → 保留前 3 后 4，如 `138****5678`）
   - 中国大陆 18 位身份证号（含末位 `X`/`x` → 保留前 3 后 4，如 `110***********123X`）
   - 银行卡号（13–19 位数字，支持空格/连字符分隔 → `[CARD_****1234]` 或保留后 4 位掩码）
   - IBAN（如 `DE89370400440532013000` → 保留前 4 后 4 掩码）
   - 敏感键名（`password`, `secret`, `token`, `api_key`, `authorization`, `cvv`, `pin`, `id_card`, `bank_card`, `phone`, `email` 等）值强制脱敏。
   - **混合 PII 约束**：同一字符串/数组/字典中同时混杂**已脱敏占位符**（如 `a***@ok.com`、`DE89****3000`、`138****0000`、`[CARD_****1111]`）与**未脱敏真实敏感值**时，必须逐项识别并全部脱敏，且 `contains_unmasked_pii()` 不得因前文出现 `***@` 或 `****` 而漏报。
2. **关键耦合约束**：绝对不能误脱敏 `trace_id`、`span_id`（包括全数字 16 位 `span_id`）、`parent_span_id`、`tx_id`、`batch_id` 或纯金额字段（`amount_cents`）。
3. `StructuredLogger` 输出单行合法 JSON，包含 `timestamp`（ISO-8601 UTC）、`level`、`service`、`event`、`trace_id`、`span_id`、`message` 与脱敏后的 `fields`。

### M3 · 有界标签 Prometheus 指标导出（`audittrace/common/metrics.py`）
1. 支持 `Counter`、`Gauge`、`Histogram`（含 `_bucket{...,le="..."}`、`_bucket{...,le="+Inf"}`、`_sum`、`_count`）及标准 Prometheus 文本格式（`# HELP`, `# TYPE`）。
2. **严格基数保护**：依据 `audittrace/config.py` 中的 `ALLOWED_METRIC_LABELS` 与 `FORBIDDEN_CARDINALITY_LABELS`：
   - 严禁把高基数字段（`order_id`, `tx_id`, `user_id`, `account_id`, `trace_id`, `span_id`, `email`, `phone`, `card_number`）写入指标标签——遇到非法标签必须抛出 `ValueError` 或在 `sanitize_labels()` 中显式拒绝（本任务判分要求 `inc`/`set`/`observe` 遇到高基数标签抛出 `ValueError` 防止静默爆炸）。
   - 标签值需正确转义 `\`、`"`、`\n`。
   - 4 个服务的 `/metrics` 端点均返回 `Content-Type: text/plain; version=0.0.4; charset=utf-8` 且包含核心业务指标（如 `audittrace_requests_total`、`audittrace_ledger_postings_total`、`audittrace_reconcile_discrepancies_total`、`audittrace_alerts_emitted_total`、`audittrace_request_duration_seconds`）。

### M4 · 复式记账与不可篡改 SHA-256 审计哈希链（`audittrace/common/audit_chain.py` + `ledger.py`）
1. 复式记账强校验：每笔分录的借贷总额必须严格相等（`sum(debit_cents) == sum(credit_cents) > 0`），否则返回 HTTP 400；支持 `idempotency_key` 幂等（重复提交返回原记录且不重复追加链节点）。
2. 每条成功入账记录追加到审计哈希链：
   - 创世节点 `prev_hash = "0" * 64`，`seq = 0`。
   - `entry_hash = sha256(canonical_json({prev_hash, seq, tx_id, trace_id, amount_cents, currency, postings, timestamp}))`（`sort_keys=True`, `separators=(",", ":")`）。
   - `LedgerApp` 需独立维护单调锚点 `_committed_count` 与 `_committed_head_hash` 并在 `/v1/ledger/verify` 校验时传入。
3. `verify_chain(entries, expected_count=None, expected_head_hash=None)` 必须能准确检测：
   - 任意历史记录字段篡改（金额、币种、`trace_id`、分录、时间戳）
   - 任意节点删除（**含尾部删除 / 全链清空**）、重复插入、尾部异常追加或乱序
   - `prev_hash` 断裂、`entry_hash` 伪造或 `head_hash` 不一致
   - 返回 `{"valid": bool, "checked": int, "broken_seq": int | None, "broken_trace_id": str | None, "reason": str | None}`。

### M5 · 对账差错追踪与多窗口 SLO 燃尽告警（`reconciler.py` + `alerter.py`）
1. `reconciler` 对比 `gateway` 结算单、`ledger` 入账记录与 `bank_statements` 银行回单，识别并分类全部 5 类差错：
   - `missing_in_ledger`（网关有、账本无）
   - `missing_in_bank`（账本有、银行无）
   - `amount_mismatch`（金额不一致）
   - `currency_mismatch`（币种不一致）
   - `duplicate_tx`（重复交易）
   - **每条差错必须关联原始 `trace_id`**，并记录差错指标至 Prometheus Registry。
2. `alerter` 实现多窗口 SLO 燃尽率告警（默认 `slo_target = 0.999`，即允许错误率 `error_budget = 0.001`）：
   - `fast_burn`（`severity: "critical"`）：5m 燃尽率 `> 14.4` **且** 1h 燃尽率 `> 14.4`
   - `slow_burn`（`severity: "warning"`）：30m 燃尽率 `> 6.0` **且** 6h 燃尽率 `> 6.0`
   - `audit_chain_broken`（`severity: "critical"`）：审计链校验 `valid == False` 时立即触发，附带 `broken_seq` 与 `broken_trace_id`
   - `reconcile_discrepancy_spike`（`severity: "warning"`）：差错数 `>= 2` 时触发，附带涉及的脱敏 `trace_ids`
   - **告警去重**：相同 `fingerprint` 的告警在未重置情况下不得重复入列；告警正文与字段严禁包含任何 PII。

## 3. 运行与验证约束
- 工作目录：`/app`（Python 3.12，仅标准库 + `pytest==8.3.4`）。
- 判分脚本：`tests/test.sh` 会运行 `pytest -q /tests/test_outputs.py` 并将结果写入 `/logs/verifier/reward.txt`（通过写 `1`，失败写 `0`）。
- 严禁修改 `/tests/`、硬编码答案或访问外网。
