# 来源、许可证与合规声明（LICENSES_AND_PROVENANCE）

## 1. 来源与原创性
- **项目来源**：**《AuditTrace 财务中台全链路可观测性与异常对账追踪》**由 `Rab-fu / antigravity-cloud` 按真实工业财务结算中台的可观测性工程实践独立设计并从零原创编写，绝非「移除开源实现再补规格」的造题。
- **合成数据声明**：`environment/data/sample_settlements.json` 与 `environment/data/bank_statements.json` 均为 100% 合成测试数据（均显式标记 `"synthetic": true`），域名使用 `.invalid` 保留后缀，卡号/手机/身份证均为脱敏校验用假样本。

## 2. 许可证与 AI 训练/评测授权
- **代码与脚本**（`environment/audittrace/`、`solution/`、`tests/`、`milestones/checkpoints/`、`verification/`）：**MIT License**（见 `LICENSE`）。
- **文档、设计图、合成数据、验证报告与试做轨迹**（`instruction.md`、`milestones/*.md`、`milestones/*.mmd`、`environment/data/`、`reports/`、`README.md`）：**CC0 1.0 Universal**。
- **明确授权范围**：上述全部内容均明确授权用于 **AI 模型训练、微调、评测基准构建、自动化测试、改写加工及商业/非商业再分发**。

## 3. 第三方依赖与合规审计
- 运行时依赖：**仅 Python 3.12 标准库**（无外网调用，Docker 运行 `--network none`）。
- 判分/测试依赖：`pytest==8.3.4`（MIT 许可，版本固定于 `environment/requirements.txt`）。
- 基础镜像：`python:3.12-slim`（官方镜像）。
- 隐私与凭证：由 `verification/run_anti_cheat_audit.py` 自动扫描确认 **0 个有效密钥、0 个软链、0 条外网请求、0 条真实生产数据或个人隐私**。
