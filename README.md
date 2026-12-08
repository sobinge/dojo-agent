# Dojo Agent

> 基于 DefectDojo（ASOC）的 AI 漏洞研判 Agent：对聚合后的漏洞告警执行漏洞分析、告警去重、误报识别与风险归因，并将结构化结论回写平台，形成「检测 → 研判 → 复核 → 反馈」闭环。

Dojo Agent 通过 DefectDojo REST API 拉取 Finding，调用大模型完成四类研判，在置信度达标时自动回写 Note、标签、误报状态和重复关系；低置信度结论进入人工复核队列，并记录完整审计数据用于准确率统计和 Prompt 迭代。

## 功能截图

### AI 标签与研判状态

Finding 页面自动出现 `ai-analysis`、`ai-attribution`、`ai-false-positive`、`ai-triaged` 标签；误报结论会同步更新 Finding 状态。

![AI tags on finding](docs/images/finding-ai-tags.png)

### 误报研判 Note

DeepSeek 输出误报判定、置信度、理由和证据，并写回 DefectDojo。

![False positive note](docs/images/finding-ai-false-positive.png)

### 漏洞分析 Note

漏洞分析包含根因、影响、利用条件、严重性核对和修复建议。

![Vulnerability analysis note](docs/images/finding-ai-analysis.png)

## 核心能力

| 任务 | 命令 | 输出与回写 |
|---|---|---|
| 漏洞分析 | `analyze` | 根因、影响、利用条件、严重性核对、修复建议 → Finding Note + `ai-analysis` |
| 告警去重 | `dedup` | 同一 Test 内的重复分组 → 自动合并高置信度分组 |
| 误报识别 | `fp` | 误报判定、置信度、理由、证据 → `false_p` / `active` + Note + `ai-false-positive` |
| 风险归因 | `attribute` | 根因位置、根因类型、CWE、ATT&CK → Finding Note + `ai-attribution` |

工程能力：

- **强制 JSON 输出**：Pydantic Schema 校验，失败自动重试（默认 2 次）。
- **置信度门禁**：`confidence < CONFIDENCE_THRESHOLD` 只生成建议，不自动回写。
- **过程审计**：记录模型、Prompt 版本、输入哈希、输出 JSON、置信度、人工结论和时间戳。
- **效果评估**：统计研判准确率、误报漏判率和自动化率。
- **反馈优化**：导出判错样本为 few-shot 示例，用于下一轮 Prompt/模型优化。
- **多模型接入**：DeepSeek、OpenAI、vLLM、Ollama 等 OpenAI 兼容接口。

## 架构

```mermaid
flowchart LR
    DD[DefectDojo Findings] --> PB[Prompt Builder]
    PB --> LLM[LLM / DeepSeek]
    LLM --> V{JSON Schema 校验<br/>置信度门禁}
    V -->|>= 阈值且 --apply| WB[写回 DefectDojo]
    V -->|< 阈值| RV[人工复核队列]
    WB --> AU[SQLite 审计]
    RV --> AU
    AU --> MT[准确率 / 漏判率 / 自动化率]
    MT --> FS[few-shot 导出]
    FS --> PB
```

数据流：

1. 通过 `GET /api/v2/findings/` 拉取 Finding。
2. 组装 System Prompt 与任务模板，注入标题、严重性、CWE、文件位置、代码片段等上下文。
3. 调用 LLM，强制返回 JSON，并用 Pydantic 校验结构与枚举。
4. 置信度达标且指定 `--apply` 时写回 DefectDojo。
5. 记录审计数据；人工复核后统计指标并导出优化样本。

## 目录结构

```text
dojo-agent/
├── prompts/                 # System Prompt + 四类任务模板
│   ├── system.md
│   ├── analysis.md
│   ├── dedup.md
│   ├── false_positive.md
│   └── attribution.md
├── src/dojo_agent/
│   ├── config.py            # 环境变量 / .env 配置
│   ├── models.py            # Pydantic 输出 Schema 与一致性校验
│   ├── prompts.py           # 模板渲染与 Prompt 版本
│   ├── llm.py               # LLM 客户端、JSON 重试、限流退避
│   ├── defectdojo.py        # DefectDojo REST API 客户端
│   ├── audit.py             # SQLite 审计与人工复核
│   ├── metrics.py           # 准确率 / 误报漏判率
│   ├── triage.py            # 四类研判与回写策略
│   └── cli.py               # 命令行入口
├── tests/                   # 50 个离线单元测试
├── scripts/setup_secrets.sh # 安全写入密钥
├── examples/                # 示例 Finding 与演示脚本
├── docs/images/             # README 截图
├── Makefile
├── pyproject.toml
└── requirements.txt
```

## 快速开始

### 环境要求

- Python 3.10+
- 可访问的 DefectDojo 3.x 实例
- DeepSeek API Key（或任意 OpenAI 兼容模型服务）

### 安装

```bash
git clone https://github.com/sobinge/dojo-agent.git
cd dojo-agent

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
bash scripts/setup_secrets.sh
```

`setup_secrets.sh` 会提示输入：

1. DeepSeek API Key
2. DefectDojo URL（默认 `http://localhost:8080`）
3. DefectDojo API Token（留空则用用户名/密码自动获取）

脚本会把配置写入 `.env` 并设置权限为 `600`。

### 配置

| 变量 | 默认值 | 说明 |
|---|---|---|
| `DD_BASE_URL` | `http://localhost:8080` | DefectDojo 地址 |
| `DD_API_TOKEN` | 空 | DefectDojo API Token |
| `DD_REQUEST_TIMEOUT` | `30` | DefectDojo 请求超时（秒） |
| `LLM_PROVIDER` | `stub` | `deepseek` / `openai` / `vllm` / `ollama` / `stub` |
| `LLM_BASE_URL` | `https://api.deepseek.com/v1` | OpenAI 兼容接口地址 |
| `LLM_MODEL` | `deepseek-chat` | 模型名 |
| `LLM_API_KEY` | 空 | 模型 API Key |
| `LLM_JSON_MODE` | `true` | 是否请求 JSON mode |
| `LLM_TIMEOUT` | `120` | 模型请求超时（秒） |
| `CONFIDENCE_THRESHOLD` | `0.6` | 自动回写阈值 |
| `AUDIT_DB` | `./audit.db` | 审计数据库路径 |
| `MAX_DEDUP_FINDINGS` | `200` | 单次去重最多拉取的 Finding 数 |

DeepSeek 示例：

```dotenv
LLM_PROVIDER=deepseek
LLM_BASE_URL=https://api.deepseek.com/v1
LLM_MODEL=deepseek-chat
LLM_JSON_MODE=true
LLM_API_KEY=sk-...
```

### 连通性自检

```bash
make doctor
# 或
PYTHONPATH=src python3 -m dojo_agent doctor
```

输出示例：

```text
DefectDojo check: ok - reachable, sample_count=1
LLM check       : ok - model=deepseek-chat
```

## 使用

```bash
# 漏洞分析
PYTHONPATH=src python3 -m dojo_agent analyze --finding-id 1 --apply

# 误报识别（--apply 才会修改 false_p）
PYTHONPATH=src python3 -m dojo_agent fp --finding-id 1 --apply

# 告警去重（默认只建议；--apply 合并高置信度分组）
PYTHONPATH=src python3 -m dojo_agent dedup --test-id 1 --apply

# 风险归因
PYTHONPATH=src python3 -m dojo_agent attribute --finding-id 1 --apply

# 待人工复核（默认只列低置信度）
PYTHONPATH=src python3 -m dojo_agent review --task false_positive --limit 20

# 列出全部未复核记录
PYTHONPATH=src python3 -m dojo_agent review --all

# 记录人工结论
PYTHONPATH=src python3 -m dojo_agent resolve --audit-id 3 --label fp

# 准确率统计
PYTHONPATH=src python3 -m dojo_agent stats
PYTHONPATH=src python3 -m dojo_agent stats --task false_positive --json

# 导出判错样本（few-shot 优化）
PYTHONPATH=src python3 -m dojo_agent export --task false_positive --output fewshot_false_positive.md
```

通用参数：

```text
--env-file --json --dd-url --dd-token --provider
--llm-base-url --llm-api-key --model --threshold --audit-db
```

### 回写规则

| 任务 | 条件 | 动作 |
|---|---|---|
| `fp` | `is_false_positive=true` 且 `confidence >= threshold` 且 `--apply` | `PATCH {"false_p": true, "active": false}` + Note + 标签 |
| `fp` | 置信度不足 | 不写回，进入人工复核 |
| `analyze` / `attribute` | `confidence >= threshold` 且 `--apply` | Finding Note + 标签 |
| `dedup` | 分组 `confidence >= threshold` 且 `--apply` | `POST /findings/{dup}/original/{rep}/` |

示例分析 Note：

```text
[AI Triage][analysis][confidence=0.85][model=deepseek-chat][prompt=6d55fa36115e]
根因：模板文件通过外部 CDN 直接引用第三方脚本，未做本地托管或完整性校验。
影响：CDN 被劫持或投毒时，可能向访问者注入任意脚本。
利用条件：
- 需控制或劫持 CDN
- 页面未启用 SRI
严重性核对：Low -> Low（扫描器定级基本准确）
修复建议：本地托管依赖、增加 SRI、升级依赖版本并配置 CSP。
---
AI 辅助结论，需人工复核；不构成最终判定。
```

## DefectDojo 集成点

| 用途 | 接口 |
|---|---|
| 读取 Finding | `GET /api/v2/findings/{id}/` |
| 按 Test 拉取 | `GET /api/v2/findings/?test={id}` |
| 更新 Finding | `PATCH /api/v2/findings/{id}/` |
| 新增 Note | `POST /api/v2/findings/{id}/notes/` |
| 标记重复 | `POST /api/v2/findings/{dup}/original/{rep}/` |
| 获取 Token | `POST /api/v2/api-token-auth/` |

> 标记重复接口的结尾斜杠是必需的；DefectDojo 在 `APPEND_SLASH` 下无法对 POST 做重定向。

## 审计与指标

审计表 `triage_audit`（默认 `./audit.db`）：

| 字段 | 说明 |
|---|---|
| `task` | `analysis` / `false_positive` / `dedup` / `attribution` |
| `finding_id` / `test_id` | 关联对象 |
| `model` / `prompt_version` | 模型与 Prompt 版本 |
| `input_hash` | 输入快照哈希，可复算 |
| `output_json` | 模型结构化输出 |
| `confidence` / `threshold` | 置信度与门禁阈值 |
| `applied` / `needs_review` | 是否回写 / 是否待复核 |
| `human_label` | `fp` / `not_fp` / `agree` / `disagree` |
| `created_at` / `resolved_at` | 时间戳 |

指标定义：

- **研判准确率** = LLM 判断与人工结论一致数 / 已复核数
- **误报漏判率** = LLM 判「非误报」但人工判「误报」数 / 人工确认误报总数
- **自动化率** = `applied=true` 的记录数 / 总记录数

> 指标为 `None` 表示当前没有可用于计算的样本，不是 0%。

## 实测记录

本地 DefectDojo + DeepSeek `deepseek-chat` 验证结果：

| 任务 | 结果 |
|---|---|
| `doctor` | DefectDojo ok；DeepSeek ok |
| `analyze --finding-id 1 --apply` | confidence 0.85，写入 Note + `ai-analysis` |
| `fp --finding-id 1 --apply` | 判定误报，confidence 0.85，`false_p=true`、`active=false` |
| `fp --finding-id 4` | confidence 0.55，低于阈值，进入待复核 |
| `dedup --test-id 1 --apply` | confidence 0.85，Finding 2/3 合并到 1 |
| `attribute --finding-id 1 --apply --threshold 0.5` | CWE-829 / CWE-1104、T1195，写入 Note + `ai-attribution` |
| `review --all` | 正常列出全部未复核记录 |
| `stats` | 正常输出准确率 / 误报漏判率 |
| `export` | 正常生成 few-shot 文件 |

> 演示数据只人工复核了少量样本，指标仅用于验证统计链路，不代表模型整体效果。

## 设计说明

- **JSON 质量控制**：System Prompt 约束只输出 JSON，工程侧再次用 Pydantic 校验；失败时携带错误信息重试。
- **控制符清洗**：部分模型会在 JSON 中输出 `<|endoftext|>` 等控制符，解析前统一清除。
- **分页安全**：按服务端实际返回条数推进 offset，避免服务端限制 page size 时跳页。
- **限流与故障重试**：对 429/5xx 使用指数退避，并支持 `Retry-After`。
- **去重约束**：合并失败会记录首条错误并继续处理其他分组，避免单点失败中断整批。
- **不可信输入**：扫描结果按长度截断后再送入模型；生产环境应进一步脱敏并做 Prompt 注入防护。

## 已知限制

- 去重默认最多拉取 `MAX_DEDUP_FINDINGS=200` 条 Finding，超出需调大或分批处理。
- 重复合并受 DefectDojo 约束（同产品、dedup 作用域等）。
- 推荐 `deepseek-chat`（支持 JSON mode）；`deepseek-reasoner` 未验证，不建议用于严格 JSON 回写。
- 审计库为本地 SQLite，生产环境建议替换为 PostgreSQL 或审计平台。
- 模型结论仅作为人工研判的辅助，不自动替代最终判断。

## 开发与测试

```bash
make test
# 或
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

当前测试覆盖：

- Prompt 渲染与版本稳定性
- JSON 提取（纯 JSON、代码块、夹杂文本、控制符）
- Schema 校验失败重试、限流重试
- DefectDojo 分页
- 去重分组一致性
- 置信度门禁与写回调用
- 审计、人工结论校验、准确率与误报漏判率

CI 会在 push / pull request 时运行同一套测试。

## Roadmap

- [ ] 批量研判与定时任务
- [ ] 审计数据迁移到 PostgreSQL
- [ ] SARIF 结果直接入库
- [ ] 多模型路由与成本统计
- [ ] DefectDojo 页面内嵌研判入口

## 致谢

- [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) — ASOC / 漏洞管理平台
- [DeepSeek](https://www.deepseek.com/) — 大模型服务
