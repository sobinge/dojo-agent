# Dojo Agent

> 基于 DefectDojo（ASOC）的 AI 漏洞研判 Agent：对聚合后的漏洞告警执行漏洞分析、告警去重、误报识别、风险归因和检测规则生成，并将结构化结论回写平台，形成「检测 → 研判 → 复核 → 反馈」闭环。

Dojo Agent 通过 DefectDojo REST API 拉取 Finding，结合本地安全知识库做 RAG 检索，调用大模型完成四类研判和规则生成。置信度达标的结论自动回写 Note、标签、误报状态和重复关系；低置信度结论进入人工复核队列，并记录完整审计数据用于准确率统计和 Prompt 迭代。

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

### RAG 检索增强

研判时自动检索本地知识库，并在 Note 中记录引用来源。

![RAG references in note](docs/images/finding-ai-rag.png)

### 检测规则生成

根据 Finding 和历史知识生成 Semgrep 规则，并做 YAML 静态校验与正反例验证。

![Rule generation](docs/images/rule-generation.png)

### 检测度量看板

资产覆盖率、误报率、MTTR 和工具类别覆盖，一键生成 HTML 看板。

![Detection metrics](docs/images/detection-metrics.png)

DefectDojo 自带的 Metrics 页面也可用于趋势查看。

![DefectDojo metrics](docs/images/defectdojo-metrics.png)

## 核心能力

| 能力 | 命令 | 说明 |
|---|---|---|
| 漏洞分析 | `analyze` | 根因、影响、利用条件、严重性核对、修复建议 → Note + `ai-analysis` |
| 告警去重 | `dedup` | 同一 Test 内的重复分组 → 自动合并高置信度分组 |
| 误报识别 | `fp` | 误报判定、置信度、理由、证据 → `false_p` / `active` + Note + `ai-false-positive` |
| 风险归因 | `attribute` | 根因位置、根因类型、CWE、ATT&CK → Note + `ai-attribution` |
| RAG 检索 | `rag` | BM25 检索本地安全知识库，自动注入研判 Prompt |
| 规则生成 | `rulegen` | 生成 Semgrep 规则，YAML 静态校验 + 正反例 + 可选 Semgrep 验证 |
| 检测度量 | `metrics` | 覆盖率、误报率、MTTR、工具类别覆盖，可生成 HTML 看板 |
| SCA 接入 | `sca` | 拉取/导入 Dependency-Track FPF，写入 DefectDojo |
| DAST / API | `dast` | 运行 ZAP baseline/API scan，或导入 ZAP XML 报告 |
| 通用导入 | `import` | 导入任意 DefectDojo 支持的扫描报告（SAST/DAST/SCA/API） |

工程能力：

- **强制 JSON 输出**：Pydantic Schema 校验，失败自动重试（默认 2 次）。
- **置信度门禁**：`confidence < CONFIDENCE_THRESHOLD` 只生成建议，不自动回写。
- **RAG 增强**：检索本地知识库（误报模式、严重性指引、修复手册、供应链风险等）并注入 Prompt。
- **规则生成闭环**：生成规则 → YAML 结构校验 → 正反例测试 → 可选 Semgrep 执行验证 → 落地文件。
- **过程审计**：记录模型、Prompt 版本、输入哈希、检索结果、输出 JSON、置信度、人工结论和时间戳。
- **效果评估**：统计研判准确率、误报漏判率和自动化率。
- **反馈优化**：导出判错样本为 few-shot 示例，用于下一轮 Prompt/模型优化。
- **多模型接入**：DeepSeek、OpenAI、vLLM、Ollama 等 OpenAI 兼容接口。
- **工具接入**：SAST、SCA、DAST、API 安全结果统一进入 DefectDojo。
- **检测度量**：覆盖率、误报率、MTTR、工具类别覆盖，支持 JSON 与 HTML 看板。

## 架构

```mermaid
flowchart LR
    EXT[SAST / DAST / SCA / API scans] --> DD[DefectDojo]
    DD --> PB[Prompt Builder]
    KB[Knowledge Base<br/>BM25 retrieval] --> PB
    PB --> LLM[LLM / DeepSeek]
    LLM --> V{JSON Schema<br/>置信度门禁}
    V -->|>= 阈值且 --apply| WB[写回 DefectDojo]
    V -->|< 阈值| RV[人工复核队列]
    WB --> AU[SQLite 审计]
    RV --> AU
    AU --> MT[准确率 / 漏判率 / 自动化率]
    MT --> FS[few-shot 导出]
    FS --> PB
    LLM --> RG[Semgrep 规则生成]
    RG --> VAL{YAML 校验<br/>正反例 / Semgrep}
    VAL --> GR[generated_rules/]
    DD --> MET[Detection Metrics<br/>coverage / FP rate / MTTR]
```

数据流：

1. 通过 `GET /api/v2/findings/` 拉取 Finding。
2. 用 Finding 的标题、描述、CWE、文件位置和代码片段检索本地知识库（BM25）。
3. 组装 System Prompt、任务模板和检索结果，调用 LLM。
4. 强制返回 JSON，并用 Pydantic 校验结构与枚举。
5. 置信度达标且指定 `--apply` 时写回 DefectDojo。
6. 规则生成任务额外执行 YAML 静态校验和正反例验证，通过后写入 `generated_rules/`。
7. SCA/DAST/API 结果通过 `sca`、`dast` 或通用 `import` 进入 DefectDojo。
8. 记录审计数据；人工复核后统计指标并导出优化样本。
9. `metrics` 汇总覆盖率、误报率、MTTR 和工具类别覆盖，可生成 HTML 看板。

## 目录结构

```text
dojo-agent/
├── prompts/                 # System Prompt + 五类任务模板
│   ├── system.md
│   ├── analysis.md
│   ├── dedup.md
│   ├── false_positive.md
│   ├── attribution.md
│   └── rule_generation.md
├── knowledge/               # RAG 本地知识库
│   ├── false-positive-patterns.md
│   ├── severity-guidance.md
│   ├── remediation-playbooks.md
│   ├── supply-chain-cdn.md
│   └── triage-workflow.md
├── src/dojo_agent/
│   ├── config.py            # 环境变量 / .env 配置
│   ├── models.py            # Pydantic 输出 Schema 与一致性校验
│   ├── prompts.py           # 模板渲染与 Prompt 版本
│   ├── rag.py               # BM25 知识库与检索
│   ├── llm.py               # LLM 客户端、JSON 重试、限流退避
│   ├── defectdojo.py        # DefectDojo REST API 客户端
│   ├── audit.py             # SQLite 审计与人工复核
│   ├── metrics.py           # 准确率 / 误报漏判率
│   ├── triage.py            # 四类研判与回写策略
│   ├── rulegen.py           # Semgrep 规则生成与验证
│   ├── detection_metrics.py # 覆盖率 / 误报率 / MTTR 看板
│   ├── integrations/        # Dependency-Track / ZAP 连接器
│   └── cli.py               # 命令行入口
├── tests/                   # 77 个离线单元测试
├── scripts/setup_secrets.sh # 安全写入密钥
├── examples/                # 示例 Finding、规则与扫描报告
├── docs/images/             # README 截图
├── docs/dashboard.html      # 检测度量看板示例
├── Makefile
├── pyproject.toml
└── requirements.txt
```

## 快速开始

### 环境要求

- Python 3.10+
- 可访问的 DefectDojo 3.x 实例
- DeepSeek API Key（或任意 OpenAI 兼容模型服务）
- 可选：Semgrep（用于规则的正反例执行验证）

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
| `RAG_ENABLED` | `true` | 是否启用知识库检索 |
| `RAG_TOP_K` | `3` | 每次检索返回的知识块数 |
| `KNOWLEDGE_DIR` | `./knowledge` | 知识库目录 |
| `RULE_OUTPUT_DIR` | `./generated_rules` | 生成规则输出目录 |
| `SEMGREP_BIN` | `semgrep` | Semgrep 可执行文件路径 |
| `DEPENDENCY_TRACK_URL` | 空 | Dependency-Track 地址（`sca --project-uuid`） |
| `DEPENDENCY_TRACK_API_KEY` | 空 | Dependency-Track API Key |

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
RAG check       : ok - documents=5 chunks=5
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

# 知识库检索
PYTHONPATH=src python3 -m dojo_agent rag --stats
PYTHONPATH=src python3 -m dojo_agent rag --query "CDN SRI supply chain" --top-k 3

# 生成并校验 Semgrep 规则
PYTHONPATH=src python3 -m dojo_agent rulegen --finding-id 1
PYTHONPATH=src python3 -m dojo_agent rulegen --finding-id 1 --no-write

# SCA：Dependency-Track（文件或 API 拉取）
PYTHONPATH=src python3 -m dojo_agent sca --file examples/dependency_track_sample.json --product-name DVWA
PYTHONPATH=src python3 -m dojo_agent sca --project-uuid <uuid> --product-name DVWA

# DAST / API：ZAP 扫描或导入报告
PYTHONPATH=src python3 -m dojo_agent dast --target http://host.docker.internal:8080 --product-name DVWA
PYTHONPATH=src python3 -m dojo_agent dast --report examples/zap_sample.xml --product-name DVWA
PYTHONPATH=src python3 -m dojo_agent dast --mode api --spec http://host.docker.internal:8080/api/v2/openapi.json --product-name DVWA

# 通用导入（例如 Burp REST API）
PYTHONPATH=src python3 -m dojo_agent import --scan-type "Burp REST API" --file examples/burp_api_sample.json --product-name DVWA

# 检测度量与 HTML 看板
PYTHONPATH=src python3 -m dojo_agent metrics
PYTHONPATH=src python3 -m dojo_agent metrics --html docs/dashboard.html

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
| `rulegen` | YAML 静态校验通过 | 写入 `RULE_OUTPUT_DIR/<rule_id>.yaml` |

## RAG 检索增强

知识库位于 `knowledge/`，使用 BM25 做本地检索，不依赖外部向量服务：

- `false-positive-patterns.md`：规则/技术栈不匹配、测试数据、不可达代码等误报模式
- `severity-guidance.md`：CVSS、EPSS、暴露面、可达性、业务权重
- `remediation-playbooks.md`：注入、XSS、SSRF、越权、凭据、供应链修复建议
- `supply-chain-cdn.md`：CDN、SRI、CSP、依赖锁定
- `triage-workflow.md`：去重、误报、风险分级、人工复核、闭环流程

检索流程：

1. 用 Finding 的标题、描述、CWE、规则 ID、文件路径和代码片段构造查询。
2. BM25 返回 Top-K 知识块。
3. 知识块注入任务 Prompt 的「参考知识」区域。
4. 检索来源和分数写入审计表，并在 Note 的「参考知识」行中展示。

## 规则生成与校验

`rulegen` 根据 Finding 和 RAG 检索结果生成一条 Semgrep 规则：

1. LLM 输出 `rule_id`、`language`、`severity`、完整 YAML、正例、反例和设计理由。
2. **静态校验**：YAML 可解析、`rules` 恰好一条、必需字段完整、ID/语言/严重性合法、包含匹配逻辑。
3. **正反例验证**：安装了 Semgrep 时，自动运行规则，确认正例命中、反例不命中；未安装时标记为 `semgrep_ok=null`。
4. 校验通过后写入 `generated_rules/<rule_id>.yaml`，并记录审计。

示例规则见 [examples/generated_rule.yaml](examples/generated_rule.yaml)。

## 检测度量

`metrics` 从 DefectDojo 拉取 Finding、Test、Engagement 和 Product，计算：

- **资产覆盖率**：有 Test 的 Product / 全部 Product
- **误报率**：`false_p` / 全部 Finding
- **重复率**：`duplicate` / 全部 Finding
- **MTTR**：已缓解、非误报、非重复 Finding 的平均修复天数
- **工具类别覆盖**：SAST / DAST / SCA / API 四类测试类型覆盖情况
- **严重性分布**：Critical / High / Medium / Low / Info 数量

```bash
PYTHONPATH=src python3 -m dojo_agent metrics
PYTHONPATH=src python3 -m dojo_agent metrics --json
PYTHONPATH=src python3 -m dojo_agent metrics --html docs/dashboard.html
```

示例看板：[docs/dashboard.html](docs/dashboard.html)。

## SCA 接入（Dependency-Track）

`sca` 支持两种模式：

1. **文件导入**：读取 Dependency-Track Finding Packaging Format（FPF）JSON，转换为 DefectDojo 支持的
   `Dependency Track Finding Packaging Format (FPF) Export` 格式并导入。
2. **API 拉取**：通过 `/api/v1/finding/project/{uuid}` 拉取项目 Finding，再导入 DefectDojo。

```bash
# 文件导入
PYTHONPATH=src python3 -m dojo_agent sca \
  --file examples/dependency_track_sample.json \
  --product-name DVWA --product-type-name Demo \
  --engagement-name SecOps-SCA

# API 拉取
export DEPENDENCY_TRACK_URL=https://dependency-track.example.com
export DEPENDENCY_TRACK_API_KEY=...
PYTHONPATH=src python3 -m dojo_agent sca \
  --project-uuid <project-uuid> \
  --product-name DVWA --product-type-name Demo
```

## DAST 与 API 安全（ZAP）

`dast` 支持：

- **Baseline 扫描**：通过 Docker 运行 `zap-baseline.py`，生成 XML 报告并导入。
- **API 扫描**：通过 Docker 运行 `zap-api-scan.py`，使用 OpenAPI 规范生成 API 扫描报告。
- **报告导入**：直接导入已有的 ZAP XML 报告，不重新扫描。
- **通用 API 报告**：通过 `import` 导入 Burp REST API、GraphQL 等 API 安全结果。

```bash
# Baseline
PYTHONPATH=src python3 -m dojo_agent dast \
  --target http://host.docker.internal:8080 \
  --product-name DVWA --product-type-name Demo

# API scan（OpenAPI）
PYTHONPATH=src python3 -m dojo_agent dast --mode api \
  --spec http://host.docker.internal:8080/api/v2/openapi.json \
  --target http://host.docker.internal:8080 \
  --product-name DVWA --product-type-name Demo

# 导入已有报告
PYTHONPATH=src python3 -m dojo_agent dast \
  --report examples/zap_sample.xml \
  --product-name DVWA --product-type-name Demo
```

> ZAP 运行器需要 Docker；未安装 Docker 时可直接使用 `--report` 导入已有 XML。
> API 安全的深度认证/业务流测试仍需结合目标接口规范和测试账号补充。

## 工具覆盖

| 类别 | 示例工具 / 报告 | 接入方式 |
|---|---|---|
| SAST | Semgrep、SonarQube、Checkmarx、CodeQL、Fortify | `import` / DefectDojo 原生 parser |
| SCA | Dependency-Track、Trivy、Snyk、Grype、Black Duck | `sca` / `import` |
| DAST | ZAP、Burp、Acunetix、Nuclei | `dast` / `import` |
| API 安全 | Burp REST API、GraphQL、ZAP API scan | `dast --mode api` / `import` |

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
| `task` | `analysis` / `false_positive` / `dedup` / `attribution` / `rulegen` |
| `finding_id` / `test_id` | 关联对象 |
| `model` / `prompt_version` | 模型与 Prompt 版本 |
| `input_hash` | 输入快照哈希，可复算 |
| `retrieved_json` | RAG 检索结果（来源、标题、分数） |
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
| `doctor` | DefectDojo ok；DeepSeek ok；RAG 5 个文档 |
| `analyze --finding-id 1 --apply` | confidence 0.82，写入 Note + `ai-analysis`，Note 含 RAG 引用 |
| `fp --finding-id 1 --apply` | 判定误报，confidence 0.85，`false_p=true`、`active=false` |
| `fp --finding-id 4` | confidence 0.55，低于阈值，进入待复核 |
| `dedup --test-id 1 --apply` | confidence 0.85，Finding 2/3 合并到 1 |
| `attribute --finding-id 1 --apply --threshold 0.5` | CWE-829 / CWE-1104、T1195，写入 Note + `ai-attribution` |
| `rag --query "CDN SRI supply chain"` | Top-1 命中 `supply-chain-cdn.md` |
| `rulegen --finding-id 1` | 生成 `sast.supply-chain.cdn-script-reference`，静态校验通过 |
| `review --all` | 正常列出全部未复核记录 |
| `stats` | 正常输出准确率 / 误报漏判率 |
| `export` | 正常生成 few-shot 文件 |
| `sca --file` | 导入 Dependency-Track 样例，新增 1 条 SCA Finding |
| `dast --report` | 导入 ZAP 样例，新增 19 条 DAST Finding |
| `import --scan-type "Burp REST API"` | 新增 5 条 API 安全 Finding |
| `metrics` | 资产覆盖率 100%、误报率 3.9%、MTTR 37.09 天、工具类别覆盖 100% |
| `metrics --html` | 生成 `docs/dashboard.html` 看板 |

> 演示数据只人工复核了少量样本，指标仅用于验证统计链路，不代表模型整体效果。

## 设计说明

- **JSON 质量控制**：System Prompt 约束只输出 JSON，工程侧再次用 Pydantic 校验；失败时携带错误信息重试。
- **控制符清洗**：部分模型会在 JSON 中输出 `<|endoftext|>` 等控制符，解析前统一清除。
- **RAG**：本地 BM25 检索，零外部依赖；检索结果写入审计并在 Note 中标注来源。
- **规则校验**：YAML 结构校验始终执行；Semgrep 可用时额外跑正反例，避免只生成不验证。
- **分页安全**：按服务端实际返回条数推进 offset，避免服务端限制 page size 时跳页。
- **限流与故障重试**：对 429/5xx 使用指数退避，并支持 `Retry-After`。
- **去重约束**：合并失败会记录首条错误并继续处理其他分组，避免单点失败中断整批。
- **工具接入**：SCA 通过 Dependency-Track FPF 转换后导入；DAST/API 通过 ZAP XML 或通用 `import` 接入。
- **检测度量**：覆盖率、误报率、MTTR 和工具类别覆盖从 DefectDojo API 实时计算，可输出 JSON 或 HTML。
- **不可信输入**：扫描结果按长度截断后再送入模型；生产环境应进一步脱敏并做 Prompt 注入防护。

## 已知限制

- RAG 使用 BM25 词法检索，不是向量语义检索；可替换为 embedding + 向量库。
- 去重默认最多拉取 `MAX_DEDUP_FINDINGS=200` 条 Finding，超出需调大或分批处理。
- 重复合并受 DefectDojo 约束（同产品、dedup 作用域等）。
- 未安装 Semgrep 时，规则只做静态校验，不做正反例执行验证。
- 生成的规则需要人工复核后再进入生产规则库，不自动部署。
- Dependency-Track API 拉取需要可达实例和 API Key；仓库演示使用 FPF 样例文件。
- ZAP 运行器需要 Docker；仓库演示使用样例报告导入，真实扫描效果取决于目标与认证配置。
- 工具类别覆盖基于 Test Type 分类，不等同于完整的 API 安全架构评审或认证/业务流测试。
- MTTR 演示包含一条历史扫描数据，样本量小，不代表长期趋势。
- 推荐 `deepseek-chat`（支持 JSON mode）；`deepseek-reasoner` 未验证，不建议用于严格 JSON 回写。
- 审计库为本地 SQLite，生产环境建议替换为 PostgreSQL 或审计平台。
- 模型结论仅作为人工研判的辅助，不自动替代最终判断。

## 开发与测试

```bash
make test
# 或
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

当前 **77 个测试**覆盖：

- Prompt 渲染与版本稳定性
- JSON 提取（纯 JSON、代码块、夹杂文本、控制符）
- Schema 校验失败重试、限流重试
- DefectDojo 分页
- RAG 分词、BM25 排序、上下文格式化
- Semgrep 规则 YAML 校验、生成服务、审计
- Detection metrics 计算、看板渲染
- Dependency-Track / ZAP 连接器与导入
- 通用扫描报告导入与 CLI 参数
- 去重分组一致性
- 置信度门禁与写回调用
- 审计、人工结论校验、准确率与误报漏判率

CI 会在 push / pull request 时运行同一套测试。

## Roadmap

- [x] SCA 接入（Dependency-Track）
- [x] DAST / API 接入（ZAP baseline / API scan）
- [x] 检测度量看板（覆盖率 / 误报率 / MTTR / 工具覆盖）
- [ ] Embedding / 向量库替换 BM25
- [ ] API 深度扫描（认证、业务流、越权场景）
- [ ] 批量研判与定时任务
- [ ] 审计数据迁移到 PostgreSQL
- [ ] SARIF 结果直接入库
- [ ] 多模型路由与成本统计
- [ ] DefectDojo 页面内嵌研判入口

## 致谢

- [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) — ASOC / 漏洞管理平台
- [DeepSeek](https://www.deepseek.com/) — 大模型服务
