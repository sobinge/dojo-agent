# 任务：检测规则生成

请根据下面这条漏洞告警和参考知识，生成一条可落地、可验证的 Semgrep 检测规则。

## 告警信息
- 标题：{{title}}
- 严重性：{{severity}}
- CWE：{{cwe}}
- 来源工具：{{scanner}}
- 文件位置：{{file_path}}:{{line}}
- 扫描规则：{{rule}}
- 描述：{{description}}
- 代码片段：
{{code_snippet}}

## 参考知识（检索结果，仅供辅助，不得编造）
{{retrieved_context}}

## 生成要求
1. 规则必须针对告警对应的语言和漏洞类型，避免过度宽泛导致大量误报。
2. 规则 ID 使用小写字母、数字、点、下划线或连字符，长度 3-81。
3. 只生成一条 Semgrep 规则，放在 `rules` 列表中。
4. `positive_example` 必须能被规则命中；`negative_example` 必须不能命中。
5. 规则应包含明确的 `message`、`severity`、`languages` 和匹配逻辑。
6. 不要生成武器化 PoC，只生成检测规则和最小的正反示例。

## 输出 JSON（严格按此结构，不要输出其他内容）
{
  "rule_id": "example.rule-id",
  "language": "python",
  "message": "字符串：规则命中时的说明",
  "severity": "ERROR | WARNING | INFO",
  "yaml": "字符串：完整的 Semgrep YAML，包含 rules: 列表",
  "positive_example": "字符串：应被命中的最小代码片段",
  "negative_example": "字符串：不应被命中的最小代码片段",
  "reasoning": "字符串：规则设计理由与误报控制说明",
  "confidence": 0.0
}
