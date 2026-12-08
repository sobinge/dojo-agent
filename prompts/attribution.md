# 任务：风险归因

请对下面这条漏洞告警做风险归因，定位根因并完成分类映射。

## 告警信息
- 标题：{{title}}
- CWE：{{cwe}}
- 文件位置：{{file_path}}:{{line}}
- 描述：{{description}}
- 代码片段：
{{code_snippet}}

## 参考知识（检索结果，仅供辅助，不得编造）
{{retrieved_context}}

## 输出 JSON（严格按此结构）
{
  "root_cause_location": "字符串：根因位置（文件:行号，未知写 unknown）",
  "root_cause_type": "code_defect | config_error | dependency_vuln | business_logic | unknown",
  "cwe_mapping": ["CWE-89"],
  "attack_technique": "字符串：对应 ATT&CK 技术编号（如 T1190，未知写 unknown）",
  "confidence": 0.0
}
