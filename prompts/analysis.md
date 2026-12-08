# 任务：漏洞分析

请对下面这条漏洞告警做深度分析。

## 告警信息
- 标题：{{title}}
- 严重性：{{severity}}
- CWE：{{cwe}}
- 来源工具：{{scanner}}
- 文件位置：{{file_path}}:{{line}}
- 描述：{{description}}
- 代码片段：
{{code_snippet}}

## 参考知识（检索结果，仅供辅助，不得编造）
{{retrieved_context}}

## 分析要求
1. root_cause：结合代码片段分析漏洞产生的根本原因（要具体到代码逻辑，不要泛泛而谈）
2. impact：评估成功利用后的实际影响（数据、权限、可用性）
3. exploit_condition：列出可利用的前置条件（如：需登录、需特定配置、需外网可达、需管理员权限）
4. severity_check：判断扫描器给的严重性是否准确，若偏高/偏低给出修正建议
5. remediation：给出具体、可落地的修复建议（含代码层面的修改方向）

## 输出 JSON（严格按此结构，不要输出其他内容）
{
  "root_cause": "字符串：根本原因",
  "impact": "字符串：实际影响",
  "exploit_condition": ["字符串数组：前置条件"],
  "severity_check": {
    "original": "{{severity}}",
    "suggested": "Critical | High | Medium | Low | Info",
    "reason": "字符串：调整理由"
  },
  "remediation": "字符串：修复建议",
  "confidence": 0.0
}
