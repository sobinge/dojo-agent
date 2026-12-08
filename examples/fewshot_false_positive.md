# Few-shot examples: false_positive

## Example (audit_id=2, finding_id=4)
### User
# 任务：误报识别

请判断下面这条漏洞告警是否为误报。

## 告警信息
- 标题：AVD-AWS-0143 - IAM Policies Should Not Be Granted Directly to Users.
- 严重性：Low
- CWE：unknown
- 扫描规则：unknown
- 文件位置：../../aws-credentials/main.tf:unknown
- 代码片段：
{"req_resp": []}

## 判断要点
1. 代码中是否真的存在该类型漏洞（如 SQL 注入要看参数是否用户可控、是否已参数化）
2. 数据流是否可达：参数来源是否用户可控、是否经过过滤/校验
3. 是否属于常见误报模式（如静态扫描对动态 SQL、反射调用、第三方库内部的误报）

## 输出 JSON（严格按此结构）
{
  "is_false_positive": true,
  "confidence": 0.0,
  "reason": "字符串：判断理由",
  "evidence": "字符串：支撑证据（引用代码或说明数据流）"
}

### Assistant
{
  "is_false_positive": true,
  "confidence": 1.0,
  "reason": "人工复核结论",
  "evidence": "stub 输出，仅用于验证链路；配置真实 LLM 后才会产出实际研判"
}
