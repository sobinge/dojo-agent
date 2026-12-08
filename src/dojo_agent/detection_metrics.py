from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

CATEGORY_KEYWORDS = {
    "SAST": (
        "semgrep",
        "sonar",
        "checkmarx",
        "fortify",
        "codeql",
        "bandit",
        "veracode",
        "coverity",
        "snyk code",
    ),
    "DAST": (
        "zap",
        "burp",
        "acunetix",
        "nuclei",
        "netsparker",
        "wapiti",
        "invicti",
        "qualys webapp",
    ),
    "SCA": (
        "trivy",
        "dependency",
        "snyk",
        "grype",
        "blackduck",
        "mend",
        "xray",
        "anchore",
        "jfrog",
        "oss index",
    ),
    "API": (
        "api",
        "graphql",
        "openapi",
        "postman",
        "42crunch",
    ),
}


def classify_test_type(test_type: str | None) -> str:
    name = (test_type or "").lower()
    if not name:
        return "Other"
    for category in ("API", "DAST", "SCA", "SAST"):
        if any(keyword in name for keyword in CATEGORY_KEYWORDS[category]):
            return category
    return "Other"


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 4)


def _parse_moment(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        moment = value
    else:
        text = str(value)
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def compute_detection_metrics(
    findings: list[dict[str, Any]],
    products: list[dict[str, Any]],
    tests: list[dict[str, Any]],
    engagements: list[dict[str, Any]],
) -> dict[str, Any]:
    engagement_to_product = {
        engagement.get("id"): engagement.get("product") for engagement in engagements
    }
    scanned_products = {
        engagement_to_product.get(test.get("engagement"))
        for test in tests
        if engagement_to_product.get(test.get("engagement")) is not None
    }
    product_ids = {product.get("id") for product in products}

    total = len(findings)
    false_positive = sum(1 for finding in findings if finding.get("false_p"))
    duplicates = sum(1 for finding in findings if finding.get("duplicate"))
    active = sum(1 for finding in findings if finding.get("active"))

    mttr_samples: list[float] = []
    for finding in findings:
        if not finding.get("is_mitigated") or finding.get("false_p") or finding.get("duplicate"):
            continue
        found = _parse_moment(finding.get("date") or finding.get("created"))
        mitigated = _parse_moment(finding.get("mitigated"))
        if found and mitigated and mitigated >= found:
            mttr_samples.append((mitigated - found).total_seconds() / 86400)

    test_types = sorted(
        {
            finding.get("test_type_name")
            for finding in findings
            if finding.get("test_type_name")
        },
    )
    categories = sorted(
        {classify_test_type(test_type) for test_type in test_types} - {"Other"},
    )
    severity = Counter(finding.get("severity") or "Unknown" for finding in findings)

    return {
        "assets": {
            "total": len(product_ids),
            "scanned": len(scanned_products & product_ids),
            "coverage": _ratio(len(scanned_products & product_ids), len(product_ids)),
        },
        "findings": {
            "total": total,
            "active": active,
            "false_positive": false_positive,
            "duplicate": duplicates,
            "false_positive_rate": _ratio(false_positive, total),
            "duplicate_rate": _ratio(duplicates, total),
        },
        "mttr_days": {
            "average": round(sum(mttr_samples) / len(mttr_samples), 2) if mttr_samples else None,
            "sample": len(mttr_samples),
        },
        "tools": {
            "test_types": test_types,
            "categories": categories,
            "category_coverage": _ratio(len(categories), len(CATEGORY_KEYWORDS)),
        },
        "severity": dict(sorted(severity.items())),
    }


def _percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def render_dashboard(metrics: dict[str, Any]) -> str:
    assets = metrics["assets"]
    findings = metrics["findings"]
    mttr = metrics["mttr_days"]
    tools = metrics["tools"]
    severity_rows = "".join(
        f"<tr><td>{name}</td><td>{count}</td></tr>"
        for name, count in metrics["severity"].items()
    )
    tool_types = "".join(f"<li>{item}</li>" for item in tools["test_types"]) or "<li>无</li>"
    categories = "、".join(tools["categories"]) or "无"

    return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>Dojo Agent — Detection Metrics</title>
<style>
  body {{ margin:0; background:#0d1117; color:#e6edf3; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; }}
  .wrap {{ max-width:1180px; margin:0 auto; padding:32px; }}
  h1 {{ font-size:24px; margin:0 0 4px; }}
  .sub {{ color:#8b949e; margin-bottom:24px; }}
  .cards {{ display:grid; grid-template-columns:repeat(4,1fr); gap:16px; }}
  .card {{ background:#161b22; border:1px solid #30363d; border-radius:10px; padding:18px; }}
  .label {{ color:#8b949e; font-size:13px; }}
  .value {{ font-size:30px; font-weight:700; color:#7ee787; margin-top:8px; }}
  .hint {{ color:#8b949e; font-size:12px; margin-top:6px; }}
  .grid {{ display:grid; grid-template-columns:1fr 1fr; gap:16px; margin-top:16px; }}
  h2 {{ font-size:16px; margin:0 0 10px; }}
  table {{ width:100%; border-collapse:collapse; }}
  td {{ padding:6px 0; border-bottom:1px solid #21262d; }}
  td:last-child {{ text-align:right; color:#7ee787; }}
  ul {{ margin:0; padding-left:18px; line-height:1.8; }}
</style></head><body><div class="wrap">
<h1>Detection Metrics</h1>
<div class="sub">DefectDojo findings aggregated by Dojo Agent</div>
<div class="cards">
  <div class="card"><div class="label">资产覆盖率</div><div class="value">{_percent(assets["coverage"])}</div><div class="hint">{assets["scanned"]} / {assets["total"]} assets scanned</div></div>
  <div class="card"><div class="label">误报率</div><div class="value">{_percent(findings["false_positive_rate"])}</div><div class="hint">{findings["false_positive"]} / {findings["total"]} findings</div></div>
  <div class="card"><div class="label">MTTR</div><div class="value">{mttr["average"] if mttr["average"] is not None else "n/a"}</div><div class="hint">days, sample={mttr["sample"]}</div></div>
  <div class="card"><div class="label">工具类别覆盖</div><div class="value">{_percent(tools["category_coverage"])}</div><div class="hint">{categories}</div></div>
</div>
<div class="grid">
  <div class="card"><h2>Severity</h2><table>{severity_rows or "<tr><td colspan=2>无</td></tr>"}</table></div>
  <div class="card"><h2>Sources</h2><ul>{tool_types}</ul></div>
</div>
</div></body></html>"""
