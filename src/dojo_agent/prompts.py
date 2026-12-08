from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

TASK_FILES = {
    "analysis": "analysis.md",
    "dedup": "dedup.md",
    "false_positive": "false_positive.md",
    "attribution": "attribution.md",
    "rule_generation": "rule_generation.md",
}

PLACEHOLDER_RE = re.compile(r"\{\{\s*([A-Za-z0-9_]+)\s*\}\}")
SNIPPET_KEYS = (
    "sast_source_object",
    "sast_sink_object",
    "payload",
    "request_response",
)


def load_prompt(filename: str, prompt_dir: Path) -> str:
    path = prompt_dir / filename
    if not path.is_file():
        raise FileNotFoundError(f"prompt not found: {path}")
    return path.read_text(encoding="utf-8")


def prompt_version(prompt_dir: Path) -> str:
    digest = hashlib.sha256()
    for filename in ["system.md", *TASK_FILES.values()]:
        digest.update(load_prompt(filename, prompt_dir).encode("utf-8"))
        digest.update(b"\0")
    return digest.hexdigest()[:12]


def render(template: str, variables: dict[str, Any]) -> str:
    missing: set[str] = set()

    def replace(match: re.Match) -> str:
        key = match.group(1)
        if key not in variables:
            missing.add(key)
            return match.group(0)
        return str(variables[key])

    rendered = PLACEHOLDER_RE.sub(replace, template)
    if missing:
        raise KeyError(f"missing prompt variables: {', '.join(sorted(missing))}")
    return rendered


def _as_text(value: Any, default: str = "unknown", limit: int = 4000) -> str:
    if value is None or value == "":
        return default
    if isinstance(value, str):
        text = value.strip()
    else:
        text = json.dumps(value, ensure_ascii=False)
    if not text:
        return default
    return text[:limit]


def _code_snippet(finding: dict[str, Any]) -> str:
    for key in SNIPPET_KEYS:
        value = finding.get(key)
        if value:
            return _as_text(value, limit=4000)
    description = finding.get("description")
    if description:
        return _as_text(description, limit=1500)
    return "unknown"


def finding_to_vars(finding: dict[str, Any]) -> dict[str, str]:
    cwe = finding.get("cwe")
    cwe_text = f"CWE-{int(cwe)}" if cwe not in (None, "", 0, "0") else "unknown"
    line = finding.get("line")
    return {
        "title": _as_text(finding.get("title")),
        "severity": _as_text(finding.get("severity")),
        "cwe": cwe_text,
        "scanner": _as_text(finding.get("test_type_name"), default="unknown"),
        "file_path": _as_text(finding.get("file_path")),
        "line": str(line) if line not in (None, "") else "unknown",
        "description": _as_text(finding.get("description"), limit=3000),
        "code_snippet": _code_snippet(finding),
        "rule": _as_text(finding.get("vuln_id_from_tool"), default="unknown"),
    }


def compact_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "id": finding.get("id"),
            "title": finding.get("title"),
            "cwe": finding.get("cwe"),
            "file_path": finding.get("file_path"),
            "line": finding.get("line"),
            "severity": finding.get("severity"),
            "rule": finding.get("vuln_id_from_tool"),
        }
        for finding in findings
    ]


def build_messages(
    task: str,
    variables: dict[str, Any],
    prompt_dir: Path,
) -> list[dict[str, str]]:
    if task not in TASK_FILES:
        raise ValueError(f"unknown task: {task}")
    system = load_prompt("system.md", prompt_dir)
    template = load_prompt(TASK_FILES[task], prompt_dir)
    variables = {"retrieved_context": "无", **variables}
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": render(template, variables)},
    ]
