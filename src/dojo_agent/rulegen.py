from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .audit import AuditStore
from .config import Config
from .defectdojo import DefectDojoClient
from .llm import LLM, run_structured
from .models import RuleGenResult
from .prompts import build_messages, finding_to_vars, prompt_version
from .rag import KnowledgeBase, build_query, format_context, reference_summary
from .triage import Outcome

LANGUAGE_EXTENSIONS = {
    "python": ".py",
    "javascript": ".js",
    "typescript": ".ts",
    "java": ".java",
    "go": ".go",
    "php": ".php",
    "ruby": ".rb",
    "csharp": ".cs",
    "kotlin": ".kt",
    "scala": ".scala",
    "swift": ".swift",
    "rust": ".rs",
    "c": ".c",
    "cpp": ".cpp",
    "generic": ".txt",
}


@dataclass
class ValidationResult:
    static_ok: bool
    errors: list[str] = field(default_factory=list)
    semgrep_ok: bool | None = None
    semgrep_output: str = ""
    output_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "static_ok": self.static_ok,
            "errors": self.errors,
            "semgrep_ok": self.semgrep_ok,
            "semgrep_output": self.semgrep_output,
            "output_path": self.output_path,
        }


def clean_rule_yaml(yaml_text: str) -> str:
    text = yaml_text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    return text.strip()


def validate_rule_yaml(yaml_text: str, expected_id: str, expected_language: str) -> list[str]:
    errors: list[str] = []
    try:
        data = yaml.safe_load(clean_rule_yaml(yaml_text))
    except yaml.YAMLError as exc:
        return [f"YAML parse error: {exc}"]
    if not isinstance(data, dict):
        return ["rule YAML must be a mapping with a top-level 'rules' key"]
    rules = data.get("rules")
    if not isinstance(rules, list) or len(rules) != 1:
        return ["rule YAML must contain exactly one item under 'rules'"]
    rule = rules[0]
    if not isinstance(rule, dict):
        return ["rules[0] must be a mapping"]

    for key in ("id", "message", "severity", "languages"):
        if key not in rule:
            errors.append(f"missing required key: {key}")
    if rule.get("id") != expected_id:
        errors.append(f"rule id mismatch: expected {expected_id}, got {rule.get('id')}")
    if not isinstance(rule.get("message"), str) or not str(rule.get("message")).strip():
        errors.append("message must be a non-empty string")
    severity = str(rule.get("severity", "")).upper()
    if severity not in {"ERROR", "WARNING", "INFO"}:
        errors.append("severity must be ERROR, WARNING or INFO")
    languages = rule.get("languages")
    if not isinstance(languages, list) or not languages:
        errors.append("languages must be a non-empty list")
    elif expected_language not in languages:
        errors.append(f"languages must include {expected_language}")
    match_keys = {
        "pattern",
        "patterns",
        "pattern-either",
        "pattern-regex",
        "pattern-sources",
        "pattern-sinks",
    }
    if not match_keys.intersection(rule):
        errors.append("rule must define pattern, patterns, pattern-either, pattern-regex, pattern-sources or pattern-sinks")
    return errors


def run_semgrep(
    yaml_text: str,
    positive_example: str,
    negative_example: str,
    language: str,
    binary: str = "semgrep",
    timeout: int = 60,
) -> tuple[bool | None, str]:
    resolved = shutil.which(binary)
    if resolved is None:
        return None, "semgrep not installed; static validation only"
    extension = LANGUAGE_EXTENSIONS.get(language, ".txt")
    with tempfile.TemporaryDirectory(prefix="dojo-agent-rule-") as tmp:
        root = Path(tmp)
        rule_path = root / "rule.yml"
        positive_path = root / f"positive{extension}"
        negative_path = root / f"negative{extension}"
        rule_path.write_text(yaml_text, encoding="utf-8")
        positive_path.write_text(positive_example, encoding="utf-8")
        negative_path.write_text(negative_example, encoding="utf-8")
        command = [
            resolved,
            "--config",
            str(rule_path),
            "--json",
            "--quiet",
            "--no-git-ignore",
            str(root),
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return False, f"semgrep execution failed: {exc}"
        if completed.returncode not in (0, 1):
            return False, f"semgrep exit {completed.returncode}: {completed.stderr[:500]}"
        try:
            payload = json.loads(completed.stdout)
        except json.JSONDecodeError:
            return False, f"semgrep produced invalid JSON: {completed.stdout[:300]}"
        paths = [str(result.get("path", "")) for result in payload.get("results", [])]
        positive_matched = any(path.endswith(positive_path.name) for path in paths)
        negative_matched = any(path.endswith(negative_path.name) for path in paths)
        detail = (
            f"positive_matched={positive_matched}, negative_matched={negative_matched}, "
            f"results={len(paths)}"
        )
        return positive_matched and not negative_matched, detail


def _input_hash(task: str, payload: Any, version: str) -> str:
    digest = hashlib.sha256()
    digest.update(task.encode("utf-8"))
    digest.update(b"\0")
    digest.update(version.encode("utf-8"))
    digest.update(b"\0")
    digest.update(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8"))
    return digest.hexdigest()


class RuleGenService:
    def __init__(
        self,
        config: Config,
        defectdojo: DefectDojoClient,
        llm: LLM,
        audit: AuditStore,
    ) -> None:
        self.config = config
        self.dd = defectdojo
        self.llm = llm
        self.audit = audit
        self.version = prompt_version(config.prompt_dir)
        self.threshold = config.confidence_threshold
        self.kb = KnowledgeBase.load(config.knowledge_dir) if config.rag_enabled else None

    def _retrieve(self, finding: dict[str, Any]):
        if self.kb is None:
            return [], "无（未启用检索）"
        results = self.kb.search(build_query(finding), self.config.rag_top_k)
        return results, format_context(results)

    def generate(
        self,
        finding_id: int,
        write: bool = True,
        output_dir: Path | str | None = None,
    ) -> Outcome:
        finding = self.dd.get_finding(finding_id)
        retrieved, context = self._retrieve(finding)
        messages = build_messages(
            "rule_generation",
            {**finding_to_vars(finding), "retrieved_context": context},
            self.config.prompt_dir,
        )
        result, _ = run_structured("rule_generation", messages, RuleGenResult, self.llm)
        assert isinstance(result, RuleGenResult)

        yaml_text = clean_rule_yaml(result.yaml)
        errors = validate_rule_yaml(yaml_text, result.rule_id, result.language)
        static_ok = not errors
        semgrep_ok: bool | None = None
        semgrep_output = "skipped: static validation failed"
        if static_ok:
            semgrep_ok, semgrep_output = run_semgrep(
                yaml_text,
                result.positive_example,
                result.negative_example,
                result.language,
                binary=os.getenv("SEMGREP_BIN", "semgrep"),
            )

        output_path: Path | None = None
        if write and static_ok:
            target = Path(output_dir or self.config.rule_output_dir)
            target.mkdir(parents=True, exist_ok=True)
            output_path = target / f"{result.rule_id}.yaml"
            output_path.write_text(yaml_text, encoding="utf-8")

        validation = ValidationResult(
            static_ok=static_ok,
            errors=errors,
            semgrep_ok=semgrep_ok,
            semgrep_output=semgrep_output,
            output_path=str(output_path) if output_path else None,
        )
        needs_review = (
            result.confidence < self.threshold
            or not static_ok
            or semgrep_ok is False
        )
        applied = output_path is not None
        output = {"rule": result.model_dump(), "validation": validation.to_dict()}
        retrieved_payload = [item.to_dict() for item in retrieved]

        audit_id = self.audit.record(
            task="rulegen",
            finding_id=finding_id,
            test_id=None,
            model=self.llm.name,
            prompt_version=self.version,
            input_hash=_input_hash("rule_generation", finding, self.version),
            output=output,
            confidence=result.confidence,
            threshold=self.threshold,
            applied=applied,
            needs_review=needs_review,
            retrieved=retrieved_payload,
        )

        message = f"已生成规则 {result.rule_id}"
        if output_path:
            message += f"，写入 {output_path}"
        if errors:
            message += f"；静态校验失败：{errors[0]}"
        elif semgrep_ok is True:
            message += "；Semgrep 正反例验证通过"
        elif semgrep_ok is None:
            message += "；未安装 Semgrep，仅做静态校验"
        else:
            message += "；Semgrep 验证失败"
        if needs_review:
            message += "；待人工复核"

        return Outcome(
            task="rulegen",
            audit_id=audit_id,
            finding_id=finding_id,
            test_id=None,
            confidence=result.confidence,
            applied=applied,
            needs_review=needs_review,
            model=self.llm.name,
            prompt_version=self.version,
            result=output,
            retrieved=retrieved_payload,
            message=message,
        )
