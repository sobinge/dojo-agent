from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Any

from .audit import AuditStore
from .config import Config
from .defectdojo import DefectDojoClient, DefectDojoError
from .llm import LLM, run_structured
from .models import (
    AnalysisResult,
    AttributionResult,
    DedupResult,
    FalsePositiveResult,
)
from .prompts import (
    build_messages,
    compact_findings,
    finding_to_vars,
    prompt_version,
)
from .rag import (
    KnowledgeBase,
    RetrievedChunk,
    build_query,
    format_context,
    reference_summary,
)


@dataclass
class Outcome:
    task: str
    audit_id: int
    finding_id: int | None
    test_id: int | None
    confidence: float
    applied: bool
    needs_review: bool
    model: str
    prompt_version: str
    result: dict[str, Any]
    retrieved: list[dict[str, Any]]
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _input_hash(task: str, payload: Any, version: str) -> str:
    digest = hashlib.sha256()
    digest.update(task.encode("utf-8"))
    digest.update(b"\0")
    digest.update(version.encode("utf-8"))
    digest.update(b"\0")
    digest.update(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8"))
    return digest.hexdigest()


def _bullet_list(items: list[str]) -> str:
    if not items:
        return "- 未识别"
    return "\n".join(f"- {item}" for item in items)


def format_analysis_note(
    result: AnalysisResult,
    model: str,
    version: str,
    references: str = "无",
) -> str:
    return "\n".join(
        [
            f"[AI Triage][analysis][confidence={result.confidence:.2f}][model={model}][prompt={version}]",
            f"根因：{result.root_cause}",
            f"影响：{result.impact}",
            "利用条件：",
            _bullet_list(result.exploit_condition),
            (
                f"严重性核对：{result.severity_check.original} -> "
                f"{result.severity_check.suggested.value}（{result.severity_check.reason}）"
            ),
            f"修复建议：{result.remediation}",
            f"参考知识：{references}",
            "---",
            "AI 辅助结论，需人工复核；不构成最终判定。",
        ],
    )


def format_false_positive_note(
    result: FalsePositiveResult,
    model: str,
    version: str,
    references: str = "无",
) -> str:
    verdict = "误报" if result.is_false_positive else "非误报"
    return "\n".join(
        [
            f"[AI Triage][false_positive][confidence={result.confidence:.2f}][model={model}][prompt={version}]",
            f"判定：{verdict}",
            f"理由：{result.reason}",
            f"证据：{result.evidence}",
            f"参考知识：{references}",
            "---",
            "AI 辅助结论，需人工复核；不构成最终判定。",
        ],
    )


def format_attribution_note(
    result: AttributionResult,
    model: str,
    version: str,
    references: str = "无",
) -> str:
    cwes = ", ".join(result.cwe_mapping) if result.cwe_mapping else "unknown"
    return "\n".join(
        [
            f"[AI Triage][attribution][confidence={result.confidence:.2f}][model={model}][prompt={version}]",
            f"根因位置：{result.root_cause_location}",
            f"根因类型：{result.root_cause_type.value}",
            f"CWE：{cwes}",
            f"ATT&CK：{result.attack_technique}",
            f"参考知识：{references}",
            "---",
            "AI 辅助结论，需人工复核；不构成最终判定。",
        ],
    )


class TriageService:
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
        self.kb = (
            KnowledgeBase.load(config.knowledge_dir)
            if config.rag_enabled
            else None
        )

    def _record(
        self,
        *,
        task: str,
        output: dict[str, Any],
        confidence: float,
        applied: bool,
        needs_review: bool,
        input_hash: str,
        finding_id: int | None = None,
        test_id: int | None = None,
        retrieved: list[dict[str, Any]] | None = None,
    ) -> int:
        return self.audit.record(
            task=task,
            finding_id=finding_id,
            test_id=test_id,
            model=self.llm.name,
            prompt_version=self.version,
            input_hash=input_hash,
            output=output,
            confidence=confidence,
            threshold=self.threshold,
            applied=applied,
            needs_review=needs_review,
            retrieved=retrieved,
        )

    def _retrieve(self, finding: dict[str, Any]) -> tuple[list[RetrievedChunk], str]:
        if self.kb is None:
            return [], "无（未启用检索）"
        results = self.kb.search(build_query(finding), self.config.rag_top_k)
        return results, format_context(results)

    def analyze(self, finding_id: int, apply: bool = False) -> Outcome:
        finding = self.dd.get_finding(finding_id)
        retrieved, context = self._retrieve(finding)
        references = reference_summary(retrieved)
        messages = build_messages(
            "analysis",
            {**finding_to_vars(finding), "retrieved_context": context},
            self.config.prompt_dir,
        )
        result, _ = run_structured("analysis", messages, AnalysisResult, self.llm)
        assert isinstance(result, AnalysisResult)

        needs_review = result.confidence < self.threshold
        applied = False
        if apply and not needs_review:
            self.dd.add_note(
                finding_id,
                format_analysis_note(result, self.llm.name, self.version, references),
            )
            self.dd.add_tags(finding_id, ["ai-triaged", "ai-analysis"])
            applied = True

        retrieved_payload = [item.to_dict() for item in retrieved]
        audit_id = self._record(
            task="analysis",
            output=result.model_dump(),
            confidence=result.confidence,
            applied=applied,
            needs_review=needs_review,
            input_hash=_input_hash("analysis", finding, self.version),
            finding_id=finding_id,
            retrieved=retrieved_payload,
        )
        message = (
            f"已回写 Finding {finding_id} 的分析结论"
            if applied
            else f"已生成 Finding {finding_id} 的分析建议（confidence={result.confidence:.2f}）"
        )
        if needs_review:
            message += "，低于阈值，待人工复核"
        return Outcome(
            task="analysis",
            audit_id=audit_id,
            finding_id=finding_id,
            test_id=None,
            confidence=result.confidence,
            applied=applied,
            needs_review=needs_review,
            model=self.llm.name,
            prompt_version=self.version,
            result=result.model_dump(),
            retrieved=retrieved_payload,
            message=message,
        )

    def false_positive(self, finding_id: int, apply: bool = False) -> Outcome:
        finding = self.dd.get_finding(finding_id)
        retrieved, context = self._retrieve(finding)
        references = reference_summary(retrieved)
        messages = build_messages(
            "false_positive",
            {**finding_to_vars(finding), "retrieved_context": context},
            self.config.prompt_dir,
        )
        result, _ = run_structured(
            "false_positive",
            messages,
            FalsePositiveResult,
            self.llm,
        )
        assert isinstance(result, FalsePositiveResult)

        needs_review = result.confidence < self.threshold
        applied = False
        if apply and not needs_review and result.is_false_positive:
            self.dd.patch_finding(finding_id, {"false_p": True, "active": False})
            self.dd.add_note(
                finding_id,
                format_false_positive_note(result, self.llm.name, self.version, references),
            )
            self.dd.add_tags(finding_id, ["ai-triaged", "ai-false-positive"])
            applied = True

        retrieved_payload = [item.to_dict() for item in retrieved]
        audit_id = self._record(
            task="false_positive",
            output=result.model_dump(),
            confidence=result.confidence,
            applied=applied,
            needs_review=needs_review,
            input_hash=_input_hash("false_positive", finding, self.version),
            finding_id=finding_id,
            retrieved=retrieved_payload,
        )
        if applied:
            message = f"已将 Finding {finding_id} 标记为误报"
        elif needs_review:
            message = f"判定置信度 {result.confidence:.2f} 低于阈值，未回写，待人工复核"
        elif result.is_false_positive:
            message = "判定为误报，但未使用 --apply，未回写"
        else:
            message = "判定为非误报，无需标记误报"
        return Outcome(
            task="false_positive",
            audit_id=audit_id,
            finding_id=finding_id,
            test_id=None,
            confidence=result.confidence,
            applied=applied,
            needs_review=needs_review,
            model=self.llm.name,
            prompt_version=self.version,
            result=result.model_dump(),
            retrieved=retrieved_payload,
            message=message,
        )

    def attribute(self, finding_id: int, apply: bool = False) -> Outcome:
        finding = self.dd.get_finding(finding_id)
        retrieved, context = self._retrieve(finding)
        references = reference_summary(retrieved)
        messages = build_messages(
            "attribution",
            {**finding_to_vars(finding), "retrieved_context": context},
            self.config.prompt_dir,
        )
        result, _ = run_structured("attribution", messages, AttributionResult, self.llm)
        assert isinstance(result, AttributionResult)

        needs_review = result.confidence < self.threshold
        applied = False
        if apply and not needs_review:
            self.dd.add_note(
                finding_id,
                format_attribution_note(result, self.llm.name, self.version, references),
            )
            self.dd.add_tags(finding_id, ["ai-triaged", "ai-attribution"])
            applied = True

        retrieved_payload = [item.to_dict() for item in retrieved]
        audit_id = self._record(
            task="attribution",
            output=result.model_dump(),
            confidence=result.confidence,
            applied=applied,
            needs_review=needs_review,
            input_hash=_input_hash("attribution", finding, self.version),
            finding_id=finding_id,
            retrieved=retrieved_payload,
        )
        message = (
            f"已回写 Finding {finding_id} 的归因结论"
            if applied
            else f"已生成 Finding {finding_id} 的归因建议（confidence={result.confidence:.2f}）"
        )
        if needs_review:
            message += "，低于阈值，待人工复核"
        return Outcome(
            task="attribution",
            audit_id=audit_id,
            finding_id=finding_id,
            test_id=None,
            confidence=result.confidence,
            applied=applied,
            needs_review=needs_review,
            model=self.llm.name,
            prompt_version=self.version,
            result=result.model_dump(),
            retrieved=retrieved_payload,
            message=message,
        )

    def dedup(self, test_id: int, apply: bool = False) -> Outcome:
        findings = self.dd.list_test_findings(
            test_id,
            max_results=self.config.max_dedup_findings,
        )
        if len(findings) < 2:
            raise ValueError(f"test {test_id} has fewer than 2 findings; nothing to deduplicate")
        compact = compact_findings(findings)
        messages = build_messages(
            "dedup",
            {"findings_json": json.dumps(compact, ensure_ascii=False, indent=2)},
            self.config.prompt_dir,
        )
        result, _ = run_structured("dedup", messages, DedupResult, self.llm)
        assert isinstance(result, DedupResult)

        needs_review = any(group.confidence < self.threshold for group in result.groups)
        merged = 0
        errors: list[str] = []
        if apply:
            for group in result.groups:
                if group.confidence < self.threshold:
                    continue
                for duplicate_id in group.duplicate_ids:
                    try:
                        self.dd.mark_duplicate(duplicate_id, group.representative_id)
                        merged += 1
                    except DefectDojoError as exc:  # keep going, report at the end
                        errors.append(str(exc))

        confidence = max((group.confidence for group in result.groups), default=0.0)
        audit_id = self._record(
            task="dedup",
            output=result.model_dump(),
            confidence=confidence,
            applied=merged > 0,
            needs_review=needs_review,
            input_hash=_input_hash("dedup", compact, self.version),
            test_id=test_id,
            retrieved=[],
        )
        duplicate_total = sum(len(group.duplicate_ids) for group in result.groups)
        message = (
            f"Test {test_id}：建议 {len(result.groups)} 组重复，涉及 {duplicate_total} 条 Finding；"
            f"已合并 {merged} 条"
        )
        if errors:
            message += f"；{len(errors)} 条合并失败（{errors[0][:160]}）"
        if needs_review:
            message += "；存在低置信度分组，待人工复核"
        return Outcome(
            task="dedup",
            audit_id=audit_id,
            finding_id=None,
            test_id=test_id,
            confidence=confidence,
            applied=merged > 0,
            needs_review=needs_review,
            model=self.llm.name,
            prompt_version=self.version,
            result=result.model_dump(),
            retrieved=[],
            message=message,
        )
