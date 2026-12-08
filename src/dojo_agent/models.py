from __future__ import annotations

import re
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Severity(str, Enum):
    critical = "Critical"
    high = "High"
    medium = "Medium"
    low = "Low"
    info = "Info"


class RootCauseType(str, Enum):
    code_defect = "code_defect"
    config_error = "config_error"
    dependency_vuln = "dependency_vuln"
    business_logic = "business_logic"
    unknown = "unknown"


class _Base(BaseModel):
    model_config = ConfigDict(extra="ignore")


class SeverityCheck(_Base):
    original: str = ""
    suggested: Severity = Severity.info
    reason: str = ""

    @field_validator("suggested", mode="before")
    @classmethod
    def _normalize(cls, value):
        if isinstance(value, str):
            key = value.strip().lower()
            aliases = {
                "critical": "Critical",
                "high": "High",
                "medium": "Medium",
                "moderate": "Medium",
                "low": "Low",
                "info": "Info",
                "informational": "Info",
            }
            if key in aliases:
                return aliases[key]
        return value


class AnalysisResult(_Base):
    root_cause: str
    impact: str
    exploit_condition: list[str] = Field(default_factory=list)
    severity_check: SeverityCheck = Field(default_factory=SeverityCheck)
    remediation: str
    confidence: float = Field(ge=0.0, le=1.0)


class DedupGroup(_Base):
    representative_id: int
    duplicate_ids: list[int] = Field(default_factory=list)
    merge_reason: str = ""
    confidence: float = Field(ge=0.0, le=1.0)


class DedupResult(_Base):
    groups: list[DedupGroup] = Field(default_factory=list)
    kept_singletons: list[int] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_consistency(self):
        seen: set[int] = set()

        def claim(ids: list[int], where: str) -> None:
            for finding_id in ids:
                if finding_id <= 0:
                    raise ValueError(f"{where} contains a non-positive id: {finding_id}")
                if finding_id in seen:
                    raise ValueError(f"finding id {finding_id} appears more than once")
                seen.add(finding_id)

        claim(self.kept_singletons, "kept_singletons")
        for group in self.groups:
            if not group.duplicate_ids:
                raise ValueError(f"group {group.representative_id} has no duplicate ids")
            if group.representative_id in group.duplicate_ids:
                raise ValueError(
                    f"group {group.representative_id} lists its representative as a duplicate",
                )
            claim([group.representative_id, *group.duplicate_ids], "groups")
        return self


class FalsePositiveResult(_Base):
    is_false_positive: bool
    confidence: float = Field(ge=0.0, le=1.0)
    reason: str
    evidence: str


RULE_LANGUAGES = {
    "python",
    "javascript",
    "typescript",
    "java",
    "go",
    "php",
    "ruby",
    "csharp",
    "kotlin",
    "scala",
    "swift",
    "rust",
    "c",
    "cpp",
    "generic",
}


class RuleGenResult(_Base):
    rule_id: str
    language: str
    message: str
    severity: str
    yaml: str
    positive_example: str
    negative_example: str
    reasoning: str
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("rule_id")
    @classmethod
    def _check_rule_id(cls, value):
        text = str(value).strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,80}", text):
            raise ValueError(
                "rule_id must be 3-81 chars of lowercase letters, digits, dot, underscore or hyphen",
            )
        return text

    @field_validator("language")
    @classmethod
    def _check_language(cls, value):
        text = str(value).strip().lower()
        if text not in RULE_LANGUAGES:
            raise ValueError(f"unsupported language: {value!r}")
        return text

    @field_validator("severity")
    @classmethod
    def _check_severity(cls, value):
        text = str(value).strip().upper()
        if text not in {"ERROR", "WARNING", "INFO"}:
            raise ValueError(f"unsupported severity: {value!r}")
        return text


class AttributionResult(_Base):
    root_cause_location: str = "unknown"
    root_cause_type: RootCauseType = RootCauseType.unknown
    cwe_mapping: list[str] = Field(default_factory=list)
    attack_technique: str = "unknown"
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("root_cause_type", mode="before")
    @classmethod
    def _normalize_type(cls, value):
        if isinstance(value, str):
            key = value.strip().lower()
            aliases = {
                "code": "code_defect",
                "code_defect": "code_defect",
                "config": "config_error",
                "config_error": "config_error",
                "dependency": "dependency_vuln",
                "dependency_vuln": "dependency_vuln",
                "business_logic": "business_logic",
                "unknown": "unknown",
            }
            if key in aliases:
                return aliases[key]
        return value

    @field_validator("cwe_mapping", mode="before")
    @classmethod
    def _normalize_cwe(cls, value):
        if value is None:
            return []
        if isinstance(value, str):
            value = [value]
        normalized: list[str] = []
        for item in value:
            match = re.search(r"(\d+)", str(item))
            if not match:
                raise ValueError(f"invalid CWE value: {item!r}")
            normalized.append(f"CWE-{int(match.group(1))}")
        return sorted(set(normalized), key=lambda item: int(item.split("-")[1]))

    @field_validator("attack_technique", mode="before")
    @classmethod
    def _normalize_attack(cls, value):
        if not value:
            return "unknown"
        text = str(value).strip().upper()
        match = re.search(r"T\d{4}(?:\.\d{3})?", text)
        return match.group(0) if match else "unknown"
