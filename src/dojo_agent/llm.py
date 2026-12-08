from __future__ import annotations

import json
import re
import time
from typing import Any, Protocol

import requests
from pydantic import BaseModel, ValidationError

STUB_NAME = "stub"
SPECIAL_TOKEN_RE = re.compile(r"<\|[^|>]{1,64}\|>")


class LLMError(RuntimeError):
    pass


class JSONParseError(LLMError):
    pass


class LLM(Protocol):
    name: str

    def complete(self, task: str, messages: list[dict[str, str]]) -> str: ...


def _extract_object(text: str) -> str:
    start = text.find("{")
    if start < 0:
        raise JSONParseError("no JSON object found in model output")
    depth = 0
    in_string = False
    escaped = False
    for index in range(start, len(text)):
        char = text[index]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    raise JSONParseError("unbalanced JSON object in model output")


def extract_json(text: str) -> dict[str, Any]:
    # Some providers leak control tokens such as <|endoftext|> into JSON output.
    stripped = SPECIAL_TOKEN_RE.sub("", text).strip()
    if stripped.startswith("```"):
        stripped = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", stripped)
        stripped = re.sub(r"\s*```$", "", stripped)
    candidates = [stripped]
    try:
        candidates.append(_extract_object(stripped))
    except JSONParseError:
        pass
    for candidate in candidates:
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict):
            return data
    raise JSONParseError("model output is not a JSON object")


def _grab(pattern: str, text: str) -> str | None:
    match = re.search(pattern, text)
    return match.group(1).strip() if match else None


_SEVERITIES = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def _normalize_severity(value: str | None) -> str:
    if not value:
        return "Medium"
    return _SEVERITIES.get(value.strip().lower(), "Medium")


class StubLLM:
    """Deterministic offline model used for tests and end-to-end smoke runs."""

    name = STUB_NAME

    def complete(self, task: str, messages: list[dict[str, str]]) -> str:
        user = messages[-1]["content"] if messages else ""
        if task == "analysis":
            payload = self._analysis(user)
        elif task == "false_positive":
            payload = {
                "is_false_positive": False,
                "confidence": 0.72,
                "reason": "stub 判定：未在给定片段中确认可控数据流，需人工复核",
                "evidence": "stub 输出，仅用于验证链路；配置真实 LLM 后才会产出实际研判",
            }
        elif task == "attribution":
            payload = self._attribution(user)
        elif task == "dedup":
            ids = sorted({int(item) for item in re.findall(r'"id"\s*:\s*(\d+)', user)})
            payload = {"groups": [], "kept_singletons": ids}
        else:
            raise LLMError(f"unsupported task for stub model: {task}")
        return json.dumps(payload, ensure_ascii=False)

    def _analysis(self, user: str) -> dict[str, Any]:
        title = _grab(r"标题：(.+)", user) or "unknown"
        severity = _normalize_severity(_grab(r"严重性：(.+)", user))
        file_path = _grab(r"文件位置：([^\n:]+):", user) or "unknown"
        line = _grab(r"文件位置：[^\n:]+:(\d+)", user) or "unknown"
        return {
            "root_cause": f"stub 分析：{title} 位于 {file_path}:{line}，缺少必要的输入校验或安全控制",
            "impact": "可能影响数据机密性、完整性或可用性，需结合真实上下文确认",
            "exploit_condition": ["需确认输入是否用户可控", "需确认可达路径与权限要求"],
            "severity_check": {
                "original": severity,
                "suggested": severity,
                "reason": "stub 不调整严重性，保持扫描器原始结果",
            },
            "remediation": "对用户输入做白名单校验/参数化处理，并补充回归测试",
            "confidence": 0.75,
        }

    def _attribution(self, user: str) -> dict[str, Any]:
        cwe = _grab(r"CWE[：:]\s*(\d+)", user)
        file_path = _grab(r"文件位置：([^\n:]+):", user) or "unknown"
        line = _grab(r"文件位置：[^\n:]+:(\d+)", user)
        location = f"{file_path}:{line}" if line else file_path
        return {
            "root_cause_location": location,
            "root_cause_type": "code_defect",
            "cwe_mapping": [f"CWE-{cwe}"] if cwe else [],
            "attack_technique": "T1190",
            "confidence": 0.7,
        }


RETRYABLE_STATUS = {429, 500, 502, 503, 504}
MAX_RETRY_DELAY = 30.0


class OpenAICompatibleLLM:
    """Works with OpenAI, vLLM, Ollama (/v1), DeepSeek and other compatible APIs."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        timeout: int = 120,
        json_mode: bool = True,
        session: requests.Session | None = None,
        retries: int = 3,
        backoff_base: float = 1.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.json_mode = json_mode
        self.session = session or requests.Session()
        self.retries = max(1, retries)
        self.backoff_base = max(0.0, backoff_base)
        self.name = model

    def _delay(self, attempt: int, response: Any = None) -> float:
        retry_after = getattr(response, "headers", {}).get("Retry-After") if response else None
        if retry_after and str(retry_after).isdigit():
            return min(float(retry_after), MAX_RETRY_DELAY)
        return min(self.backoff_base * (2**attempt), MAX_RETRY_DELAY)

    def complete(self, task: str, messages: list[dict[str, str]]) -> str:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": 0,
        }
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        last_error = "unknown error"
        for attempt in range(self.retries):
            try:
                response = self.session.post(
                    f"{self.base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                    timeout=self.timeout,
                )
            except requests.RequestException as exc:
                last_error = str(exc)
                if attempt < self.retries - 1:
                    time.sleep(self._delay(attempt))
                    continue
                raise LLMError(f"LLM request failed after {self.retries} attempts: {exc}") from exc

            if response.status_code in RETRYABLE_STATUS and attempt < self.retries - 1:
                last_error = f"HTTP {response.status_code}: {response.text[:200]}"
                time.sleep(self._delay(attempt, response))
                continue
            if response.status_code >= 400:
                raise LLMError(f"LLM returned HTTP {response.status_code}: {response.text[:500]}")

            try:
                data = response.json()
                return data["choices"][0]["message"]["content"]
            except (ValueError, KeyError, IndexError) as exc:
                raise LLMError(f"unexpected LLM response: {exc}") from exc

        raise LLMError(f"LLM request failed after {self.retries} attempts: {last_error}")


def run_structured(
    task: str,
    messages: list[dict[str, str]],
    model_cls: type[BaseModel],
    llm: LLM,
    max_retries: int = 2,
) -> tuple[BaseModel, str]:
    """Call the model, validate JSON against the schema, retry on failure."""
    conversation = list(messages)
    last_error: Exception | None = None
    raw = ""
    for attempt in range(max_retries + 1):
        raw = llm.complete(task, conversation)
        try:
            return model_cls.model_validate(extract_json(raw)), raw
        except (JSONParseError, ValidationError) as exc:
            last_error = exc
            if attempt >= max_retries:
                break
            conversation = [
                *messages,
                {"role": "assistant", "content": raw},
                {
                    "role": "user",
                    "content": (
                        f"你的输出未通过 JSON Schema 校验：{exc}. "
                        "请只输出符合要求的 JSON 对象，不要输出 Markdown 代码块或额外文字。"
                    ),
                },
            ]
    raise LLMError(f"model output failed validation after {max_retries + 1} attempts: {last_error}")
