from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _default_prompt_dir() -> Path:
    for candidate in (PROJECT_ROOT / "prompts", Path.cwd() / "prompts"):
        if (candidate / "system.md").is_file():
            return candidate
    return PROJECT_ROOT / "prompts"


DEFAULT_PROMPT_DIR = _default_prompt_dir()


def load_env_file(path: Path) -> None:
    """Minimal .env loader. Last value in the file wins; real env vars win overall."""
    if not path.is_file():
        return
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key:
            values[key] = value.strip().strip('"').strip("'")
    for key, value in values.items():
        if key not in os.environ:
            os.environ[key] = value


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Config:
    dd_base_url: str
    dd_api_token: str
    llm_provider: str
    llm_base_url: str
    llm_api_key: str
    llm_model: str
    llm_timeout: int
    llm_json_mode: bool
    confidence_threshold: float
    audit_db: Path
    prompt_dir: Path
    max_dedup_findings: int
    request_timeout: int
    rag_enabled: bool
    rag_top_k: int
    knowledge_dir: Path
    rule_output_dir: Path

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> "Config":
        if env_file:
            load_env_file(Path(env_file))
        else:
            load_env_file(PROJECT_ROOT / ".env")
            load_env_file(Path.cwd() / ".env")

        provider = os.getenv("LLM_PROVIDER", "stub").strip().lower()
        if provider == "deepseek":
            default_base_url = "https://api.deepseek.com/v1"
            default_model = "deepseek-chat"
        else:
            default_base_url = "https://api.openai.com/v1"
            default_model = "gpt-4o-mini"

        return cls(
            dd_base_url=os.getenv("DD_BASE_URL", "http://localhost:8080").rstrip("/"),
            dd_api_token=os.getenv("DD_API_TOKEN", ""),
            llm_provider=provider,
            llm_base_url=(os.getenv("LLM_BASE_URL") or default_base_url).rstrip("/"),
            llm_api_key=os.getenv("LLM_API_KEY", ""),
            llm_model=os.getenv("LLM_MODEL") or default_model,
            llm_timeout=int(os.getenv("LLM_TIMEOUT", "120")),
            llm_json_mode=_env_bool("LLM_JSON_MODE", True),
            confidence_threshold=float(os.getenv("CONFIDENCE_THRESHOLD", "0.6")),
            audit_db=Path(os.getenv("AUDIT_DB", str(PROJECT_ROOT / "audit.db"))),
            prompt_dir=Path(os.getenv("PROMPT_DIR") or DEFAULT_PROMPT_DIR),
            max_dedup_findings=int(os.getenv("MAX_DEDUP_FINDINGS", "200")),
            request_timeout=int(os.getenv("DD_REQUEST_TIMEOUT", "30")),
            rag_enabled=_env_bool("RAG_ENABLED", True),
            rag_top_k=int(os.getenv("RAG_TOP_K", "3")),
            knowledge_dir=Path(os.getenv("KNOWLEDGE_DIR") or (PROJECT_ROOT / "knowledge")),
            rule_output_dir=Path(
                os.getenv("RULE_OUTPUT_DIR") or (PROJECT_ROOT / "generated_rules"),
            ),
        )

    def with_overrides(self, **overrides) -> "Config":
        data = self.__dict__.copy()
        for key, value in overrides.items():
            if value is not None and key in data:
                data[key] = value
        return Config(**data)
