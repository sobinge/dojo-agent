import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from dojo_agent import cli
from dojo_agent.config import DEFAULT_PROMPT_DIR, Config, load_env_file

_TMP = tempfile.TemporaryDirectory()


def make_config(**overrides) -> Config:
    data = {
        "dd_base_url": "http://localhost:8080",
        "dd_api_token": "token",
        "llm_provider": "deepseek",
        "llm_base_url": "https://api.deepseek.com/v1",
        "llm_api_key": "key",
        "llm_model": "deepseek-chat",
        "llm_timeout": 1,
        "llm_json_mode": True,
        "confidence_threshold": 0.6,
        "audit_db": Path(_TMP.name) / "audit.db",
        "prompt_dir": DEFAULT_PROMPT_DIR,
        "max_dedup_findings": 10,
        "request_timeout": 1,
        "rag_enabled": True,
        "rag_top_k": 3,
        "knowledge_dir": DEFAULT_PROMPT_DIR.parent / "knowledge",
        "rule_output_dir": Path(_TMP.name) / "generated_rules",
    }
    data.update(overrides)
    return Config(**data)


class ConfigTests(unittest.TestCase):
    def test_deepseek_defaults(self):
        with patch("dojo_agent.config.load_env_file"), patch.dict(
            os.environ,
            {"LLM_PROVIDER": "deepseek"},
            clear=True,
        ):
            config = Config.from_env()
        self.assertEqual(config.llm_base_url, "https://api.deepseek.com/v1")
        self.assertEqual(config.llm_model, "deepseek-chat")

    def test_explicit_values_win(self):
        with patch("dojo_agent.config.load_env_file"), patch.dict(
            os.environ,
            {
                "LLM_PROVIDER": "deepseek",
                "LLM_BASE_URL": "http://127.0.0.1:9000/v1",
                "LLM_MODEL": "custom",
            },
            clear=True,
        ):
            config = Config.from_env()
        self.assertEqual(config.llm_base_url, "http://127.0.0.1:9000/v1")
        self.assertEqual(config.llm_model, "custom")

    def test_last_value_in_env_file_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_file = Path(tmp) / ".env"
            env_file.write_text(
                "LLM_API_KEY=\nDD_API_TOKEN=first\nDD_API_TOKEN=second\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {}, clear=True):
                load_env_file(env_file)
                self.assertEqual(os.environ["DD_API_TOKEN"], "second")
                self.assertEqual(os.environ["LLM_API_KEY"], "")


class DoctorTests(unittest.TestCase):
    class FakeDD:
        def list_findings(self, max_results=None):
            return []

    class FakeLLM:
        def __init__(self, output='{"ok": true}'):
            self.output = output

        def complete(self, task, messages):
            return self.output

    def test_doctor_ok(self):
        config = make_config()
        with patch.object(cli, "_build_dd", return_value=self.FakeDD()), patch.object(
            cli,
            "_build_llm",
            return_value=self.FakeLLM(),
        ), redirect_stdout(io.StringIO()) as output:
            code = cli._doctor(config, as_json=False)
        self.assertEqual(code, 0)
        self.assertIn("defectdojo check: ok", output.getvalue().lower())

    def test_doctor_fails_without_token(self):
        config = make_config(dd_api_token="")
        with redirect_stdout(io.StringIO()) as output:
            code = cli._doctor(config, as_json=False)
        self.assertEqual(code, 1)
        self.assertIn("DD_API_TOKEN missing", output.getvalue())

    def test_doctor_fails_on_bad_llm_json(self):
        config = make_config()
        with patch.object(cli, "_build_dd", return_value=self.FakeDD()), patch.object(
            cli,
            "_build_llm",
            return_value=self.FakeLLM("not json"),
        ), redirect_stdout(io.StringIO()) as output:
            code = cli._doctor(config, as_json=False)
        self.assertEqual(code, 1)
        self.assertIn("llm check       : fail", output.getvalue().lower())


if __name__ == "__main__":
    unittest.main()
