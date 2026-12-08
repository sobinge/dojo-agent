import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dojo_agent.audit import AuditStore
from dojo_agent.config import DEFAULT_PROMPT_DIR, Config
from dojo_agent.rulegen import RuleGenService, validate_rule_yaml

VALID_YAML = """rules:
  - id: python.sqli.example
    languages:
      - python
    message: User input reaches a SQL query
    severity: ERROR
    pattern: cursor.execute($QUERY)
"""

RULE_PAYLOAD = {
    "rule_id": "python.sqli.example",
    "language": "python",
    "message": "User input reaches a SQL query",
    "severity": "ERROR",
    "yaml": VALID_YAML,
    "positive_example": "cursor.execute(query)",
    "negative_example": "cursor.execute('SELECT 1')",
    "reasoning": "Detect dynamic SQL execution",
    "confidence": 0.9,
}

FINDING = {
    "id": 1,
    "title": "SQL injection",
    "severity": "High",
    "cwe": 89,
    "test_type_name": "Semgrep JSON Report",
    "file_path": "app/db.py",
    "line": 10,
    "description": "User input concatenated into SQL",
    "sast_source_object": "cursor.execute(query)",
    "vuln_id_from_tool": "python.sqli",
}


class StaticLLM:
    name = "fake"

    def __init__(self, payload):
        self.payload = payload

    def complete(self, task, messages):
        return json.dumps(self.payload, ensure_ascii=False)


class FakeDefectDojo:
    def get_finding(self, finding_id):
        return FINDING


def make_config(tmpdir: Path) -> Config:
    return Config(
        dd_base_url="http://localhost:8080",
        dd_api_token="token",
        llm_provider="stub",
        llm_base_url="",
        llm_api_key="",
        llm_model="fake",
        llm_timeout=1,
        llm_json_mode=True,
        confidence_threshold=0.6,
        audit_db=tmpdir / "audit.db",
        prompt_dir=DEFAULT_PROMPT_DIR,
        max_dedup_findings=10,
        request_timeout=1,
        rag_enabled=False,
        rag_top_k=3,
        knowledge_dir=DEFAULT_PROMPT_DIR.parent / "knowledge",
        rule_output_dir=tmpdir / "rules",
    )


class RuleValidationTests(unittest.TestCase):
    def test_valid_yaml(self):
        self.assertEqual(validate_rule_yaml(VALID_YAML, "python.sqli.example", "python"), [])

    def test_invalid_yaml(self):
        errors = validate_rule_yaml("rules: [", "python.sqli.example", "python")
        self.assertTrue(errors)
        self.assertIn("YAML", errors[0])

    def test_id_mismatch_and_missing_keys(self):
        bad = """rules:
  - id: other.rule
    languages: [python]
    message: x
    severity: ERROR
"""
        errors = validate_rule_yaml(bad, "python.sqli.example", "python")
        self.assertTrue(any("id mismatch" in error for error in errors))
        self.assertTrue(any("pattern" in error for error in errors))

    def test_language_mismatch(self):
        errors = validate_rule_yaml(VALID_YAML, "python.sqli.example", "javascript")
        self.assertTrue(any("languages" in error for error in errors))

    def test_markdown_fenced_yaml_is_accepted(self):
        fenced = f"```yaml\n{VALID_YAML}```"
        self.assertEqual(
            validate_rule_yaml(fenced, "python.sqli.example", "python"),
            [],
        )


class RuleGenServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.audit = AuditStore(self.root / "audit.db")

    def tearDown(self):
        self.audit.close()
        self.tmp.cleanup()

    def test_generate_writes_rule_and_audit(self):
        service = RuleGenService(
            make_config(self.root),
            FakeDefectDojo(),
            StaticLLM(RULE_PAYLOAD),
            self.audit,
        )
        with patch("dojo_agent.rulegen.shutil.which", return_value=None):
            outcome = service.generate(1, write=True, output_dir=self.root / "rules")

        self.assertTrue(outcome.applied)
        self.assertFalse(outcome.needs_review)
        self.assertTrue((self.root / "rules" / "python.sqli.example.yaml").is_file())
        self.assertTrue(outcome.result["validation"]["static_ok"])
        self.assertIsNone(outcome.result["validation"]["semgrep_ok"])
        rows = self.audit.rows(task="rulegen")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["applied"])

    def test_invalid_yaml_does_not_write(self):
        payload = {**RULE_PAYLOAD, "yaml": "rules: ["}
        service = RuleGenService(
            make_config(self.root),
            FakeDefectDojo(),
            StaticLLM(payload),
            self.audit,
        )
        outcome = service.generate(1, write=True, output_dir=self.root / "rules")

        self.assertFalse(outcome.applied)
        self.assertTrue(outcome.needs_review)
        self.assertFalse((self.root / "rules").exists())
        self.assertFalse(outcome.result["validation"]["static_ok"])


if __name__ == "__main__":
    unittest.main()
