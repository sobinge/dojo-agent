import unittest

from dojo_agent.config import DEFAULT_PROMPT_DIR
from dojo_agent.prompts import (
    build_messages,
    finding_to_vars,
    prompt_version,
    render,
)

SAMPLE_FINDING = {
    "id": 1,
    "title": "Possible SQL injection",
    "severity": "High",
    "cwe": 89,
    "test_type_name": "Semgrep JSON Report",
    "file_path": "app/db.py",
    "line": 42,
    "description": "User input is concatenated into a query.",
    "sast_source_object": "query = f\"SELECT * FROM users WHERE id={user_id}\"",
    "vuln_id_from_tool": "python.lang.security.audit.formatted-sql-query",
}


class PromptTests(unittest.TestCase):
    def test_render_replaces_placeholders_and_keeps_json_braces(self):
        template = '{"title": "{{title}}", "confidence": 0.0}'
        rendered = render(template, {"title": "SQLi"})
        self.assertEqual(rendered, '{"title": "SQLi", "confidence": 0.0}')

    def test_render_raises_on_missing_variable(self):
        with self.assertRaises(KeyError):
            render("{{missing}}", {})

    def test_finding_variables(self):
        variables = finding_to_vars(SAMPLE_FINDING)
        self.assertEqual(variables["cwe"], "CWE-89")
        self.assertEqual(variables["line"], "42")
        self.assertIn("SELECT", variables["code_snippet"])

    def test_build_messages(self):
        messages = build_messages("analysis", finding_to_vars(SAMPLE_FINDING), DEFAULT_PROMPT_DIR)
        self.assertEqual(messages[0]["role"], "system")
        self.assertEqual(messages[1]["role"], "user")
        self.assertIn("Possible SQL injection", messages[1]["content"])
        self.assertNotIn("{{", messages[1]["content"])

    def test_prompt_version_is_stable(self):
        self.assertEqual(prompt_version(DEFAULT_PROMPT_DIR), prompt_version(DEFAULT_PROMPT_DIR))
        self.assertEqual(len(prompt_version(DEFAULT_PROMPT_DIR)), 12)


if __name__ == "__main__":
    unittest.main()
