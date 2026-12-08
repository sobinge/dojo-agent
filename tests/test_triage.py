import json
import tempfile
import unittest
from pathlib import Path

from dojo_agent.audit import AuditStore
from dojo_agent.config import DEFAULT_PROMPT_DIR, Config
from dojo_agent.triage import TriageService

FINDING = {
    "id": 1,
    "title": "Possible SQL injection",
    "severity": "High",
    "cwe": 89,
    "test_type_name": "Semgrep JSON Report",
    "file_path": "app/db.py",
    "line": 42,
    "description": "User input is concatenated into a query.",
    "sast_source_object": 'query = f"SELECT * FROM users WHERE id={user_id}"',
    "vuln_id_from_tool": "python.lang.security.audit.formatted-sql-query",
    "tags": ["existing"],
}

FP_HIGH = {
    "is_false_positive": True,
    "confidence": 0.9,
    "reason": "值来自常量，用户不可控",
    "evidence": "user_id = 1",
}

FP_LOW = {**FP_HIGH, "confidence": 0.4}

ANALYSIS = {
    "root_cause": "用户输入进入 SQL 拼接",
    "impact": "可读取任意数据",
    "exploit_condition": ["接口对外可达"],
    "severity_check": {"original": "High", "suggested": "High", "reason": "一致"},
    "remediation": "使用参数化查询",
    "confidence": 0.8,
}

ATTRIBUTION = {
    "root_cause_location": "app/db.py:42",
    "root_cause_type": "code_defect",
    "cwe_mapping": ["CWE-89"],
    "attack_technique": "T1190",
    "confidence": 0.8,
}

DEDUP = {
    "groups": [
        {
            "representative_id": 1,
            "duplicate_ids": [2],
            "merge_reason": "同文件同行同规则",
            "confidence": 0.9,
        },
    ],
    "kept_singletons": [3],
}


class StaticLLM:
    name = "fake"

    def __init__(self, payloads):
        self.payloads = payloads

    def complete(self, task, messages):
        return json.dumps(self.payloads[task], ensure_ascii=False)


class FakeDefectDojo:
    def __init__(self, findings=None):
        self.finding = FINDING
        self.findings = findings or [
            {**FINDING, "id": 1},
            {**FINDING, "id": 2},
            {**FINDING, "id": 3, "file_path": "app/other.py"},
        ]
        self.patches = []
        self.notes = []
        self.tags = []
        self.duplicates = []

    def get_finding(self, finding_id):
        return self.finding

    def patch_finding(self, finding_id, payload):
        self.patches.append((finding_id, payload))
        return {}

    def add_note(self, finding_id, entry, private=False):
        self.notes.append((finding_id, entry))
        return {}

    def add_tags(self, finding_id, tags):
        self.tags.append((finding_id, tags))
        return {}

    def mark_duplicate(self, duplicate_id, representative_id):
        self.duplicates.append((duplicate_id, representative_id))

    def list_test_findings(self, test_id, max_results=None):
        return self.findings


def make_config(tmpdir: Path, threshold: float = 0.6) -> Config:
    return Config(
        dd_base_url="http://localhost:8080",
        dd_api_token="token",
        llm_provider="stub",
        llm_base_url="",
        llm_api_key="",
        llm_model="fake",
        llm_timeout=1,
        llm_json_mode=True,
        confidence_threshold=threshold,
        audit_db=tmpdir / "audit.db",
        prompt_dir=DEFAULT_PROMPT_DIR,
        max_dedup_findings=100,
        request_timeout=1,
        rag_enabled=False,
        rag_top_k=3,
        knowledge_dir=DEFAULT_PROMPT_DIR.parent / "knowledge",
        rule_output_dir=Path(tmpdir) / "generated_rules",
    )


class TriageServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.audit = AuditStore(Path(self.tmp.name) / "audit.db")

    def tearDown(self):
        self.audit.close()
        self.tmp.cleanup()

    def _service(self, payloads, threshold=0.6, dd=None):
        dd = dd or FakeDefectDojo()
        service = TriageService(
            make_config(Path(self.tmp.name), threshold),
            dd,
            StaticLLM(payloads),
            self.audit,
        )
        return service, dd

    def test_false_positive_applies_above_threshold(self):
        service, dd = self._service({"false_positive": FP_HIGH})
        outcome = service.false_positive(1, apply=True)

        self.assertTrue(outcome.applied)
        self.assertFalse(outcome.needs_review)
        self.assertEqual(dd.patches, [(1, {"false_p": True, "active": False})])
        self.assertIn("判定：误报", dd.notes[0][1])
        self.assertIn("ai-false-positive", dd.tags[0][1])
        rows = self.audit.rows(task="false_positive")
        self.assertTrue(rows[0]["applied"])

    def test_false_positive_does_not_apply_below_threshold(self):
        service, dd = self._service({"false_positive": FP_LOW})
        outcome = service.false_positive(1, apply=True)

        self.assertFalse(outcome.applied)
        self.assertTrue(outcome.needs_review)
        self.assertEqual(dd.patches, [])
        self.assertEqual(dd.notes, [])
        rows = self.audit.rows(task="false_positive")
        self.assertTrue(rows[0]["needs_review"])

    def test_analysis_writes_note_and_tags(self):
        service, dd = self._service({"analysis": ANALYSIS})
        outcome = service.analyze(1, apply=True)

        self.assertTrue(outcome.applied)
        self.assertIn("根因：", dd.notes[0][1])
        self.assertIn("ai-analysis", dd.tags[0][1])

    def test_attribution_writes_note(self):
        service, dd = self._service({"attribution": ATTRIBUTION})
        outcome = service.attribute(1, apply=True)

        self.assertTrue(outcome.applied)
        self.assertIn("CWE-89", dd.notes[0][1])

    def test_dedup_applies_high_confidence_group(self):
        service, dd = self._service({"dedup": DEDUP})
        outcome = service.dedup(1, apply=True)

        self.assertTrue(outcome.applied)
        self.assertEqual(dd.duplicates, [(2, 1)])
        self.assertIn("已合并 1 条", outcome.message)

    def test_dedup_skips_low_confidence_group(self):
        payload = {
            "groups": [
                {
                    "representative_id": 1,
                    "duplicate_ids": [2],
                    "merge_reason": "不确定",
                    "confidence": 0.3,
                },
            ],
            "kept_singletons": [3],
        }
        service, dd = self._service({"dedup": payload})
        outcome = service.dedup(1, apply=True)

        self.assertFalse(outcome.applied)
        self.assertTrue(outcome.needs_review)
        self.assertEqual(dd.duplicates, [])


if __name__ == "__main__":
    unittest.main()
