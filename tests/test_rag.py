import tempfile
import unittest
from pathlib import Path

from dojo_agent.rag import (
    KnowledgeBase,
    build_query,
    format_context,
    reference_summary,
    tokenize,
)

DOCS = {
    "cdn.md": "# CDN 供应链风险\n\n外部 CDN 脚本需要启用 SRI 和 crossorigin，否则无法校验资源完整性。\n",
    "sqli.md": "# SQL 注入修复\n\n使用参数化查询，禁止把用户输入拼接进 SQL 字符串。\n",
    "triage.md": "# 研判流程\n\n低置信度结论进入人工复核，误报标记 false_p。\n",
}


class RagTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for name, text in DOCS.items():
            (self.root / name).write_text(text, encoding="utf-8")
        self.kb = KnowledgeBase.load(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_tokenize_handles_english_and_cjk(self):
        tokens = tokenize("SQL 注入 CDN")
        self.assertIn("sql", tokens)
        self.assertIn("注", tokens)
        self.assertIn("注入", tokens)

    def test_stats(self):
        stats = self.kb.stats()
        self.assertEqual(stats["documents"], 3)
        self.assertGreaterEqual(stats["chunks"], 3)

    def test_search_ranks_relevant_document(self):
        results = self.kb.search("CDN SRI 完整性", top_k=2)
        self.assertTrue(results)
        self.assertEqual(results[0].source, "cdn.md")
        self.assertIn("SRI", results[0].text)

    def test_search_no_match(self):
        self.assertEqual(self.kb.search("zzzz-not-a-term"), [])

    def test_format_context_and_references(self):
        results = self.kb.search("参数化查询 SQL 注入", top_k=1)
        context = format_context(results)
        self.assertIn("SQL", context)
        self.assertIn("sqli.md", context)
        summary = reference_summary(results)
        self.assertIn("sqli.md", summary)

    def test_build_query(self):
        query = build_query(
            {
                "title": "SQL injection",
                "description": "user input concatenated",
                "cwe": 89,
                "vuln_id_from_tool": "python.sqli",
                "file_path": "app/db.py",
                "sast_source_object": "query = f'...'",
            },
        )
        self.assertIn("SQL injection", query)
        self.assertIn("CWE-89", query)


if __name__ == "__main__":
    unittest.main()
