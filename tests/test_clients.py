import io
import json
import unittest
from contextlib import redirect_stderr

from dojo_agent.cli import build_parser
from dojo_agent.defectdojo import DefectDojoClient, DefectDojoError
from dojo_agent.llm import LLMError, OpenAICompatibleLLM


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text="", headers=None):
        self.status_code = status_code
        self.payload = payload
        self.text = text or (json.dumps(payload) if payload is not None else "")
        self.content = self.text.encode("utf-8")
        self.headers = headers or {}

    def json(self):
        return self.payload


class FakeSession:
    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.calls = []
        self.headers = {}

    def request(self, method, url, timeout=None, **kwargs):
        self.calls.append(("request", method, url, kwargs))
        return self.responses.pop(0)

    def post(self, url, headers=None, json=None, timeout=None):
        self.calls.append(("post", url, json, headers))
        return self.responses.pop(0)


class OpenAIClientTests(unittest.TestCase):
    def test_complete_parses_content_and_sends_json_mode(self):
        session = FakeSession(
            [FakeResponse(payload={"choices": [{"message": {"content": '{"ok": true}'}}]})],
        )
        client = OpenAICompatibleLLM(
            base_url="http://127.0.0.1:8000/v1",
            api_key="",
            model="local-model",
            session=session,
        )
        content = client.complete("analysis", [{"role": "user", "content": "x"}])
        self.assertEqual(content, '{"ok": true}')
        _, url, payload, _ = session.calls[0]
        self.assertTrue(url.endswith("/chat/completions"))
        self.assertEqual(payload["model"], "local-model")
        self.assertEqual(payload["response_format"], {"type": "json_object"})

    def test_http_error_raises(self):
        session = FakeSession([FakeResponse(status_code=401, text="denied")])
        client = OpenAICompatibleLLM("http://127.0.0.1:8000/v1", "", "m", session=session)
        with self.assertRaises(LLMError):
            client.complete("analysis", [{"role": "user", "content": "x"}])

    def test_retries_on_429(self):
        session = FakeSession(
            [
                FakeResponse(status_code=429, text="rate limited", headers={"Retry-After": "0"}),
                FakeResponse(payload={"choices": [{"message": {"content": '{"ok": true}'}}]}),
            ],
        )
        client = OpenAICompatibleLLM(
            "http://127.0.0.1:8000/v1",
            "",
            "m",
            session=session,
            backoff_base=0,
        )
        content = client.complete("analysis", [{"role": "user", "content": "x"}])
        self.assertEqual(content, '{"ok": true}')
        self.assertEqual(len(session.calls), 2)

    def test_exhausts_retries_on_500(self):
        session = FakeSession([FakeResponse(status_code=500, text="boom") for _ in range(3)])
        client = OpenAICompatibleLLM(
            "http://127.0.0.1:8000/v1",
            "",
            "m",
            session=session,
            backoff_base=0,
        )
        with self.assertRaises(LLMError):
            client.complete("analysis", [{"role": "user", "content": "x"}])
        self.assertEqual(len(session.calls), 3)


class DefectDojoClientTests(unittest.TestCase):
    def test_pagination(self):
        session = FakeSession(
            [
                FakeResponse(payload={"count": 3, "next": "page2", "results": [{"id": 1}]}),
                FakeResponse(payload={"count": 3, "next": None, "results": [{"id": 2}, {"id": 3}]}),
            ],
        )
        client = DefectDojoClient("http://dd", "token", session=session)
        findings = client.list_findings(test=1)
        self.assertEqual([item["id"] for item in findings], [1, 2, 3])
        first = session.calls[0][3]["params"]
        self.assertEqual(first["offset"], 0)
        second = session.calls[1][3]["params"]
        # The server returned one result, so the next offset must be 1 even
        # though the requested page size was 200.
        self.assertEqual(second["offset"], 1)

    def test_add_note_path(self):
        session = FakeSession([FakeResponse(payload={"id": 1})])
        client = DefectDojoClient("http://dd", "token", session=session)
        client.add_note(7, "hello")
        method, url, payload, _ = session.calls[0][1], session.calls[0][2], session.calls[0][3]["json"], None
        self.assertEqual(method, "POST")
        self.assertTrue(url.endswith("/api/v2/findings/7/notes/"))
        self.assertEqual(payload, {"entry": "hello", "private": False})

    def test_http_error_raises(self):
        session = FakeSession([FakeResponse(status_code=403, text="denied")])
        client = DefectDojoClient("http://dd", "token", session=session)
        with self.assertRaises(DefectDojoError):
            client.get_finding(1)

    def test_missing_token_is_rejected(self):
        with self.assertRaises(DefectDojoError):
            DefectDojoClient("http://dd", "")

    def test_mark_duplicate_uses_trailing_slash(self):
        session = FakeSession([FakeResponse(status_code=204)])
        client = DefectDojoClient("http://dd", "token", session=session)
        client.mark_duplicate(2, 1)
        _, method, url, _ = session.calls[0]
        self.assertEqual(method, "POST")
        self.assertTrue(url.endswith("/api/v2/findings/2/original/1/"))


class CliParserTests(unittest.TestCase):
    def test_analyze_parses(self):
        args = build_parser().parse_args(["analyze", "--finding-id", "3", "--apply", "--json"])
        self.assertEqual(args.command, "analyze")
        self.assertEqual(args.finding_id, 3)
        self.assertTrue(args.apply)
        self.assertTrue(args.json)

    def test_dedup_parses(self):
        args = build_parser().parse_args(["dedup", "--test-id", "1"])
        self.assertEqual(args.command, "dedup")
        self.assertEqual(args.test_id, 1)

    def test_resolve_requires_label(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            build_parser().parse_args(["resolve", "--audit-id", "1"])

    def test_review_all_parses(self):
        args = build_parser().parse_args(["review", "--all", "--task", "false_positive"])
        self.assertTrue(args.all)
        self.assertEqual(args.task, "false_positive")

    def test_rag_parses(self):
        args = build_parser().parse_args(["rag", "--query", "CDN SRI", "--top-k", "2"])
        self.assertEqual(args.command, "rag")
        self.assertEqual(args.query, "CDN SRI")
        self.assertEqual(args.top_k, 2)

    def test_rulegen_parses(self):
        args = build_parser().parse_args(["rulegen", "--finding-id", "1", "--no-write"])
        self.assertEqual(args.command, "rulegen")
        self.assertEqual(args.finding_id, 1)
        self.assertTrue(args.no_write)

    def test_export_parses(self):
        args = build_parser().parse_args(
            ["export", "--task", "false_positive", "--output", "fewshot.md"],
        )
        self.assertEqual(args.command, "export")
        self.assertEqual(args.output, "fewshot.md")


if __name__ == "__main__":
    unittest.main()
