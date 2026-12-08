import json
import unittest

from dojo_agent.llm import JSONParseError, LLMError, extract_json, run_structured
from dojo_agent.models import FalsePositiveResult


class SequenceLLM:
    name = "fake"

    def __init__(self, outputs):
        self.outputs = list(outputs)
        self.calls = 0

    def complete(self, task, messages):
        self.calls += 1
        return self.outputs.pop(0)


VALID = {
    "is_false_positive": False,
    "confidence": 0.7,
    "reason": "数据流不可控",
    "evidence": "参数来自常量",
}


class LLMTests(unittest.TestCase):
    def test_extract_plain_json(self):
        self.assertEqual(extract_json(json.dumps(VALID)), VALID)

    def test_extract_fenced_json(self):
        text = f"```json\n{json.dumps(VALID)}\n```"
        self.assertEqual(extract_json(text), VALID)

    def test_extract_json_with_prose(self):
        text = f"结论如下：{json.dumps(VALID)} 请复核。"
        self.assertEqual(extract_json(text), VALID)

    def test_extract_rejects_non_json(self):
        with self.assertRaises(JSONParseError):
            extract_json("no json here")

    def test_extract_strips_control_tokens(self):
        self.assertEqual(extract_json('{"ok":<|endoftext|>true}'), {"ok": True})
        self.assertEqual(
            extract_json('```json\n{"ok": <|fim_middle|>true}\n```'),
            {"ok": True},
        )

    def test_retry_on_invalid_json(self):
        llm = SequenceLLM(["not json", json.dumps(VALID)])
        result, raw = run_structured("false_positive", [{"role": "user", "content": "x"}], FalsePositiveResult, llm)
        self.assertEqual(result.is_false_positive, False)
        self.assertEqual(llm.calls, 2)
        self.assertEqual(raw, json.dumps(VALID))

    def test_retry_on_schema_violation(self):
        invalid = {**VALID, "confidence": 9}
        llm = SequenceLLM([json.dumps(invalid), json.dumps(VALID)])
        result, _ = run_structured("false_positive", [{"role": "user", "content": "x"}], FalsePositiveResult, llm)
        self.assertEqual(result.confidence, 0.7)
        self.assertEqual(llm.calls, 2)

    def test_gives_up_after_max_retries(self):
        llm = SequenceLLM(["bad", "still bad", "nope"])
        with self.assertRaises(LLMError):
            run_structured("false_positive", [{"role": "user", "content": "x"}], FalsePositiveResult, llm)
        self.assertEqual(llm.calls, 3)


if __name__ == "__main__":
    unittest.main()
