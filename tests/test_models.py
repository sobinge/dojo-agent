import unittest

from pydantic import ValidationError

from dojo_agent.models import (
    AnalysisResult,
    AttributionResult,
    DedupGroup,
    DedupResult,
    FalsePositiveResult,
)


class ModelTests(unittest.TestCase):
    def test_severity_is_normalized(self):
        result = AnalysisResult.model_validate(
            {
                "root_cause": "缺少参数化查询",
                "impact": "数据泄露",
                "exploit_condition": ["需登录"],
                "severity_check": {
                    "original": "high",
                    "suggested": "high",
                    "reason": "与原始一致",
                },
                "remediation": "使用参数化查询",
                "confidence": 0.8,
            },
        )
        self.assertEqual(result.severity_check.suggested.value, "High")

    def test_confidence_out_of_range_is_rejected(self):
        with self.assertRaises(ValidationError):
            FalsePositiveResult.model_validate(
                {
                    "is_false_positive": True,
                    "confidence": 1.5,
                    "reason": "x",
                    "evidence": "y",
                },
            )

    def test_cwe_is_normalized(self):
        result = AttributionResult.model_validate(
            {
                "root_cause_location": "app/db.py:42",
                "root_cause_type": "code",
                "cwe_mapping": ["89", "CWE-79"],
                "attack_technique": "T1190",
                "confidence": 0.7,
            },
        )
        self.assertEqual(result.cwe_mapping, ["CWE-79", "CWE-89"])
        self.assertEqual(result.root_cause_type.value, "code_defect")

    def test_dedup_rejects_overlapping_ids(self):
        with self.assertRaises(ValidationError):
            DedupResult(
                groups=[
                    DedupGroup(
                        representative_id=1,
                        duplicate_ids=[2],
                        merge_reason="x",
                        confidence=0.9,
                    ),
                ],
                kept_singletons=[2],
            )

    def test_dedup_rejects_representative_as_duplicate(self):
        with self.assertRaises(ValidationError):
            DedupResult(
                groups=[
                    DedupGroup(
                        representative_id=1,
                        duplicate_ids=[1],
                        merge_reason="x",
                        confidence=0.9,
                    ),
                ],
            )


if __name__ == "__main__":
    unittest.main()
