from __future__ import annotations

from typing import Any

FP_LABELS = {"fp", "not_fp"}
JUDGEMENT_LABELS = {"agree", "disagree"}


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 4)


def compute_metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "total": len(rows),
        "resolved": sum(1 for row in rows if row.get("human_label")),
        "pending": sum(1 for row in rows if not row.get("human_label")),
        "applied": sum(1 for row in rows if row.get("applied")),
        "by_task": {},
    }

    for task in sorted({row["task"] for row in rows}):
        task_rows = [row for row in rows if row["task"] == task]
        entry: dict[str, Any] = {
            "total": len(task_rows),
            "resolved": 0,
            "pending": 0,
            "applied": 0,
            "accuracy": None,
            "fp_miss_rate": None,
        }
        if task == "false_positive":
            resolved = [row for row in task_rows if row.get("human_label") in FP_LABELS]
            human_fp = [row for row in resolved if row["human_label"] == "fp"]
            agreed = [
                row
                for row in resolved
                if bool(row["output"].get("is_false_positive")) == (row["human_label"] == "fp")
            ]
            missed = [
                row
                for row in human_fp
                if not bool(row["output"].get("is_false_positive"))
            ]
            entry.update(
                resolved=len(resolved),
                pending=len(task_rows) - len(resolved),
                applied=sum(1 for row in task_rows if row.get("applied")),
                accuracy=_ratio(len(agreed), len(resolved)),
                fp_miss_rate=_ratio(len(missed), len(human_fp)),
            )
        else:
            resolved = [row for row in task_rows if row.get("human_label") in JUDGEMENT_LABELS]
            agreed = [row for row in resolved if row["human_label"] == "agree"]
            entry.update(
                resolved=len(resolved),
                pending=len(task_rows) - len(resolved),
                applied=sum(1 for row in task_rows if row.get("applied")),
                accuracy=_ratio(len(agreed), len(resolved)),
            )
        summary["by_task"][task] = entry

    return summary
