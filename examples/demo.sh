#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
export PYTHONPATH=src

: "${DD_API_TOKEN:?export DD_API_TOKEN first (DefectDojo -> /api/key-v2)}"

FINDING_ID="${FINDING_ID:-1}"
TEST_ID="${TEST_ID:-1}"

echo "== 1) 漏洞分析 =="
python3 -m dojo_agent analyze --finding-id "$FINDING_ID" --apply

echo "== 2) 误报识别（仅建议，不写回） =="
python3 -m dojo_agent fp --finding-id "$FINDING_ID"

echo "== 3) 告警去重 =="
python3 -m dojo_agent dedup --test-id "$TEST_ID"

echo "== 4) 待人工复核 =="
python3 -m dojo_agent review --limit 10

echo "== 5) RAG 知识库 =="
python3 -m dojo_agent rag --stats

echo "== 6) 研判指标 =="
python3 -m dojo_agent stats
