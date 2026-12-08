#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

read -r -s -p "DeepSeek API Key (sk-...): " LLM_KEY
echo

read -r -p "DefectDojo URL [http://localhost:8080]: " DD_URL
DD_URL="${DD_URL:-http://localhost:8080}"

DD_TOKEN="${DD_API_TOKEN:-}"
if [[ -z "${DD_TOKEN}" ]]; then
  echo "DefectDojo API Token：可直接粘贴；留空则用用户名/密码自动获取。"
  read -r -s -p "  Token（留空自动获取）: " DD_TOKEN
  echo
fi

if [[ -z "${DD_TOKEN}" ]]; then
  # The password is read by getpass inside Python, never passed on the command line.
  DD_TOKEN="$(python3 - "${DD_URL}" <<'PY'
import getpass
import json
import sys
import urllib.request

url = sys.argv[1]
user = input("  Username [admin]: ").strip() or "admin"
password = getpass.getpass("  Password: ")
payload = json.dumps({"username": user, "password": password}).encode()
request = urllib.request.Request(
    url.rstrip("/") + "/api/v2/api-token-auth/",
    data=payload,
    headers={"Content-Type": "application/json"},
    method="POST",
)
try:
    with urllib.request.urlopen(request, timeout=15) as response:
        print(json.load(response)["token"])
except Exception as exc:  # noqa: BLE001 - surface the reason to the user
    print(f"自动获取 Token 失败：{exc}", file=sys.stderr)
    sys.exit(1)
PY
)"
fi

if [[ -z "${LLM_KEY}" || -z "${DD_TOKEN}" ]]; then
  echo "DeepSeek API Key 和 DefectDojo Token 都不能为空。" >&2
  exit 1
fi

python3 - "${LLM_KEY}" "${DD_TOKEN}" "${DD_URL}" <<'PY'
import sys
from pathlib import Path

llm_key, dd_token, dd_url = sys.argv[1], sys.argv[2], sys.argv[3]
path = Path(".env")
lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def upsert(lines, key, value):
    result = []
    replaced = False
    for line in lines:
        if line.strip().startswith(f"{key}="):
            result.append(f"{key}={value}")
            replaced = True
        else:
            result.append(line)
    if not replaced:
        result.append(f"{key}={value}")
    return result


defaults = {
    "DD_BASE_URL": dd_url,
    "LLM_PROVIDER": "deepseek",
    "LLM_BASE_URL": "https://api.deepseek.com/v1",
    "LLM_MODEL": "deepseek-chat",
    "LLM_JSON_MODE": "true",
    "LLM_TIMEOUT": "120",
    "CONFIDENCE_THRESHOLD": "0.6",
    "AUDIT_DB": "./audit.db",
    "MAX_DEDUP_FINDINGS": "200",
}
for key, value in defaults.items():
    if not any(line.strip().startswith(f"{key}=") for line in lines):
        lines.append(f"{key}={value}")

lines = upsert(lines, "LLM_API_KEY", llm_key)
lines = upsert(lines, "DD_API_TOKEN", dd_token)
lines = upsert(lines, "DD_BASE_URL", dd_url)
path.write_text("\n".join(lines) + "\n", encoding="utf-8")
PY

chmod 600 .env
echo "已写入 .env（权限 600）。现在可以运行："
echo "  PYTHONPATH=src python3 -m dojo_agent doctor"
