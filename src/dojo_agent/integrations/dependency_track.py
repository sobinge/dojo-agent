from __future__ import annotations

import json
from typing import Any

import requests

from ..defectdojo import DefectDojoClient

SCAN_TYPE = "Dependency Track Finding Packaging Format (FPF) Export"


class DependencyTrackError(RuntimeError):
    pass


class DependencyTrackClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        timeout: int = 30,
        session: requests.Session | None = None,
    ) -> None:
        if not api_key:
            raise DependencyTrackError("DEPENDENCY_TRACK_API_KEY is required")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.headers.update(
            {"X-Api-Key": api_key, "Accept": "application/json"},
        )

    def get_project_findings(self, project_uuid: str) -> list[dict[str, Any]]:
        url = f"{self.base_url}/api/v1/finding/project/{project_uuid}"
        try:
            response = self.session.get(url, timeout=self.timeout)
        except requests.RequestException as exc:
            raise DependencyTrackError(f"Dependency-Track request failed: {exc}") from exc
        if response.status_code >= 400:
            raise DependencyTrackError(
                f"Dependency-Track returned HTTP {response.status_code}: {response.text[:300]}",
            )
        payload = response.json()
        if isinstance(payload, dict):
            payload = payload.get("findings", [])
        if not isinstance(payload, list):
            raise DependencyTrackError("unexpected Dependency-Track findings payload")
        return payload


def build_fpf_report(
    findings: list[dict[str, Any]],
    project_uuid: str | None = None,
    project_name: str | None = None,
    project_version: str | None = None,
) -> dict[str, Any]:
    project = {}
    if project_uuid:
        project["uuid"] = project_uuid
    if project_name:
        project["name"] = project_name
    if project_version:
        project["version"] = project_version
    return {
        "meta": {"publisher": "dojo-agent"},
        "findings": findings,
        "project": project,
        "version": "1",
    }


def import_findings(
    defectdojo: DefectDojoClient,
    findings: list[dict[str, Any]],
    product_name: str,
    product_type_name: str | None = None,
    engagement_name: str = "Dependency-Track",
    test_title: str | None = None,
    project_uuid: str | None = None,
    scan_date: str | None = None,
) -> dict[str, Any]:
    report = build_fpf_report(findings, project_uuid=project_uuid)
    content = json.dumps(report, ensure_ascii=False).encode("utf-8")
    return defectdojo.import_scan(
        SCAN_TYPE,
        "dependency-track-findings.json",
        content,
        product_name=product_name,
        product_type_name=product_type_name,
        engagement_name=engagement_name,
        test_title=test_title,
        scan_date=scan_date,
        auto_create_context="true",
        deduplication_on_engagement="true",
        close_old_findings="false",
    )
