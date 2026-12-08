from __future__ import annotations

from typing import Any

import requests


class DefectDojoError(RuntimeError):
    pass


class DefectDojoClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        timeout: int = 30,
        session: requests.Session | None = None,
    ) -> None:
        if not token:
            raise DefectDojoError("DD_API_TOKEN is required")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Token {token}",
                "Accept": "application/json",
            },
        )

    def _request(self, method: str, path: str, **kwargs) -> Any:
        url = f"{self.base_url}{path}"
        try:
            response = self.session.request(method, url, timeout=self.timeout, **kwargs)
        except requests.RequestException as exc:
            raise DefectDojoError(f"DefectDojo request failed: {method} {path}: {exc}") from exc
        if response.status_code >= 400:
            body = response.text[:500]
            raise DefectDojoError(
                f"DefectDojo returned HTTP {response.status_code} for {method} {path}: {body}",
            )
        if response.status_code == 204 or not response.content:
            return None
        try:
            return response.json()
        except ValueError:
            return response.text

    def get_finding(self, finding_id: int) -> dict[str, Any]:
        return self._request("GET", f"/api/v2/findings/{finding_id}/")

    def _paginate(
        self,
        path: str,
        max_results: int | None = None,
        **params: Any,
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        offset = 0
        page_size = 200
        while True:
            query = {**params, "limit": page_size, "offset": offset}
            data = self._request("GET", path, params=query)
            if isinstance(data, list):
                results.extend(data)
                break
            page = data.get("results", [])
            results.extend(page)
            if max_results is not None and len(results) >= max_results:
                return results[:max_results]
            if not page or not data.get("next"):
                break
            # Advance by the real page size: servers may cap the requested limit.
            offset += len(page)
        return results

    def list_findings(self, max_results: int | None = None, **params: Any) -> list[dict[str, Any]]:
        return self._paginate("/api/v2/findings/", max_results=max_results, **params)

    def list_products(self, max_results: int | None = None, **params: Any) -> list[dict[str, Any]]:
        return self._paginate("/api/v2/products/", max_results=max_results, **params)

    def list_tests(self, max_results: int | None = None, **params: Any) -> list[dict[str, Any]]:
        return self._paginate("/api/v2/tests/", max_results=max_results, **params)

    def list_engagements(self, max_results: int | None = None, **params: Any) -> list[dict[str, Any]]:
        return self._paginate("/api/v2/engagements/", max_results=max_results, **params)

    def import_scan(
        self,
        scan_type: str,
        filename: str,
        content: bytes,
        **fields: Any,
    ) -> dict[str, Any]:
        data = {
            "scan_type": scan_type,
            **{key: value for key, value in fields.items() if value is not None},
        }
        files = {"file": (filename, content, "application/octet-stream")}
        return self._request("POST", "/api/v2/import-scan/", data=data, files=files)

    def list_test_findings(self, test_id: int, max_results: int | None = None) -> list[dict[str, Any]]:
        return self.list_findings(test=test_id, max_results=max_results)

    def patch_finding(self, finding_id: int, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("PATCH", f"/api/v2/findings/{finding_id}/", json=payload)

    def add_note(self, finding_id: int, entry: str, private: bool = False) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v2/findings/{finding_id}/notes/",
            json={"entry": entry, "private": private},
        )

    def add_tags(self, finding_id: int, tags: list[str]) -> dict[str, Any]:
        finding = self.get_finding(finding_id)
        existing = finding.get("tags") or []
        merged = sorted({*existing, *tags})
        return self.patch_finding(finding_id, {"tags": merged})

    def mark_duplicate(self, duplicate_id: int, representative_id: int) -> None:
        self._request(
            "POST",
            f"/api/v2/findings/{duplicate_id}/original/{representative_id}/",
        )

    def get_product(self, product_id: int) -> dict[str, Any]:
        return self._request("GET", f"/api/v2/products/{product_id}/")
