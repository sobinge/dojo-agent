from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..defectdojo import DefectDojoClient

ZAP_SCAN_TYPE = "ZAP Scan"
DEFAULT_IMAGE = "ghcr.io/zaproxy/zaproxy:stable"


class ZapError(RuntimeError):
    pass


def _run_container(
    image: str,
    arguments: list[str],
    output_dir: Path | str,
    timeout: int,
) -> Path:
    if shutil.which("docker") is None:
        raise ZapError("docker is required to run ZAP scans")
    target = Path(output_dir)
    target.mkdir(parents=True, exist_ok=True)
    command = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{target.resolve()}:/zap/wrk/:rw",
        image,
        *arguments,
    ]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ZapError(f"ZAP execution failed: {exc}") from exc
    if completed.returncode not in (0, 1):
        raise ZapError(
            f"ZAP exited with {completed.returncode}: {completed.stderr[-800:]}",
        )
    return target


def run_baseline(
    target_url: str,
    output_dir: Path | str,
    image: str = DEFAULT_IMAGE,
    timeout: int = 900,
    minutes: int = 1,
) -> Path:
    output = _run_container(
        image,
        [
            "zap-baseline.py",
            "-t",
            target_url,
            "-x",
            "zap-baseline.xml",
            "-I",
            "-m",
            str(minutes),
        ],
        output_dir,
        timeout,
    )
    report = output / "zap-baseline.xml"
    if not report.is_file():
        raise ZapError(f"ZAP report not found: {report}")
    return report


def run_api_scan(
    spec_url: str,
    output_dir: Path | str,
    target_url: str | None = None,
    image: str = DEFAULT_IMAGE,
    timeout: int = 900,
) -> Path:
    arguments = [
        "zap-api-scan.py",
        "-t",
        spec_url,
        "-f",
        "openapi",
        "-x",
        "zap-api.xml",
        "-I",
    ]
    if target_url:
        arguments.extend(["-O", target_url])
    output = _run_container(image, arguments, output_dir, timeout)
    report = output / "zap-api.xml"
    if not report.is_file():
        raise ZapError(f"ZAP API report not found: {report}")
    return report


def import_report(
    defectdojo: DefectDojoClient,
    report_path: Path | str,
    product_name: str,
    product_type_name: str | None = None,
    engagement_name: str = "DAST",
    test_title: str | None = None,
    scan_date: str | None = None,
) -> dict[str, Any]:
    path = Path(report_path)
    if not path.is_file():
        raise ZapError(f"ZAP report not found: {path}")
    return defectdojo.import_scan(
        ZAP_SCAN_TYPE,
        path.name,
        path.read_bytes(),
        product_name=product_name,
        product_type_name=product_type_name,
        engagement_name=engagement_name,
        test_title=test_title,
        scan_date=scan_date,
        auto_create_context="true",
        deduplication_on_engagement="true",
        close_old_findings="false",
    )
