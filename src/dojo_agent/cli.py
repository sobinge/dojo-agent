from __future__ import annotations

import argparse
import json
import os
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore", message=".*doesn't match a supported version.*")

from .audit import AuditStore  # noqa: E402
from .config import Config  # noqa: E402
from .defectdojo import DefectDojoClient, DefectDojoError  # noqa: E402
from .detection_metrics import compute_detection_metrics, render_dashboard  # noqa: E402
from .integrations.dependency_track import (  # noqa: E402
    DependencyTrackClient,
    DependencyTrackError,
    import_findings as import_dependency_track_findings,
)
from .integrations.zap import (  # noqa: E402
    ZapError,
    import_report as import_zap_report,
    run_api_scan,
    run_baseline,
)
from .llm import LLMError, OpenAICompatibleLLM, StubLLM, extract_json  # noqa: E402
from .metrics import compute_metrics  # noqa: E402
from .prompts import build_messages, finding_to_vars  # noqa: E402
from .rag import KnowledgeBase, format_context  # noqa: E402
from .rulegen import RuleGenService  # noqa: E402
from .triage import Outcome, TriageService  # noqa: E402

OPENAI_LIKE_PROVIDERS = {"openai", "openai-compatible", "vllm", "ollama", "deepseek"}


def _common_options() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--env-file", help="path to a .env file")
    common.add_argument("--json", action="store_true", help="emit JSON instead of text")
    common.add_argument("--dd-url", help="DefectDojo base URL (default: $DD_BASE_URL)")
    common.add_argument("--dd-token", help="DefectDojo API token (default: $DD_API_TOKEN)")
    common.add_argument(
        "--provider",
        choices=["stub", *sorted(OPENAI_LIKE_PROVIDERS)],
        help="LLM provider (default: $LLM_PROVIDER or stub)",
    )
    common.add_argument("--llm-base-url", help="OpenAI-compatible base URL")
    common.add_argument("--llm-api-key", help="LLM API key")
    common.add_argument("--model", help="LLM model name")
    common.add_argument("--threshold", type=float, help="confidence threshold for auto write-back")
    common.add_argument("--audit-db", help="SQLite audit database path")
    return common


def build_parser() -> argparse.ArgumentParser:
    common = _common_options()
    parser = argparse.ArgumentParser(
        prog="dojo-agent",
        description="LLM-assisted vulnerability triage for DefectDojo (ASOC).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in [
        ("analyze", "漏洞分析：根因、影响、利用条件、严重性核对、修复建议"),
        ("attribute", "风险归因：根因位置、根因类型、CWE、ATT&CK"),
        ("fp", "误报识别：判断是否为误报并给出置信度与证据"),
    ]:
        cmd = sub.add_parser(name, parents=[common], help=help_text)
        cmd.add_argument("--finding-id", type=int, required=True)
        cmd.add_argument("--apply", action="store_true", help="write back when confidence >= threshold")

    dedup = sub.add_parser("dedup", parents=[common], help="告警去重：识别同一 Test 内的重复告警")
    dedup.add_argument("--test-id", type=int, required=True)
    dedup.add_argument("--apply", action="store_true", help="merge groups above the confidence threshold")

    rulegen = sub.add_parser("rulegen", parents=[common], help="根据 Finding 生成并校验 Semgrep 规则")
    rulegen.add_argument("--finding-id", type=int, required=True)
    rulegen.add_argument("--output-dir", help="directory for generated rules")
    rulegen.add_argument("--no-write", action="store_true", help="validate without writing the rule file")

    rag = sub.add_parser("rag", parents=[common], help="检索本地知识库（BM25）")
    rag.add_argument("--query", help="retrieval query")
    rag.add_argument("--top-k", type=int, default=3)
    rag.add_argument("--stats", action="store_true", help="show knowledge base statistics")

    review = sub.add_parser("review", parents=[common], help="列出待人工复核的研判记录")
    review.add_argument("--task", choices=["analysis", "false_positive", "dedup", "attribution", "rulegen"])
    review.add_argument("--limit", type=int, default=50)
    review.add_argument(
        "--all",
        action="store_true",
        help="list every unresolved record, including high-confidence suggestions",
    )

    resolve = sub.add_parser("resolve", parents=[common], help="记录人工复核结论")
    resolve.add_argument("--audit-id", type=int, required=True)
    resolve.add_argument(
        "--label",
        required=True,
        choices=["fp", "not_fp", "agree", "disagree"],
        help="fp/not_fp for false_positive, agree/disagree for the other tasks",
    )

    stats = sub.add_parser("stats", parents=[common], help="统计研判准确率与误报漏判率")
    stats.add_argument("--task", choices=["analysis", "false_positive", "dedup", "attribution", "rulegen"])

    export = sub.add_parser("export", parents=[common], help="导出判错样本用于 few-shot 优化")
    export.add_argument("--task", default="false_positive", choices=["false_positive"])
    export.add_argument("--output", default="fewshot_false_positive.md")

    importer = sub.add_parser("import", parents=[common], help="导入任意 DefectDojo 支持的扫描报告")
    importer.add_argument("--scan-type", required=True)
    importer.add_argument("--file", required=True)
    importer.add_argument("--product-name", required=True)
    importer.add_argument("--product-type-name", default="Demo")
    importer.add_argument("--engagement-name", default="Imported")
    importer.add_argument("--test-title")
    importer.add_argument("--scan-date", help="override scan date (YYYY-MM-DD)")

    metrics = sub.add_parser("metrics", parents=[common], help="检测度量：覆盖率 / 误报率 / MTTR")
    metrics.add_argument("--product", type=int, help="limit to one product id")
    metrics.add_argument("--html", help="write an HTML dashboard to this path")

    sca = sub.add_parser("sca", parents=[common], help="导入 Dependency-Track SCA 结果")
    sca.add_argument("--file", help="Dependency-Track FPF JSON file")
    sca.add_argument("--project-uuid", help="Dependency-Track project UUID (pull via API)")
    sca.add_argument("--product-name", required=True)
    sca.add_argument("--product-type-name", default="Demo")
    sca.add_argument("--engagement-name", default="Dependency-Track")
    sca.add_argument("--test-title", default="Dependency-Track SCA")
    sca.add_argument("--scan-date", help="override scan date (YYYY-MM-DD)")

    dast = sub.add_parser("dast", parents=[common], help="运行或导入 ZAP DAST/API 扫描结果")
    dast.add_argument("--mode", choices=["baseline", "api"], default="baseline")
    dast.add_argument("--target", help="target URL for baseline scan")
    dast.add_argument("--spec", help="OpenAPI spec URL for API scan")
    dast.add_argument("--report", help="import an existing ZAP XML report instead of scanning")
    dast.add_argument("--output-dir", default="generated_reports")
    dast.add_argument("--image", default="ghcr.io/zaproxy/zaproxy:stable")
    dast.add_argument("--minutes", type=int, default=1)
    dast.add_argument("--no-import", action="store_true")
    dast.add_argument("--product-name", required=True)
    dast.add_argument("--product-type-name", default="Demo")
    dast.add_argument("--engagement-name", default="DAST")
    dast.add_argument("--test-title", default="ZAP Scan")
    dast.add_argument("--scan-date", help="override scan date (YYYY-MM-DD)")

    sub.add_parser("doctor", parents=[common], help="检查 DefectDojo 与 LLM 连通性")

    return parser


def _config(args: argparse.Namespace) -> Config:
    config = Config.from_env(args.env_file)
    return config.with_overrides(
        dd_base_url=args.dd_url,
        dd_api_token=args.dd_token,
        llm_provider=args.provider,
        llm_base_url=args.llm_base_url,
        llm_api_key=args.llm_api_key,
        llm_model=args.model,
        confidence_threshold=args.threshold,
        audit_db=Path(args.audit_db) if args.audit_db else None,
    )


def _build_llm(config: Config):
    if config.llm_provider == "stub":
        return StubLLM()
    if config.llm_provider in OPENAI_LIKE_PROVIDERS:
        return OpenAICompatibleLLM(
            base_url=config.llm_base_url,
            api_key=config.llm_api_key,
            model=config.llm_model,
            timeout=config.llm_timeout,
            json_mode=config.llm_json_mode,
        )
    raise ValueError(f"unsupported LLM provider: {config.llm_provider}")


def _build_dd(config: Config) -> DefectDojoClient:
    if not config.dd_api_token:
        raise DefectDojoError(
            "DD_API_TOKEN is not set. Create one at /api/key-v2 or via "
            "POST /api/v2/api-token-auth/ and export DD_API_TOKEN.",
        )
    return DefectDojoClient(
        base_url=config.dd_base_url,
        token=config.dd_api_token,
        timeout=config.request_timeout,
    )


def _build_service(config: Config) -> tuple[TriageService, AuditStore]:
    audit = AuditStore(config.audit_db)
    return TriageService(config, _build_dd(config), _build_llm(config), audit), audit


def _build_rulegen(config: Config) -> tuple[RuleGenService, AuditStore]:
    audit = AuditStore(config.audit_db)
    return RuleGenService(config, _build_dd(config), _build_llm(config), audit), audit


def _doctor(config: Config, as_json: bool) -> int:
    report: dict[str, object] = {
        "config": {
            "dd_base_url": config.dd_base_url,
            "dd_token": "set" if config.dd_api_token else "missing",
            "provider": config.llm_provider,
            "llm_base_url": config.llm_base_url,
            "llm_model": config.llm_model,
            "llm_api_key": "set" if config.llm_api_key else "missing",
            "json_mode": config.llm_json_mode,
            "threshold": config.confidence_threshold,
            "rag_enabled": config.rag_enabled,
            "rag_top_k": config.rag_top_k,
            "knowledge_dir": str(config.knowledge_dir),
        },
        "defectdojo": {"status": "skip", "detail": ""},
        "llm": {"status": "skip", "detail": ""},
        "rag": {"status": "skip", "detail": ""},
    }
    ok = True

    if not config.dd_api_token:
        ok = False
        report["defectdojo"] = {"status": "fail", "detail": "DD_API_TOKEN missing"}
    else:
        try:
            client = _build_dd(config)
            findings = client.list_findings(max_results=1)
            report["defectdojo"] = {
                "status": "ok",
                "detail": f"reachable, sample_count={len(findings)}",
            }
        except DefectDojoError as exc:
            ok = False
            report["defectdojo"] = {"status": "fail", "detail": str(exc)}

    if config.rag_enabled:
        kb = KnowledgeBase.load(config.knowledge_dir)
        stats = kb.stats()
        if stats["chunks"]:
            report["rag"] = {
                "status": "ok",
                "detail": f"documents={stats['documents']} chunks={stats['chunks']}",
            }
        else:
            report["rag"] = {
                "status": "fail",
                "detail": f"no markdown knowledge found in {config.knowledge_dir}",
            }
            ok = False
    else:
        report["rag"] = {"status": "skip", "detail": "RAG disabled"}

    if config.llm_provider == "stub":
        report["llm"] = {"status": "skip", "detail": "stub provider, no network call"}
    else:
        try:
            llm = _build_llm(config)
            raw = llm.complete(
                "_ping",
                [{"role": "user", "content": '只输出 JSON：{"ok": true}'}],
            )
            data = extract_json(raw)
            if data.get("ok") is not True:
                raise LLMError(f"unexpected ping payload: {data}")
            report["llm"] = {
                "status": "ok",
                "detail": f"model={config.llm_model}",
            }
        except LLMError as exc:
            ok = False
            report["llm"] = {"status": "fail", "detail": str(exc)}

    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        cfg = report["config"]
        dd = report["defectdojo"]
        llm = report["llm"]
        print(f"DefectDojo : {cfg['dd_base_url']} (token={cfg['dd_token']})")
        print(
            f"LLM        : provider={cfg['provider']} model={cfg['llm_model']} "
            f"key={cfg['llm_api_key']} json_mode={cfg['json_mode']}",
        )
        print(f"  base_url : {cfg['llm_base_url']}")
        print(f"  threshold: {cfg['threshold']}")
        print(f"  rag      : enabled={cfg['rag_enabled']} top_k={cfg['rag_top_k']}")
        print(f"DefectDojo check: {dd['status']} - {dd['detail']}")
        print(f"LLM check       : {llm['status']} - {llm['detail']}")
        print(f"RAG check       : {report['rag']['status']} - {report['rag']['detail']}")
    return 0 if ok else 1


def _export_fewshot(config: Config, output: str) -> int:
    audit = AuditStore(config.audit_db)
    try:
        rows = audit.disagreements("false_positive")
    finally:
        audit.close()

    if not rows:
        print("没有可用于 few-shot 的误报判错样本。")
        return 0

    defectdojo = _build_dd(config)
    sections = ["# Few-shot examples: false_positive", ""]
    written = 0
    for row in rows:
        finding_id = row.get("finding_id")
        if not finding_id:
            continue
        finding = defectdojo.get_finding(finding_id)
        messages = build_messages(
            "false_positive",
            finding_to_vars(finding),
            config.prompt_dir,
        )
        corrected = {
            "is_false_positive": row["human_label"] == "fp",
            "confidence": 1.0,
            "reason": "人工复核结论",
            "evidence": row["output"].get("evidence", ""),
        }
        sections.extend(
            [
                f"## Example (audit_id={row['id']}, finding_id={finding_id})",
                "### User",
                messages[1]["content"],
                "### Assistant",
                json.dumps(corrected, ensure_ascii=False, indent=2),
                "",
            ],
        )
        written += 1

    if written == 0:
        print("判错样本没有可用的 Finding 上下文，未生成文件。")
        return 0

    path = Path(output)
    path.write_text("\n".join(sections), encoding="utf-8")
    print(f"已导出 {written} 条判错样本到 {path}")
    return 0


def _print_outcome(outcome: Outcome, as_json: bool) -> None:
    if as_json:
        print(json.dumps(outcome.to_dict(), ensure_ascii=False, indent=2))
        return
    print(outcome.message)
    print(
        f"  audit_id={outcome.audit_id} confidence={outcome.confidence:.2f} "
        f"applied={outcome.applied} needs_review={outcome.needs_review}",
    )
    print(f"  model={outcome.model} prompt={outcome.prompt_version}")
    if outcome.retrieved:
        print("  retrieved:")
        print(json.dumps(outcome.retrieved, ensure_ascii=False, indent=2))
    print("  result:")
    print(json.dumps(outcome.result, ensure_ascii=False, indent=2))


def _target(row: dict) -> str:
    if row.get("finding_id"):
        return f"finding:{row['finding_id']}"
    if row.get("test_id"):
        return f"test:{row['test_id']}"
    return "-"


def _print_pending(rows: list[dict]) -> None:
    if not rows:
        print("没有待人工复核的记录。")
        return
    print(f"{'ID':>5}  {'TASK':<16} {'TARGET':<14} {'CONF':>6}  {'CREATED':<20}")
    for row in rows:
        print(
            f"{row['id']:>5}  {row['task']:<16} {_target(row):<14} "
            f"{row['confidence']:>6.2f}  {row['created_at']:<20}",
        )


def _print_metrics(summary: dict) -> None:
    print(
        f"total={summary['total']} resolved={summary['resolved']} "
        f"pending={summary['pending']} applied={summary['applied']}",
    )
    for task, entry in summary["by_task"].items():
        line = (
            f"  {task}: total={entry['total']} resolved={entry['resolved']} "
            f"accuracy={entry['accuracy']}"
        )
        if task == "false_positive":
            line += f" fp_miss_rate={entry['fp_miss_rate']}"
        print(line)


def _pct(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def _print_detection_metrics(metrics: dict) -> None:
    assets = metrics["assets"]
    findings = metrics["findings"]
    mttr = metrics["mttr_days"]
    tools = metrics["tools"]
    print(
        f"assets: total={assets['total']} scanned={assets['scanned']} "
        f"coverage={_pct(assets['coverage'])}",
    )
    print(
        f"findings: total={findings['total']} active={findings['active']} "
        f"false_positive={findings['false_positive']} ({_pct(findings['false_positive_rate'])}) "
        f"duplicate={findings['duplicate']} ({_pct(findings['duplicate_rate'])})",
    )
    print(
        f"mttr: average={mttr['average']} days sample={mttr['sample']}",
    )
    print(
        f"tools: categories={','.join(tools['categories']) or 'none'} "
        f"coverage={_pct(tools['category_coverage'])}",
    )
    print(f"  test_types: {', '.join(tools['test_types']) or 'none'}")
    print(f"severity: {metrics['severity']}")


def _print_import_result(result: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return
    statistics = result.get("statistics", {}).get("after", {})
    print(
        f"imported: product={result.get('product_id')} test={result.get('test_id')} "
        f"findings={statistics.get('total')}",
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = _config(args)

    try:
        if args.command == "doctor":
            return _doctor(config, args.json)

        if args.command == "rag":
            kb = KnowledgeBase.load(config.knowledge_dir)
            results = kb.search(args.query, args.top_k) if args.query else []
            if args.json:
                payload = {"stats": kb.stats(), "query": args.query, "results": [item.to_dict() for item in results]}
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                if args.query:
                    print(format_context(results))
                if args.stats or not args.query:
                    stats = kb.stats()
                    print(
                        f"knowledge: documents={stats['documents']} chunks={stats['chunks']} "
                        f"terms={stats['terms']}",
                    )
            return 0

        if args.command == "import":
            defectdojo = _build_dd(config)
            path = Path(args.file)
            result = defectdojo.import_scan(
                args.scan_type,
                path.name,
                path.read_bytes(),
                product_name=args.product_name,
                product_type_name=args.product_type_name,
                engagement_name=args.engagement_name,
                test_title=args.test_title,
                scan_date=args.scan_date,
                auto_create_context="true",
                deduplication_on_engagement="true",
            )
            _print_import_result(result, args.json)
            return 0

        if args.command == "metrics":
            defectdojo = _build_dd(config)
            params = {"product": args.product} if args.product else {}
            findings = defectdojo.list_findings(**params)
            products = (
                [defectdojo.get_product(args.product)]
                if args.product
                else defectdojo.list_products()
            )
            metrics = compute_detection_metrics(
                findings,
                products,
                defectdojo.list_tests(),
                defectdojo.list_engagements(),
            )
            if args.html:
                html_path = Path(args.html)
                html_path.parent.mkdir(parents=True, exist_ok=True)
                html_path.write_text(render_dashboard(metrics), encoding="utf-8")
            if args.json:
                print(json.dumps(metrics, ensure_ascii=False, indent=2))
            else:
                _print_detection_metrics(metrics)
                if args.html:
                    print(f"dashboard: {args.html}")
            return 0

        if args.command == "sca":
            defectdojo = _build_dd(config)
            if args.file:
                payload = json.loads(Path(args.file).read_text(encoding="utf-8"))
                findings = payload.get("findings", payload) if isinstance(payload, dict) else payload
            elif args.project_uuid:
                base_url = os.getenv("DEPENDENCY_TRACK_URL", "")
                api_key = os.getenv("DEPENDENCY_TRACK_API_KEY", "")
                if not base_url or not api_key:
                    raise DependencyTrackError(
                        "DEPENDENCY_TRACK_URL and DEPENDENCY_TRACK_API_KEY are required",
                    )
                findings = DependencyTrackClient(base_url, api_key).get_project_findings(
                    args.project_uuid,
                )
            else:
                raise ValueError("either --file or --project-uuid is required")
            result = import_dependency_track_findings(
                defectdojo,
                findings,
                product_name=args.product_name,
                product_type_name=args.product_type_name,
                engagement_name=args.engagement_name,
                test_title=args.test_title,
                project_uuid=args.project_uuid,
                scan_date=args.scan_date,
            )
            _print_import_result(result, args.json)
            return 0

        if args.command == "dast":
            defectdojo = _build_dd(config)
            if args.report:
                report = Path(args.report)
            elif args.mode == "baseline":
                if not args.target:
                    raise ValueError("--target is required for baseline scans")
                report = run_baseline(
                    args.target,
                    args.output_dir,
                    image=args.image,
                    minutes=args.minutes,
                )
            else:
                if not args.spec:
                    raise ValueError("--spec is required for API scans")
                report = run_api_scan(
                    args.spec,
                    args.output_dir,
                    target_url=args.target,
                    image=args.image,
                )
            if args.no_import:
                print(f"report: {report}")
                return 0
            result = import_zap_report(
                defectdojo,
                report,
                product_name=args.product_name,
                product_type_name=args.product_type_name,
                engagement_name=args.engagement_name,
                test_title=args.test_title,
                scan_date=args.scan_date,
            )
            _print_import_result(result, args.json)
            return 0

        if args.command == "rulegen":
            service, audit = _build_rulegen(config)
            try:
                outcome = service.generate(
                    args.finding_id,
                    write=not args.no_write,
                    output_dir=args.output_dir,
                )
            finally:
                audit.close()
            _print_outcome(outcome, args.json)
            return 0

        if args.command in {"analyze", "fp", "attribute", "dedup"}:
            service, audit = _build_service(config)
            try:
                if args.command == "analyze":
                    outcome = service.analyze(args.finding_id, apply=args.apply)
                elif args.command == "fp":
                    outcome = service.false_positive(args.finding_id, apply=args.apply)
                elif args.command == "attribute":
                    outcome = service.attribute(args.finding_id, apply=args.apply)
                else:
                    outcome = service.dedup(args.test_id, apply=args.apply)
            finally:
                audit.close()
            _print_outcome(outcome, args.json)
            return 0

        if args.command == "export":
            return _export_fewshot(config, args.output)

        audit = AuditStore(config.audit_db)
        try:
            if args.command == "review":
                if args.all:
                    rows = audit.unresolved(task=args.task, limit=args.limit)
                else:
                    rows = audit.pending(task=args.task, limit=args.limit)
                if args.json:
                    print(json.dumps(rows, ensure_ascii=False, indent=2))
                else:
                    _print_pending(rows)
                return 0

            if args.command == "resolve":
                row = audit.resolve(args.audit_id, args.label)
                if args.json:
                    print(json.dumps(row, ensure_ascii=False, indent=2))
                else:
                    print(f"audit {row['id']} 已记录人工结论：{row['human_label']}")
                return 0

            if args.command == "stats":
                summary = compute_metrics(audit.rows(task=args.task))
                if args.json:
                    print(json.dumps(summary, ensure_ascii=False, indent=2))
                else:
                    _print_metrics(summary)
                return 0
        finally:
            audit.close()
    except (
        DefectDojoError,
        DependencyTrackError,
        ZapError,
        LLMError,
        ValueError,
        KeyError,
        FileNotFoundError,
    ) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 2
