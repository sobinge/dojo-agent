# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-08

### Added

- Detection metrics command: asset coverage, false-positive rate, duplicate rate, MTTR, tool category coverage and severity distribution.
- HTML detection metrics dashboard (`metrics --html`) plus example dashboard and screenshots.
- Dependency-Track SCA connector: FPF file import and `/api/v1/finding/project/{uuid}` API pull.
- ZAP DAST connector: baseline scan, OpenAPI API scan, and XML report import via Docker.
- Generic `import` command for any DefectDojo-supported scan report (including Burp REST API / GraphQL).
- Example Dependency-Track, ZAP and Burp API reports.
- 77 offline unit tests, including metrics and connector tests.
- DefectDojo built-in metrics page screenshot and detection dashboard screenshot.

### Changed

- DefectDojo client supports products, tests, engagements, generic import and pagination reuse.
- README documents SCA, DAST/API, detection metrics and tool coverage.

## [0.2.0] - 2026-12-08

### Added

- Local BM25 knowledge base (`knowledge/`) with retrieval-augmented prompts for analysis, false-positive detection, attribution and rule generation.
- `rag` command for knowledge base statistics and query inspection.
- `rulegen` command that generates Semgrep rules from findings and retrieved knowledge.
- Rule validation pipeline: YAML structure checks, required-field validation, and optional Semgrep positive/negative execution.
- Generated rule example (`examples/generated_rule.yaml`) and rule-generation screenshot.
- RAG reference display in DefectDojo notes and retrieved-context audit records.
- Doctor reports knowledge base status.
- 66 offline unit tests, including RAG and rule generation.

### Changed

- Prompt templates now include a `参考知识` section populated from retrieval.
- Audit schema adds `retrieved_json` with automatic migration for existing databases.
- CLI adds `rag` and `rulegen`, and extends review/stats task choices.

## [0.1.0] - 2026-12-08

### Added

- Four LLM-assisted triage tasks: vulnerability analysis, alert deduplication, false-positive detection, and risk attribution.
- DefectDojo integration for reading findings, writing notes and tags, updating false-positive status, and merging duplicates.
- JSON Schema validation with automatic retries and confidence-based write-back gating.
- SQLite audit trail with model, prompt version, input hash, confidence, applied state, and human review labels.
- Accuracy, false-positive miss rate, and automation metrics.
- Human review workflow (`review`, `resolve`) and few-shot export for misclassified samples.
- DeepSeek default configuration plus support for OpenAI-compatible endpoints (OpenAI, vLLM, Ollama).
- 50 offline unit tests and GitHub Actions CI.

### Fixed

- Duplicate merge requests now use the trailing slash required by DefectDojo's `APPEND_SLASH` handling.
- LLM control tokens such as `<|endoftext|>` are stripped before JSON parsing.
- Pagination advances by the actual page size returned by the server.
- LLM requests retry with exponential backoff on 429/5xx responses and honor `Retry-After`.
- Human review labels are validated against the task type.
- `.env` files use last-value-wins semantics, so appended keys are not shadowed by empty defaults.
- Fresh environments receive the complete DeepSeek configuration when secrets are set up.
- Secrets setup no longer passes the password on the command line.

### Security

- `.env` is gitignored and written with `600` permissions.
- API credentials are never printed by the doctor command.
- Scan content is truncated before being sent to the model; production deployments should add further redaction and prompt-injection defenses.
