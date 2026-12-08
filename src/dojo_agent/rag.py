from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EN_TOKEN_RE = re.compile(r"[a-z0-9_]+")
CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")
TITLE_RE = re.compile(r"^\s*#\s+(.+)$", re.MULTILINE)


def tokenize(text: str) -> list[str]:
    lowered = text.lower()
    tokens = EN_TOKEN_RE.findall(lowered)
    for run in CJK_RUN_RE.findall(lowered):
        tokens.extend(run)
        tokens.extend(run[index : index + 2] for index in range(len(run) - 1))
    return tokens


def _extract_title(text: str, fallback: str) -> str:
    match = TITLE_RE.search(text)
    return match.group(1).strip() if match else fallback


def _chunk_text(text: str, max_chars: int) -> list[str]:
    paragraphs = [part.strip() for part in re.split(r"\n\s*\n", text) if part.strip()]
    chunks: list[str] = []
    current = ""
    for paragraph in paragraphs:
        if len(paragraph) > max_chars:
            if current:
                chunks.append(current)
                current = ""
            for start in range(0, len(paragraph), max_chars):
                chunks.append(paragraph[start : start + max_chars])
            continue
        candidate = f"{current}\n\n{paragraph}" if current else paragraph
        if len(candidate) > max_chars:
            chunks.append(current)
            current = paragraph
        else:
            current = candidate
    if current:
        chunks.append(current)
    return chunks


@dataclass(frozen=True)
class RetrievedChunk:
    source: str
    title: str
    text: str
    score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "title": self.title,
            "score": round(self.score, 4),
        }


@dataclass
class _Chunk:
    source: str
    title: str
    text: str
    tokens: list[str]
    term_freq: Counter


class KnowledgeBase:
    """Small BM25 knowledge base over local markdown files."""

    def __init__(self, chunks: list[_Chunk]) -> None:
        self.chunks = chunks
        self.doc_freq: Counter = Counter()
        for chunk in chunks:
            self.doc_freq.update(set(chunk.tokens))
        self.total_chunks = len(chunks)
        self.avg_length = (
            sum(len(chunk.tokens) for chunk in chunks) / len(chunks) if chunks else 0.0
        )

    @classmethod
    def load(cls, root: Path | str, max_chars: int = 900) -> "KnowledgeBase":
        path = Path(root)
        chunks: list[_Chunk] = []
        if not path.is_dir():
            return cls([])
        for file_path in sorted(path.rglob("*.md")):
            text = file_path.read_text(encoding="utf-8")
            title = _extract_title(text, file_path.stem)
            for piece in _chunk_text(text, max_chars):
                tokens = tokenize(piece)
                chunks.append(
                    _Chunk(
                        source=str(file_path.relative_to(path)),
                        title=title,
                        text=piece,
                        tokens=tokens,
                        term_freq=Counter(tokens),
                    ),
                )
        return cls(chunks)

    def stats(self) -> dict[str, Any]:
        return {
            "documents": len({chunk.source for chunk in self.chunks}),
            "chunks": len(self.chunks),
            "terms": len(self.doc_freq),
        }

    def search(self, query: str, top_k: int = 3) -> list[RetrievedChunk]:
        query_terms = set(tokenize(query))
        if not query_terms or not self.chunks:
            return []
        k1, b = 1.5, 0.75
        scored: list[tuple[float, _Chunk]] = []
        for chunk in self.chunks:
            length = len(chunk.tokens)
            score = 0.0
            for term in query_terms:
                tf = chunk.term_freq.get(term, 0)
                if not tf:
                    continue
                df = self.doc_freq.get(term, 0)
                idf = math.log(1 + (self.total_chunks - df + 0.5) / (df + 0.5))
                denominator = tf + k1 * (1 - b + b * length / self.avg_length)
                score += idf * (tf * (k1 + 1)) / denominator
            if score > 0:
                scored.append((score, chunk))
        scored.sort(key=lambda item: item[0], reverse=True)
        return [
            RetrievedChunk(
                source=chunk.source,
                title=chunk.title,
                text=chunk.text,
                score=score,
            )
            for score, chunk in scored[:top_k]
        ]


def build_query(finding: dict[str, Any]) -> str:
    parts = [
        str(finding.get("title") or ""),
        str(finding.get("description") or ""),
        str(finding.get("vuln_id_from_tool") or ""),
        str(finding.get("file_path") or ""),
    ]
    cwe = finding.get("cwe")
    if cwe not in (None, "", 0, "0"):
        parts.append(f"CWE-{cwe}")
    for key in ("sast_source_object", "sast_sink_object", "payload"):
        value = finding.get(key)
        if value:
            parts.append(str(value)[:1200])
    return "\n".join(part for part in parts if part)


def format_context(results: list[RetrievedChunk], max_chars: int = 3500) -> str:
    if not results:
        return "无"
    blocks = []
    for index, result in enumerate(results, start=1):
        blocks.append(
            f"[{index}] {result.title}（{result.source}，score={result.score:.2f}）\n{result.text}",
        )
    text = "\n\n".join(blocks)
    if len(text) > max_chars:
        return text[:max_chars] + "\n...(已截断)"
    return text


def reference_summary(results: list[RetrievedChunk]) -> str:
    if not results:
        return "无"
    return "；".join(f"{result.title}（{result.source}）" for result in results)
