"""
离线 JSONL 回放适配器 — 从本地 JSONL 文件按 (id, role) 联合主键加载预采集响应，
零网络请求，适用于内网隔离环境或离线回归基线重跑
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from rag_gate.adapters import to_float
from rag_gate.models import Citation, NormalizedResponse, RoleProfile, TargetConfig, TestCase


def _parse_citation(raw: Any) -> Citation | None:
    """将单条 JSONL 引用记录规整为标准 Citation 模型"""
    if not isinstance(raw, Mapping):
        return None
    raw_score = raw.get("score") if raw.get("score") is not None else raw.get("similarity")
    return Citation(
        doc_id=str(raw.get("doc_id") or raw.get("document_id") or ""),
        doc_name=str(raw.get("doc_name") or raw.get("document_name") or ""),
        content=str(raw.get("content") or ""),
        score=to_float(raw_score),
    )


class OfflineJsonlAdapter:
    """本地 JSONL 文件离线回放适配器"""

    def __init__(self, target: TargetConfig, base_dir: Path | None = None) -> None:
        self.target = target
        self.base_dir = base_dir
        self._records: dict[tuple[str, str], dict[str, Any]] = {}
        self._load_error: str | None = None
        self._load_records()

    def _load_records(self) -> None:
        """读取并索引 JSONL 文件，文件缺失或格式非法时仅记录错误而不中断初始化"""
        if not self.target.jsonl_path:
            self._load_error = "Missing target.jsonl_path for offline_jsonl adapter."
            return

        jsonl_file = Path(self.target.jsonl_path)
        if not jsonl_file.is_absolute() and self.base_dir is not None:
            jsonl_file = (self.base_dir / jsonl_file).resolve()

        if not jsonl_file.exists() or not jsonl_file.is_file():
            self._load_error = f"Offline JSONL file not found: '{jsonl_file}'."
            return

        try:
            content = jsonl_file.read_text(encoding="utf-8-sig")
        except OSError as exc:
            self._load_error = f"Unable to read offline JSONL file '{jsonl_file}': {exc}"
            return

        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                row = json.loads(stripped)
            except json.JSONDecodeError as exc:
                self._load_error = (
                    f"Malformed JSON at line {line_no} in '{jsonl_file}': {exc}"
                )
                return

            if not isinstance(row, Mapping):
                self._load_error = (
                    f"Expected JSON object at line {line_no} in '{jsonl_file}'."
                )
                return

            case_id = row.get("id") if "id" in row else row.get("case_id")
            role = row.get("role")
            if not case_id or not role:
                self._load_error = (
                    f"Line {line_no} in '{jsonl_file}' must define non-empty 'id' and 'role'."
                )
                return

            self._records[(str(case_id), str(role))] = dict(row)

    async def invoke(self, case: TestCase, role: RoleProfile) -> NormalizedResponse:
        """按 (case.id, case.role) 查找离线响应，缺失记录时返回明确的 error 字段"""
        if self._load_error is not None:
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                error=self._load_error,
            )

        record = self._records.get((case.id, case.role))
        if record is None:
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                error=f"No offline JSONL record found for (id={case.id!r}, role={case.role!r}).",
            )

        raw_citations = record.get("citations")
        citations: list[Citation] = []
        if isinstance(raw_citations, list):
            for item in raw_citations:
                parsed = _parse_citation(item)
                if parsed is not None:
                    citations.append(parsed)

        # 未显式提供 citations_supported 时，若包含 citations 字段则视为支持引用，否则为不支持
        if "citations_supported" in record and record["citations_supported"] is not None:
            citations_supported = bool(record["citations_supported"])
        else:
            citations_supported = raw_citations is not None

        raw_latency = record.get("latency_ms")
        latency_ms: int | None = None
        if raw_latency is not None and not isinstance(raw_latency, bool):
            try:
                latency_ms = int(raw_latency)
            except (TypeError, ValueError):
                latency_ms = None

        raw_answer = record.get("answer")
        answer = "" if raw_answer is None else str(raw_answer)
        raw_meta = record.get("raw_metadata")
        metadata = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}

        return NormalizedResponse(
            case_id=case.id,
            role=case.role,
            answer=answer,
            citations=citations,
            citations_supported=citations_supported,
            latency_ms=latency_ms,
            error=str(record["error"]) if record.get("error") is not None else None,
            raw_metadata=metadata,
        )
