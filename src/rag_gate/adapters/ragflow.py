"""
RAGFlow 目标系统适配器 — 对接 RAGFlow /api/v1/chats/{chat_id}/completions 接口，
支持按角色覆盖 chat_id 与 endpoint_override，解析 data.reference.chunks 引用并处理非零业务错误码
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from rag_gate.adapters import (
    deep_merge,
    merge_headers,
    resolve_url,
    send_with_retry,
    to_float,
)
from rag_gate.models import Citation, NormalizedResponse, RoleProfile, TargetConfig, TestCase


class RagflowAdapter:
    """RAGFlow 对话助手适配器，始终声明支持引用提取（citations_supported=True）"""

    def __init__(self, target: TargetConfig) -> None:
        self.target = target

    async def invoke(self, case: TestCase, role: RoleProfile) -> NormalizedResponse:
        """按角色解析 chat_id 后请求 RAGFlow，并提取回答、参考分块与业务错误码"""
        chat_id = role.chat_id or self.target.chat_id
        if not role.endpoint_override and not chat_id:
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=True,
                latency_ms=0,
                error="Missing RAGFlow chat_id (configure target.chat_id, role.chat_id, or role.endpoint_override).",
            )

        endpoint = role.endpoint_override or f"/api/v1/chats/{chat_id}/completions"
        url = resolve_url(self.target.base_url, endpoint)
        headers = merge_headers(role, case)

        base_body: dict[str, Any] = {
            "question": case.question,
            "stream": False,
        }
        payload = deep_merge(base_body, role.body_overrides)

        outcome = await send_with_retry(
            method="POST",
            url=url,
            headers=headers,
            timeout_seconds=self.target.timeout_seconds,
            retries=self.target.retries,
            json_body=payload,
        )
        if outcome.error is not None:
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=True,
                http_status=outcome.http_status,
                latency_ms=outcome.latency_ms,
                error=outcome.error,
            )

        body = outcome.payload
        if not isinstance(body, Mapping):
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=True,
                http_status=outcome.http_status,
                latency_ms=outcome.latency_ms,
                error=f"Expected JSON object from RAGFlow, got {type(body).__name__}.",
            )

        # RAGFlow 常在 HTTP 200 下返回非零 code 表示业务级错误（如助手不存在或鉴权失败）
        code = body.get("code")
        if code is not None and code != 0:
            msg = str(body.get("message") or "Unknown RAGFlow error")
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=True,
                http_status=outcome.http_status,
                latency_ms=outcome.latency_ms,
                error=f"RAGFlow error (code={code}): {msg}",
                raw_metadata=dict(body),
            )

        data = body.get("data")
        if not isinstance(data, Mapping):
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=True,
                http_status=outcome.http_status,
                latency_ms=outcome.latency_ms,
                error="RAGFlow response missing object 'data' field.",
                raw_metadata=dict(body),
            )

        raw_answer = data.get("answer")
        answer = "" if raw_answer is None else str(raw_answer)

        reference = data.get("reference")
        ref_map = reference if isinstance(reference, Mapping) else {}
        chunks = ref_map.get("chunks")

        citations: list[Citation] = []
        if isinstance(chunks, list):
            for chunk in chunks:
                if not isinstance(chunk, Mapping):
                    continue
                raw_score = (
                    chunk.get("similarity")
                    if chunk.get("similarity") is not None
                    else chunk.get("score")
                )
                citations.append(
                    Citation(
                        doc_id=str(chunk.get("document_id") or chunk.get("doc_id") or ""),
                        doc_name=str(chunk.get("document_name") or chunk.get("doc_name") or ""),
                        content=str(chunk.get("content") or ""),
                        score=to_float(raw_score),
                    )
                )

        return NormalizedResponse(
            case_id=case.id,
            role=case.role,
            answer=answer,
            citations=citations,
            citations_supported=True,
            latency_ms=outcome.latency_ms,
            http_status=outcome.http_status,
            raw_metadata=dict(data),
        )
