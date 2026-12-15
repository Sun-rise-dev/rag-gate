"""
Dify 目标系统适配器 — 对接 Dify Chat API (/v1/chat-messages)，
支持角色级请求头、body_overrides 深度合并与 retriever_resources 引用提取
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


class DifyAdapter:
    """Dify 阻塞式对话接口适配器，始终声明支持引用提取（citations_supported=True）"""

    def __init__(self, target: TargetConfig) -> None:
        self.target = target

    async def invoke(self, case: TestCase, role: RoleProfile) -> NormalizedResponse:
        """向 Dify 发送阻塞式对话请求并提取回答与 metadata.retriever_resources 引用"""
        endpoint = role.endpoint_override or "/v1/chat-messages"
        url = resolve_url(self.target.base_url, endpoint)
        headers = merge_headers(role, case)

        # 默认以阻塞模式请求以一次拿到完整 answer 与检索上下文
        base_body: dict[str, Any] = {
            "query": case.question,
            "response_mode": "blocking",
            "inputs": {},
            "user": "rag-gate",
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

        data = outcome.payload
        if not isinstance(data, Mapping):
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=True,
                http_status=outcome.http_status,
                latency_ms=outcome.latency_ms,
                error=f"Expected JSON object from Dify, got {type(data).__name__}.",
            )

        if "answer" not in data and ("message" in data or "code" in data):
            msg = data.get("message") or f"code={data.get('code')}"
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=True,
                http_status=outcome.http_status,
                latency_ms=outcome.latency_ms,
                error=f"Dify error response: {msg}",
                raw_metadata=dict(data),
            )

        raw_answer = data.get("answer")
        answer = "" if raw_answer is None else str(raw_answer)

        raw_meta = data.get("metadata")
        metadata = dict(raw_meta) if isinstance(raw_meta, Mapping) else {}
        resources = metadata.get("retriever_resources")

        citations: list[Citation] = []
        if isinstance(resources, list):
            for item in resources:
                if not isinstance(item, Mapping):
                    continue
                citations.append(
                    Citation(
                        doc_id=str(item.get("document_id") or ""),
                        doc_name=str(item.get("document_name") or ""),
                        content=str(item.get("content") or ""),
                        score=to_float(item.get("score")),
                    )
                )

        return NormalizedResponse(
            case_id=case.id,
            role=case.role,
            answer=answer,
            citations=citations,
            # 即便检索为空 []，Dify 仍属于支持引用的目标系统，由 L1 判定引用召回是否漏检
            citations_supported=True,
            latency_ms=outcome.latency_ms,
            http_status=outcome.http_status,
            raw_metadata=metadata,
        )
