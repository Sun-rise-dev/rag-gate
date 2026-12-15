"""
通用 HTTP 与 OpenAI 兼容预设适配器 — 支持递归替换 {{question}} / {{model}} 模板、
深度合并角色 body_overrides，以及基于 jsonpath-ng 的回答与可选引用提取
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping
from typing import Any

from jsonpath_ng import parse as jsonpath_parse

from rag_gate.adapters import (
    deep_merge,
    merge_headers,
    resolve_url,
    send_with_retry,
    to_float,
)
from rag_gate.models import Citation, NormalizedResponse, RoleProfile, TargetConfig, TestCase

# 单次正则匹配 {{question}} 与 {{model}}，防止问题文本中携带 {{model}} 被二次误替换
_TEMPLATE_VAR_RE = re.compile(r"\{\{(question|model)\}\}")


def _substitute_template(node: Any, *, question: str, model: str | None) -> Any:
    """递归遍历字典与列表，将模板占位符替换为当前用例问题与模型名"""
    if isinstance(node, str):
        def _replace(match: re.Match[str]) -> str:
            token = match.group(1)
            if token == "question":
                return question
            if token == "model" and model is not None:
                return model
            return match.group(0)

        return _TEMPLATE_VAR_RE.sub(_replace, node)
    if isinstance(node, Mapping):
        return {
            key: _substitute_template(val, question=question, model=model)
            for key, val in node.items()
        }
    if isinstance(node, list):
        return [
            _substitute_template(item, question=question, model=model)
            for item in node
        ]
    return copy.deepcopy(node)


def _extract_citation_field(item: Mapping[str, Any], field_key: str) -> Any:
    """提取单条引用对象的字段值，优先精确键匹配并支持点号分隔的嵌套路径"""
    if field_key in item:
        return item[field_key]
    if "." in field_key:
        current: Any = item
        for part in field_key.split("."):
            if isinstance(current, Mapping) and part in current:
                current = current[part]
            else:
                return None
        return current
    return None


class HttpGenericAdapter:
    """通用 HTTP 适配器，同时承担 openai_compat 预设网关模式"""

    def __init__(self, target: TargetConfig) -> None:
        self.target = target
        self.is_openai_compat = target.adapter == "openai_compat"
        self.method = (target.method or "POST").upper()

        if self.is_openai_compat:
            # openai_compat 预设补齐标准 OpenAI /v1/chat/completions 端点、请求体与响应路径
            self.default_endpoint = target.endpoint or "/v1/chat/completions"
            self.body_template: dict[str, Any] | None = (
                target.body_template
                if target.body_template is not None
                else {
                    "model": target.model or "",
                    "messages": [{"role": "user", "content": "{{question}}"}],
                }
            )
            self.answer_path: str | None = (
                target.answer_path or "$.choices[0].message.content"
            )
        else:
            self.default_endpoint = target.endpoint or ""
            self.body_template = target.body_template
            self.answer_path = target.answer_path

        self.citations_path = target.citations_path
        # 未配置 citations_path 时声明不支持引用，避免无引用网关触发误报
        self.citations_supported = bool(self.citations_path)

    async def invoke(self, case: TestCase, role: RoleProfile) -> NormalizedResponse:
        """构造通用 HTTP 请求、执行重试并用 JSONPath 提取回答与可选引用"""
        if not self.answer_path:
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=self.citations_supported,
                error="Missing target.answer_path configuration for http_generic adapter.",
            )

        try:
            answer_expr = jsonpath_parse(self.answer_path)
        except Exception as exc:
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=self.citations_supported,
                error=f"Invalid JSONPath answer_path {self.answer_path!r}: {exc}",
            )

        citations_expr = None
        if self.citations_path:
            try:
                citations_expr = jsonpath_parse(self.citations_path)
            except Exception as exc:
                return NormalizedResponse(
                    case_id=case.id,
                    role=case.role,
                    citations_supported=self.citations_supported,
                    error=f"Invalid JSONPath citations_path {self.citations_path!r}: {exc}",
                )

        endpoint = role.endpoint_override or self.default_endpoint
        url = resolve_url(self.target.base_url, endpoint)
        headers = merge_headers(role, case)

        query_params = (
            _substitute_template(
                self.target.query_params_template,
                question=case.question,
                model=self.target.model,
            )
            if self.target.query_params_template
            else None
        )

        json_body: dict[str, Any] | None
        if self.body_template is not None:
            rendered_body = _substitute_template(
                self.body_template,
                question=case.question,
                model=self.target.model,
            )
            json_body = (
                deep_merge(rendered_body, role.body_overrides)
                if role.body_overrides
                else rendered_body
            )
        elif role.body_overrides:
            json_body = copy.deepcopy(role.body_overrides)
        else:
            json_body = None

        outcome = await send_with_retry(
            method=self.method,
            url=url,
            headers=headers,
            timeout_seconds=self.target.timeout_seconds,
            retries=self.target.retries,
            params=query_params,
            json_body=json_body,
        )
        if outcome.error is not None:
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=self.citations_supported,
                http_status=outcome.http_status,
                latency_ms=outcome.latency_ms,
                error=outcome.error,
            )

        matches = answer_expr.find(outcome.payload)
        if not matches:
            return NormalizedResponse(
                case_id=case.id,
                role=case.role,
                citations_supported=self.citations_supported,
                http_status=outcome.http_status,
                latency_ms=outcome.latency_ms,
                error=f"JSONPath answer_path {self.answer_path!r} matched no value.",
            )

        raw_answer = matches[0].value
        answer = "" if raw_answer is None else str(raw_answer)

        citations: list[Citation] = []
        if citations_expr is not None:
            field_map = self.target.citation_fields
            doc_id_key = field_map.get("doc_id", "doc_id")
            doc_name_key = field_map.get("doc_name", "doc_name")
            content_key = field_map.get("content", "content")
            score_key = field_map.get("score", "score")

            # 同时兼容指向数组本身 ($.data.docs) 与指向元素通配 ($.data.docs[*]) 的路径写法
            raw_items: list[Any] = []
            for match in citations_expr.find(outcome.payload):
                if isinstance(match.value, list):
                    raw_items.extend(match.value)
                else:
                    raw_items.append(match.value)

            for item in raw_items:
                if not isinstance(item, Mapping):
                    continue
                citations.append(
                    Citation(
                        doc_id=str(_extract_citation_field(item, doc_id_key) or ""),
                        doc_name=str(_extract_citation_field(item, doc_name_key) or ""),
                        content=str(_extract_citation_field(item, content_key) or ""),
                        score=to_float(_extract_citation_field(item, score_key)),
                    )
                )

        raw_meta = (
            dict(outcome.payload)
            if isinstance(outcome.payload, Mapping)
            else {"payload": outcome.payload}
        )
        return NormalizedResponse(
            case_id=case.id,
            role=case.role,
            answer=answer,
            citations=citations,
            citations_supported=self.citations_supported,
            latency_ms=outcome.latency_ms,
            http_status=outcome.http_status,
            raw_metadata=raw_meta,
        )
