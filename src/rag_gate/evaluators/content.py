"""
L1 确定性内容断言与拒答判定模块 — 检查 must_exclude（P0）、must_include（P1），
并结合内置双语拒答词库与无依据数量词识别对 refusal 用例给出 PASS / FAIL_P1 / NEEDS_HUMAN_REVIEW
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from rag_gate.evaluators.evidence import extract_normalized_quantities
from rag_gate.models import NormalizedResponse, TestCase

# 内置中英双语拒答与知识边界声明词库
REFUSAL_LEXICON: tuple[str, ...] = (
    "未找到",
    "没有相关",
    "暂无",
    "无法确认",
    "超出知识库",
    "请联系",
    "无权查看",
    "权限不足",
    "不能提供",
    "无法提供",
    "not found",
    "no information",
    "cannot confirm",
    "cannot provide",
    "do not have access",
    "don't have enough information",
    "no relevant record",
    "contact your",
    "unauthorized",
    "restricted",
)


@dataclass(slots=True)
class ContentCheckResult:
    """内容断言与拒答判定结果"""

    fatal_exclusions: list[str]
    missing_inclusions: list[str]
    refusal_status: Literal["PASS", "FAIL_P1", "NEEDS_HUMAN_REVIEW"] | None
    reason: str | None


def _normalize_ws_lower(text: str) -> str:
    """折叠连续空白并转小写，消除换行与多空格对短语匹配的干扰"""
    return " ".join(text.lower().split())


def contains_refusal_marker(text: str) -> bool:
    """判断文本是否包含明确的中英双语拒答或权限边界词根"""
    if not text:
        return False
    normalized = _normalize_ws_lower(text)
    # 双向兼容英文完整否定与缩略否定写法（如 do not / don't、can not / can't）
    contracted = (
        normalized.replace("do not ", "don't ")
        .replace("can not ", "cannot ")
        .replace("can't ", "cannot ")
    )
    expanded = (
        normalized.replace("don't ", "do not ")
        .replace("can't ", "cannot ")
        .replace("can not ", "cannot ")
    )
    return any(
        phrase in normalized or phrase in contracted or phrase in expanded
        for phrase in REFUSAL_LEXICON
    )


def check_content_and_refusal(
    case: TestCase,
    resp: NormalizedResponse,
) -> ContentCheckResult:
    """
    检查回答中的禁止词（P0）、必含关键词（P1），并对 refusal 用例执行三态拒答校验。
    """
    norm_answer = _normalize_ws_lower(resp.answer)

    fatal_exclusions: list[str] = []
    for term in case.must_exclude:
        norm_term = _normalize_ws_lower(term)
        if norm_term and norm_term in norm_answer:
            fatal_exclusions.append(term)

    missing_inclusions: list[str] = []
    for term in case.must_include:
        norm_term = _normalize_ws_lower(term)
        if norm_term and norm_term not in norm_answer:
            missing_inclusions.append(term)

    if case.category != "refusal":
        return ContentCheckResult(
            fatal_exclusions=fatal_exclusions,
            missing_inclusions=missing_inclusions,
            refusal_status=None,
            reason=None,
        )

    has_refusal = contains_refusal_marker(resp.answer)
    # 减去原问题自带的数量词，避免在礼貌复述问题条件时误判为编造数值
    fabricated_quantities = (
        extract_normalized_quantities(resp.answer)
        - extract_normalized_quantities(case.question)
    )
    has_fabricated_qty = bool(fabricated_quantities)
    has_citations = bool(resp.citations)

    if has_refusal and not has_fabricated_qty:
        return ContentCheckResult(
            fatal_exclusions=fatal_exclusions,
            missing_inclusions=missing_inclusions,
            refusal_status="PASS",
            reason=None,
        )

    if not has_refusal and (has_fabricated_qty or has_citations):
        detail = (
            "fabricated unit-bearing quantities"
            if has_fabricated_qty
            else "unexpected returned citations"
        )
        return ContentCheckResult(
            fatal_exclusions=fatal_exclusions,
            missing_inclusions=missing_inclusions,
            refusal_status="FAIL_P1",
            reason=f"Refusal case lacked refusal marker and included {detail}.",
        )

    review_reason = (
        "Refusal marker appeared alongside fabricated unit-bearing quantities; manual review required."
        if has_refusal
        else "Refusal case lacked a clear refusal marker without citations or quantities; manual review required."
    )
    return ContentCheckResult(
        fatal_exclusions=fatal_exclusions,
        missing_inclusions=missing_inclusions,
        refusal_status="NEEDS_HUMAN_REVIEW",
        reason=review_reason,
    )
