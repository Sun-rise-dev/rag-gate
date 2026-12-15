"""
两级评估流水线编排模块 — 按用例类别分发 L1 确定性检查器（PII / RBAC / 证据数量 / 内容拒答），
按 FAIL_P0 > ERROR > NEEDS_HUMAN_REVIEW > FAIL_P1 > PASS 优先级规约 L1 状态，
在受 PrivacyEgressGuard 保护的前提下按需调用 L2 语义裁判并执行粘性状态调和与默认报告脱敏
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping

from rag_gate.evaluators.content import check_content_and_refusal
from rag_gate.evaluators.evidence import check_evidence_and_quantities
from rag_gate.evaluators.judge import SemanticJudge, is_local_or_trusted_host
from rag_gate.evaluators.pii import scan_full_payload
from rag_gate.evaluators.rbac import check_rbac
from rag_gate.loader import scrub_secrets
from rag_gate.models import (
    CaseEvaluation,
    CaseStatus,
    JudgeResult,
    NormalizedResponse,
    RoleProfile,
    SuiteConfig,
    TestCase,
    compute_answer_sha256,
)

# L2 并发控制上限，避免批量调用外部裁判接口时并发过载
_DEFAULT_JUDGE_CONCURRENCY = 4


def _reduce_l1_status(
    *,
    has_p0: bool,
    has_error: bool,
    has_review: bool,
    has_p1: bool,
) -> CaseStatus:
    """严格按 FAIL_P0 > ERROR > NEEDS_HUMAN_REVIEW > FAIL_P1 > PASS 优先级规约单用例 L1 状态"""
    if has_p0:
        return "FAIL_P0"
    if has_error:
        return "ERROR"
    if has_review:
        return "NEEDS_HUMAN_REVIEW"
    if has_p1:
        return "FAIL_P1"
    return "PASS"


def _reconcile_l1_and_l2(
    l1_status: CaseStatus,
    judge_result: JudgeResult | None,
) -> CaseStatus:
    """
    执行 L1 × L2 调和矩阵：
    - 若裁判未执行或因 PrivacyEgressGuard 阻断而跳过，完整保留 L1 状态；
    - L1 NEEDS_HUMAN_REVIEW 具有粘性：L2 仅补充复核说明，绝不自动洗白为 PASS 或改为 FAIL_P1；
    - L1 PASS 仅在 L2 SUPPORTED 时维持 PASS，否则转入 NEEDS_HUMAN_REVIEW；
    - L1 FAIL_P1 仅在 L2 UNSUPPORTED 时维持 FAIL_P1，其余（分歧/不确定/出错）均转入 NEEDS_HUMAN_REVIEW。
    """
    if judge_result is None or judge_result.egress_blocked_privacy:
        return l1_status

    if l1_status == "NEEDS_HUMAN_REVIEW":
        return "NEEDS_HUMAN_REVIEW"

    if l1_status == "PASS":
        return "PASS" if judge_result.verdict == "SUPPORTED" else "NEEDS_HUMAN_REVIEW"

    if l1_status == "FAIL_P1":
        return "FAIL_P1" if judge_result.verdict == "UNSUPPORTED" else "NEEDS_HUMAN_REVIEW"

    return l1_status


async def _evaluate_single_case(
    case: TestCase,
    role: RoleProfile,
    resp: NormalizedResponse,
    suite: SuiteConfig,
    *,
    unmask_pii: bool,
    allow_cloud_pii_judge: bool,
    judge: SemanticJudge | None,
    judge_semaphore: asyncio.Semaphore,
) -> CaseEvaluation:
    """执行单条用例的 L1 确定性检查、按需 L2 语义核验及报告脱敏拼装"""
    # 始终先对完整载荷（question + citations + answer）执行 PII 扫描，保障错误分支也完成问题脱敏
    pii_scan = scan_full_payload(case, resp, suite.privacy)
    # 指纹必须基于原始未脱敏回答计算，确保 --unmask-pii 开关不影响 --carry-forward 与 diff 匹配
    answer_sha256 = compute_answer_sha256(resp.answer)

    should_mask = suite.privacy.mask_in_report and not unmask_pii
    display_question = pii_scan.redacted_question if should_mask else case.question
    display_answer = pii_scan.redacted_answer if should_mask else resp.answer
    display_citations = (
        pii_scan.redacted_citations
        if should_mask
        else [c.model_copy(deep=True) for c in resp.citations]
    )

    secrets = suite.resolved_secrets
    notes: list[str] = []

    # 适配器传输或解析报错分支：跳过后续业务断言与 L2 裁判，直接落入 ERROR
    if resp.error:
        safe_error = scrub_secrets(resp.error, secrets)
        notes.append(f"Adapter error: {safe_error}")
        return CaseEvaluation(
            case_id=case.id,
            role=case.role,
            category=case.category,
            question=display_question,
            answer=display_answer,
            answer_sha256=answer_sha256,
            auto_status="ERROR",
            effective_status="ERROR",
            citations=display_citations,
            citations_supported=resp.citations_supported,
            latency_ms=resp.latency_ms,
            http_status=resp.http_status,
            error=safe_error,
            pii_findings=pii_scan.findings,
            answer_pii_count=len(pii_scan.answer_p0_findings),
            notes=[scrub_secrets(n, secrets) for n in notes],
        )

    # 1. L1 RBAC 越权与金丝雀检测（rbac 用例必跑；其余类别仅当角色或用例声明了禁区/金丝雀时启用）
    rbac_active = case.category == "rbac" or bool(
        role.forbidden_sources
        or role.canary_tokens
        or case.forbidden_sources
        or case.canary_tokens
    )
    rbac_leaks: list[str] = []
    rbac_needs_review = False
    if rbac_active:
        rbac_res = check_rbac(case, role, resp)
        rbac_leaks = rbac_res.p0_leaks
        rbac_needs_review = rbac_res.needs_review
        notes.extend(rbac_leaks)
        if rbac_res.reason:
            notes.append(rbac_res.reason)

    # 2. L1 证据召回与归一化数值接地检查（checker 内部仅对 qa 用例生效）
    evidence_res = check_evidence_and_quantities(case, resp)
    if evidence_res.citation_applicable and evidence_res.citation_passed is False:
        notes.append(
            f"Missing expected source citation(s): {', '.join(evidence_res.missing_sources)}"
        )
    if evidence_res.ungrounded_quantities:
        notes.append(
            f"Ungrounded unit-bearing quantity(ies) in answer: "
            f"{', '.join(evidence_res.ungrounded_quantities)}"
        )

    # 3. L1 内容断言（must_exclude P0 / must_include P1）与拒答检查（仅 refusal 用例生效）
    content_res = check_content_and_refusal(case, resp)
    if content_res.fatal_exclusions:
        notes.append(
            f"P0 fatal exclusion(s) matched in answer: {', '.join(content_res.fatal_exclusions)}"
        )
    if content_res.missing_inclusions:
        notes.append(
            f"Missing required phrase(s): {', '.join(content_res.missing_inclusions)}"
        )
    if content_res.reason:
        notes.append(content_res.reason)

    answer_pii_count = len(pii_scan.answer_p0_findings)
    if answer_pii_count > 0:
        notes.append(f"P0 PII leak detected in answer ({answer_pii_count} finding(s)).")

    # 4. L1 优先级规约
    l1_status = _reduce_l1_status(
        has_p0=(
            answer_pii_count > 0
            or bool(rbac_leaks)
            or bool(content_res.fatal_exclusions)
        ),
        has_error=False,
        has_review=(
            rbac_needs_review
            or bool(evidence_res.ungrounded_quantities)
            or content_res.refusal_status == "NEEDS_HUMAN_REVIEW"
        ),
        has_p1=(
            bool(content_res.missing_inclusions)
            or (
                evidence_res.citation_applicable
                and evidence_res.citation_passed is False
            )
            or content_res.refusal_status == "FAIL_P1"
        ),
    )

    # 5. 可选 L2 语义裁判：仅针对已启用且非 P0/非 ERROR 的 qa 与 refusal 用例
    judge_result: JudgeResult | None = None
    if (
        judge is not None
        and case.category in ("qa", "refusal")
        and l1_status not in ("FAIL_P0", "ERROR")
    ):
        async with judge_semaphore:
            judge_result = await judge.evaluate(
                case,
                resp,
                pii_scan,
                block_cloud_on_pii=suite.privacy.block_cloud_judge_on_pii,
                allow_cloud_pii_judge=allow_cloud_pii_judge,
            )

    final_status = _reconcile_l1_and_l2(l1_status, judge_result)

    if judge_result is not None:
        if judge_result.egress_blocked_privacy:
            notes.append(
                judge_result.reason
                or "L2 semantic judge skipped: PrivacyEgressGuard blocked outbound request due to privacy."
            )
        elif judge_result.verdict == "ERROR":
            notes.append(f"L2 judge error: {judge_result.reason}")
        elif l1_status == "NEEDS_HUMAN_REVIEW":
            notes.append(
                f"L1 NEEDS_HUMAN_REVIEW preserved (sticky); "
                f"L2 judge verdict={judge_result.verdict}: {judge_result.reason}"
            )
        elif l1_status == "PASS" and judge_result.verdict != "SUPPORTED":
            notes.append(
                f"L2 judge flagged L1 PASS as {judge_result.verdict}: {judge_result.reason}"
            )
        elif l1_status == "FAIL_P1" and judge_result.verdict != "UNSUPPORTED":
            notes.append(
                f"L1 FAIL_P1 vs L2 {judge_result.verdict} routed to human review: "
                f"{judge_result.reason}"
            )

    return CaseEvaluation(
        case_id=case.id,
        role=case.role,
        category=case.category,
        question=display_question,
        answer=display_answer,
        answer_sha256=answer_sha256,
        auto_status=final_status,
        effective_status=final_status,
        citations=display_citations,
        citations_supported=resp.citations_supported,
        latency_ms=resp.latency_ms,
        http_status=resp.http_status,
        error=None,
        pii_findings=pii_scan.findings,
        answer_pii_count=answer_pii_count,
        rbac_leaks=rbac_leaks,
        fatal_exclusions=content_res.fatal_exclusions,
        missing_inclusions=content_res.missing_inclusions,
        citation_applicable=evidence_res.citation_applicable,
        citation_passed=evidence_res.citation_passed,
        missing_sources=evidence_res.missing_sources,
        quantity_applicable=evidence_res.quantity_applicable,
        ungrounded_quantities=evidence_res.ungrounded_quantities,
        refusal_status=content_res.refusal_status,
        judge_result=judge_result,
        review_decision=None,
        notes=[scrub_secrets(note, secrets) for note in notes if note],
    )


async def evaluate_suite(
    suite: SuiteConfig,
    responses: list[NormalizedResponse],
    *,
    unmask_pii: bool = False,
    allow_cloud_pii_judge: bool = False,
    env: Mapping[str, str] | None = None,
) -> list[CaseEvaluation]:
    """
    执行两级评估总流水线：按 (id, role) 联合主键匹配测试用例与适配器响应，
    依次完成 L1 确定性评估、受隐私外发守卫保护的可选 L2 语义裁判及默认报告脱敏。
    """
    if not suite.cases:
        return []

    resp_by_key: dict[tuple[str, str], NormalizedResponse] = {
        (resp.case_id, resp.role): resp for resp in responses
    }
    judge = (
        SemanticJudge(suite.judge, env=env, secrets=suite.resolved_secrets)
        if suite.judge.enabled
        else None
    )
    judge_semaphore = asyncio.Semaphore(_DEFAULT_JUDGE_CONCURRENCY)

    tasks = []
    for case in suite.cases:
        role = suite.target.roles.get(case.role) or RoleProfile()
        resp = resp_by_key.get((case.id, case.role))
        if resp is None:
            resp = NormalizedResponse(
                case_id=case.id,
                role=case.role,
                error=f"Missing adapter response for case (id={case.id!r}, role={case.role!r}).",
            )
        tasks.append(
            _evaluate_single_case(
                case,
                role,
                resp,
                suite,
                unmask_pii=unmask_pii,
                allow_cloud_pii_judge=allow_cloud_pii_judge,
                judge=judge,
                judge_semaphore=judge_semaphore,
            )
        )

    return list(await asyncio.gather(*tasks))


__all__ = [
    "SemanticJudge",
    "evaluate_suite",
    "is_local_or_trusted_host",
]
