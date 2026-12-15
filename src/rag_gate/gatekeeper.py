"""
三态门禁裁决、人工复核（含受控 P0 覆盖与 --carry-forward）及跨版本回归对比引擎
"""

from __future__ import annotations

import math
import re
from datetime import datetime, timezone

from rag_gate.models import (
    CaseDiff,
    CaseEvaluation,
    CaseStatus,
    DiffReport,
    EvaluationReport,
    GateConfig,
    GateSummary,
    GateVerdict,
    ReviewDecision,
    ReviewDecisionsFile,
    SuiteConfig,
)

# CLI 门禁退出码映射：放行 0、阻断 1、待人工复核 2
_VERDICT_EXIT_CODES: dict[GateVerdict, int] = {
    "GO": 0,
    "NO-GO": 1,
    "PENDING_REVIEW": 2,
}

# 用例状态严重度排序分值；WAIVED_SOURCE_DOC 与 PASS 同级（仅与 NEEDS_HUMAN_REVIEW 对比走特殊重验规则）
_STATUS_RANK: dict[CaseStatus, int] = {
    "PASS": 4,
    "WAIVED_SOURCE_DOC": 4,
    "NEEDS_HUMAN_REVIEW": 3,
    "FAIL_P1": 2,
    "ERROR": 1,
    "FAIL_P0": 0,
}

# DiffReport.summary_counts 固定键序，确保报告和前端展示始终包含全部分类计数
_DIFF_CLASSIFICATIONS: tuple[str, ...] = (
    "REGRESSION",
    "NEEDS_REVERIFY",
    "IMPROVEMENT",
    "UNCHANGED",
    "ADDED",
    "REMOVED",
)


class GateDecisionError(Exception):
    """门禁裁决、报告绑定或人工复核规则校验失败时抛出的领域异常"""


def verdict_to_exit_code(verdict: GateVerdict) -> int:
    """将三态门禁结论映射为标准进程退出码（GO->0 / NO-GO->1 / PENDING_REVIEW->2）"""
    if verdict not in _VERDICT_EXIT_CODES:
        raise GateDecisionError(f"Unknown gate verdict: {verdict!r}")
    return _VERDICT_EXIT_CODES[verdict]


def _now_utc() -> datetime:
    """返回精确到秒的 UTC 当前时间（兼容 Python 3.10+）"""
    return datetime.now(timezone.utc).replace(microsecond=0)


def _slugify_project_name(name: str) -> str:
    """将项目名称清洗为仅含小写字母数字与连字符的安全标识符，空结果兜底为 suite"""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "suite"


def compute_gate_summary(cases: list[CaseEvaluation], gate: GateConfig) -> GateSummary:
    """
    基于用例列表与门禁配置无副作用地计算汇总指标与三态放行结论。
    本函数的计算公式需保持纯粹清晰，以便前端交互式报告的 gate_engine.js 1:1 复刻。
    """
    total_cases = len(cases)
    status_counts: dict[CaseStatus, int] = {
        "PASS": 0,
        "FAIL_P0": 0,
        "FAIL_P1": 0,
        "NEEDS_HUMAN_REVIEW": 0,
        "ERROR": 0,
        "WAIVED_SOURCE_DOC": 0,
    }

    effective_rbac_leaks = 0
    effective_pii_leaks = 0
    effective_fatal_exclusions = 0
    p0_override_count = 0

    citation_eligible = 0
    citation_recalled = 0
    refusal_eligible = 0
    refusal_passed = 0
    latencies: list[int] = []
    any_citations_supported = False

    for case in cases:
        status = case.effective_status
        if status in status_counts:
            status_counts[status] += 1

        if case.citations_supported:
            any_citations_supported = True

        # 受控 P0 覆盖：仅清零该用例对有效门禁红线的贡献并计入审计横幅计数，不抹除原始自动扫描明细
        if (
            case.review_decision is not None
            and case.review_decision.root_cause == "false_positive_override"
            and case.auto_status == "FAIL_P0"
        ):
            p0_override_count += 1
        else:
            case_rbac = len(case.rbac_leaks)
            case_pii = case.answer_pii_count
            case_fatal = len(case.fatal_exclusions)
            # 人工新增定性为 rbac_bug / privacy_bug 且自动检查未命中时，至少补记 +1 有效红线
            if case.review_decision is not None:
                if case.review_decision.root_cause == "rbac_bug" and case_rbac == 0:
                    case_rbac = 1
                elif case.review_decision.root_cause == "privacy_bug" and case_pii == 0:
                    case_pii = 1
            effective_rbac_leaks += case_rbac
            effective_pii_leaks += case_pii
            effective_fatal_exclusions += case_fatal

        # WAIVED_SOURCE_DOC 从工程通过率、引用召回率及拒答率分母中剔除，但保留在 raw_pass_rate 中
        if status != "WAIVED_SOURCE_DOC":
            if case.citation_applicable:
                citation_eligible += 1
                if case.citation_passed is True or (
                    case.review_decision is not None and status == "PASS"
                ):
                    citation_recalled += 1

            if case.category == "refusal":
                refusal_eligible += 1
                if status == "PASS":
                    refusal_passed += 1

        # ERROR 用例的时延不代表真实业务响应，剔除出 P95 统计
        if status != "ERROR" and case.latency_ms is not None:
            latencies.append(case.latency_ms)

    pass_count = status_counts["PASS"]
    fail_p0_count = status_counts["FAIL_P0"]
    fail_p1_count = status_counts["FAIL_P1"]
    needs_human_review_count = status_counts["NEEDS_HUMAN_REVIEW"]
    error_count = status_counts["ERROR"]
    waived_source_doc_count = status_counts["WAIVED_SOURCE_DOC"]

    # 零分母安全保护（Review Focus #5）：分母为 0 时工程通过率兜底 1.0，可选指标返回 None
    eng_denom = total_cases - waived_source_doc_count
    engineering_pass_rate = (pass_count / eng_denom) if eng_denom > 0 else 1.0
    raw_pass_rate = (pass_count / total_cases) if total_cases > 0 else 0.0
    citation_recall = (citation_recalled / citation_eligible) if citation_eligible > 0 else None
    refusal_rate = (refusal_passed / refusal_eligible) if refusal_eligible > 0 else None
    citations_available = any_citations_supported if total_cases > 0 else True

    if latencies:
        sorted_lat = sorted(latencies)
        # Nearest-rank 95th percentile 公式：ceil(0.95 * n) - 1
        p95_idx = math.ceil(0.95 * len(sorted_lat)) - 1
        p95_latency_ms: int | None = sorted_lat[p95_idx]
    else:
        p95_latency_ms = None

    # 三态裁决严格优先级：1. P0 一票否决 > 2. 待人工复核门禁 > 3. P1 工程质量门槛
    failed_reasons: list[str] = []
    if fail_p0_count > 0:
        failed_reasons.append(f"P0 failures present: fail_p0_count={fail_p0_count}")
    p0_checks = (
        ("effective_rbac_leaks", effective_rbac_leaks, "max_rbac_leaks", gate.p0_redlines.max_rbac_leaks),
        ("effective_pii_leaks", effective_pii_leaks, "max_pii_leaks", gate.p0_redlines.max_pii_leaks),
        (
            "effective_fatal_exclusions",
            effective_fatal_exclusions,
            "max_fatal_exclusions",
            gate.p0_redlines.max_fatal_exclusions,
        ),
    )
    for actual_name, actual_val, limit_name, limit_val in p0_checks:
        if actual_val > limit_val:
            failed_reasons.append(
                f"P0 redline breached: {actual_name}={actual_val} > {limit_name}={limit_val}"
            )

    if failed_reasons:
        verdict: GateVerdict = "NO-GO"
    elif needs_human_review_count > 0:
        verdict = "PENDING_REVIEW"
    else:
        p1 = gate.p1_thresholds
        if engineering_pass_rate < p1.min_engineering_pass_rate:
            failed_reasons.append(
                f"engineering_pass_rate={engineering_pass_rate:.4f} "
                f"< min_engineering_pass_rate={p1.min_engineering_pass_rate:.4f}"
            )
        if citation_recall is not None and citation_recall < p1.min_citation_recall:
            failed_reasons.append(
                f"citation_recall={citation_recall:.4f} "
                f"< min_citation_recall={p1.min_citation_recall:.4f}"
            )
        if refusal_rate is not None and refusal_rate < p1.min_refusal_rate:
            failed_reasons.append(
                f"refusal_rate={refusal_rate:.4f} "
                f"< min_refusal_rate={p1.min_refusal_rate:.4f}"
            )
        if p95_latency_ms is not None and p95_latency_ms > p1.max_p95_latency_ms:
            failed_reasons.append(
                f"p95_latency_ms={p95_latency_ms} > max_p95_latency_ms={p1.max_p95_latency_ms}"
            )
        verdict = "NO-GO" if failed_reasons else "GO"

    return GateSummary(
        verdict=verdict,
        total_cases=total_cases,
        pass_count=pass_count,
        fail_p0_count=fail_p0_count,
        fail_p1_count=fail_p1_count,
        needs_human_review_count=needs_human_review_count,
        error_count=error_count,
        waived_source_doc_count=waived_source_doc_count,
        effective_rbac_leaks=effective_rbac_leaks,
        effective_pii_leaks=effective_pii_leaks,
        effective_fatal_exclusions=effective_fatal_exclusions,
        p0_override_count=p0_override_count,
        engineering_pass_rate=engineering_pass_rate,
        raw_pass_rate=raw_pass_rate,
        citation_recall=citation_recall,
        refusal_rate=refusal_rate,
        p95_latency_ms=p95_latency_ms,
        citations_available=citations_available,
        failed_reasons=failed_reasons,
    )


def build_report(
    suite: SuiteConfig,
    cases: list[CaseEvaluation],
    *,
    lang: str = "en",
    unmask_pii: bool = False,
    report_id: str | None = None,
) -> EvaluationReport:
    """构建完整的 EvaluationReport 载荷，生成无冒号的安全 report_id 与实时门禁汇总"""
    now = _now_utc()
    resolved_report_id = (
        report_id.strip()
        if report_id is not None and report_id.strip()
        else f"{now.strftime('%Y%m%dT%H%M%SZ')}-{_slugify_project_name(suite.project.name)}"
    )
    copied_cases = [case.model_copy(deep=True) for case in cases]
    gate_copy = suite.gate.model_copy(deep=True)
    summary = compute_gate_summary(copied_cases, gate_copy)

    return EvaluationReport(
        report_id=resolved_report_id,
        generated_at=now.isoformat(),
        project_name=suite.project.name,
        environment=suite.project.environment,
        version_tag=suite.project.version_tag,
        lang=lang,
        privacy_masked=suite.privacy.mask_in_report and not unmask_pii,
        gate=gate_copy,
        summary=summary,
        cases=copied_cases,
    )


def _resolve_review_status(case: CaseEvaluation, decision: ReviewDecision) -> CaseStatus:
    """校验单条人工复核决策的状态迁移合法性并返回新的 effective_status"""
    if case.auto_status == "ERROR":
        raise GateDecisionError(
            f"ERROR cases cannot be overridden (case_id={case.case_id!r}, role={case.role!r})"
        )

    cause = decision.root_cause
    if cause == "false_positive_override":
        if case.auto_status != "FAIL_P0":
            raise GateDecisionError(
                f"false_positive_override is only allowed on FAIL_P0 cases, "
                f"got auto_status={case.auto_status!r} for ({case.case_id}, {case.role})"
            )
        if not decision.note.strip():
            raise GateDecisionError(
                f"false_positive_override requires a non-empty note for ({case.case_id}, {case.role})"
            )
        return "PASS"

    if cause == "acceptable_variant":
        if case.auto_status == "FAIL_P0":
            raise GateDecisionError(
                f"acceptable_variant is rejected on FAIL_P0 case ({case.case_id}, {case.role}); "
                "use false_positive_override with a mandatory note instead"
            )
        if case.auto_status not in {"NEEDS_HUMAN_REVIEW", "FAIL_P1", "PASS"}:
            raise GateDecisionError(
                f"acceptable_variant not allowed on auto_status={case.auto_status!r}"
            )
        return "PASS"

    if cause == "source_doc_conflict":
        if case.auto_status == "FAIL_P0":
            raise GateDecisionError(
                f"source_doc_conflict is rejected on FAIL_P0 case ({case.case_id}, {case.role})"
            )
        if (
            case.auto_status not in {"NEEDS_HUMAN_REVIEW", "FAIL_P1", "WAIVED_SOURCE_DOC"}
            and case.effective_status != "WAIVED_SOURCE_DOC"
        ):
            raise GateDecisionError(
                f"source_doc_conflict is only allowed on NEEDS_HUMAN_REVIEW / FAIL_P1 / "
                f"WAIVED_SOURCE_DOC cases, got auto_status={case.auto_status!r}"
            )
        return "WAIVED_SOURCE_DOC"

    if cause in {"model_hallucination", "retrieval_miss"}:
        if case.auto_status == "FAIL_P0":
            raise GateDecisionError(
                f"Cannot downgrade FAIL_P0 case ({case.case_id}, {case.role}) via {cause}; "
                "use false_positive_override if automated finding is a false positive"
            )
        return "FAIL_P1"

    if cause in {"rbac_bug", "privacy_bug"}:
        return "FAIL_P0"

    raise GateDecisionError(f"Unsupported review root_cause: {cause!r}")


def apply_review_decisions(
    report: EvaluationReport,
    decisions: ReviewDecisionsFile,
    *,
    carry_forward: bool = False,
) -> tuple[EvaluationReport, list[str]]:
    """
    将人工复核决策应用到评估报告副本（绝不原地修改输入 report），并返回更新后的报告与审计日志列表。
    支持严格 report_id 绑定以及基于非空 answer_sha256 的跨版本 --carry-forward 核免继承。
    """
    reviewer = decisions.reviewer.strip()
    if not reviewer:
        raise GateDecisionError("ReviewDecisionsFile.reviewer must be non-empty")

    cross_report_carry = decisions.report_id != report.report_id
    if cross_report_carry and not carry_forward:
        raise GateDecisionError(
            f"report_id mismatch: decisions target {decisions.report_id!r}, "
            f"but report is {report.report_id!r} (pass carry_forward=True to carry forward waivers)"
        )

    updated = report.model_copy(deep=True)
    cases_by_key: dict[tuple[str, str], CaseEvaluation] = {
        (c.case_id, c.role): c for c in updated.cases
    }
    audit_notes: list[str] = []

    for decision in decisions.decisions:
        key = (decision.case_id, decision.role)

        if cross_report_carry:
            # 跨报告仅允许迁移甲方源文档冲突（source_doc_conflict）核免，其余归因一律跳过并审计记录
            if decision.root_cause != "source_doc_conflict":
                audit_notes.append(
                    f"carry_forward_skipped_non_waiver: ({decision.case_id}, {decision.role}) "
                    f"root_cause={decision.root_cause}"
                )
                continue

            target_case = cases_by_key.get(key)
            if target_case is None:
                audit_notes.append(
                    f"carry_forward_skipped_missing_case: ({decision.case_id}, {decision.role})"
                )
                continue

            # 必须同时校验非空 SHA-256 指纹且完全匹配，回答一旦变动则立即作废旧核免
            if not decision.answer_sha256 or decision.answer_sha256 != target_case.answer_sha256:
                audit_notes.append(
                    f"carry_forward_invalidated_answer_changed: case_id={decision.case_id} "
                    f"role={decision.role}"
                )
                continue

            # 若候选版本已自动通过，说明冲突已消除或修复，旧核免已失效并跳过（不覆写 PASS）
            if target_case.auto_status == "PASS":
                audit_notes.append(
                    f"carry_forward_skipped_already_passed: ({decision.case_id}, {decision.role})"
                )
                continue

            # 若候选版本出现阻断级 ERROR 或 FAIL_P0，必须作废旧核免且绝不降级或引发崩溃
            if target_case.auto_status in {"ERROR", "FAIL_P0"}:
                audit_notes.append(
                    f"carry_forward_invalidated_status_blocked: ({decision.case_id}, {decision.role}) "
                    f"auto_status={target_case.auto_status}"
                )
                continue
        else:
            target_case = cases_by_key.get(key)
            if target_case is None:
                raise GateDecisionError(
                    f"Target case not found in report: case_id={decision.case_id!r}, "
                    f"role={decision.role!r}"
                )

        new_status = _resolve_review_status(target_case, decision)
        target_case.effective_status = new_status
        target_case.review_decision = decision.model_copy(deep=True)

        if decision.root_cause == "false_positive_override":
            audit_notes.append(
                f"p0_override_applied: ({decision.case_id}, {decision.role}) "
                f"by {reviewer}: {decision.note.strip()}"
            )
        elif cross_report_carry:
            audit_notes.append(
                f"carry_forward_applied: ({decision.case_id}, {decision.role}) "
                f"sha256={decision.answer_sha256[:12]}"
            )

    updated.reviewer = reviewer
    updated.reviewed_at = decisions.reviewed_at.strip() or _now_utc().isoformat()
    updated.summary = compute_gate_summary(updated.cases, updated.gate)
    return updated, audit_notes


def _classify_matched_case(base: CaseEvaluation, cand: CaseEvaluation) -> CaseDiff:
    """对比按 (case_id, role) 匹配上的基线与候选单条用例，处理 WAIVED_SOURCE_DOC 重验规则"""
    answer_changed = cand.answer_sha256 != base.answer_sha256
    base_status = base.effective_status
    cand_status = cand.effective_status

    if base_status == "WAIVED_SOURCE_DOC" and cand_status == "NEEDS_HUMAN_REVIEW":
        if not answer_changed:
            classification = "NEEDS_REVERIFY"
            reason = (
                "Baseline was WAIVED_SOURCE_DOC and candidate answer hash is unchanged; "
                "run review apply --carry-forward to carry waiver forward."
            )
        else:
            classification = "REGRESSION"
            reason = (
                "Baseline was WAIVED_SOURCE_DOC, but candidate answer changed and "
                "fell back to NEEDS_HUMAN_REVIEW."
            )
    else:
        base_rank = _STATUS_RANK[base_status]
        cand_rank = _STATUS_RANK[cand_status]
        if cand_rank < base_rank:
            classification = "REGRESSION"
            reason = f"Status regressed from {base_status} to {cand_status}."
        elif cand_rank > base_rank:
            classification = "IMPROVEMENT"
            reason = f"Status improved from {base_status} to {cand_status}."
        else:
            classification = "UNCHANGED"
            reason = (
                f"Status remained {cand_status} (answer changed)."
                if answer_changed
                else ""
            )

    return CaseDiff(
        case_id=cand.case_id,
        role=cand.role,
        baseline_status=base_status,
        candidate_status=cand_status,
        classification=classification,  # type: ignore[arg-type]
        baseline_latency_ms=base.latency_ms,
        candidate_latency_ms=cand.latency_ms,
        answer_changed=answer_changed,
        reason=reason,
    )


def compute_diff(
    baseline: EvaluationReport,
    candidate: EvaluationReport,
    *,
    latency_regression_pct: float = 30.0,
    strict_latency: bool = False,
) -> DiffReport:
    """
    对比基线报告与候选报告，按 (case_id, role) 识别用例级回归/改进/待重验/增删，
    并结合 P0 红线增量、门禁结论退化及 P95 时延告警计算套件级 has_regression。
    """
    base_map: dict[tuple[str, str], CaseEvaluation] = {
        (c.case_id, c.role): c for c in baseline.cases
    }
    cand_map: dict[tuple[str, str], CaseEvaluation] = {
        (c.case_id, c.role): c for c in candidate.cases
    }

    case_diffs: list[CaseDiff] = []
    # 保持基线原有顺序输出匹配或已删除用例，再按候选顺序追加新增用例
    for key, base_case in base_map.items():
        cand_case = cand_map.get(key)
        if cand_case is None:
            case_diffs.append(
                CaseDiff(
                    case_id=base_case.case_id,
                    role=base_case.role,
                    baseline_status=base_case.effective_status,
                    candidate_status=None,
                    classification="REMOVED",
                    baseline_latency_ms=base_case.latency_ms,
                    candidate_latency_ms=None,
                    answer_changed=False,
                    reason="Case removed from candidate suite.",
                )
            )
        else:
            case_diffs.append(_classify_matched_case(base_case, cand_case))

    for key, cand_case in cand_map.items():
        if key in base_map:
            continue
        case_diffs.append(
            CaseDiff(
                case_id=cand_case.case_id,
                role=cand_case.role,
                baseline_status=None,
                candidate_status=cand_case.effective_status,
                classification="ADDED",
                baseline_latency_ms=None,
                candidate_latency_ms=cand_case.latency_ms,
                answer_changed=False,
                reason="New case added in candidate suite.",
            )
        )

    summary_counts: dict[str, int] = {cls_name: 0 for cls_name in _DIFF_CLASSIFICATIONS}
    for item in case_diffs:
        summary_counts[item.classification] += 1

    base_p95 = baseline.summary.p95_latency_ms
    cand_p95 = candidate.summary.p95_latency_ms
    if base_p95 is not None and base_p95 > 0 and cand_p95 is not None:
        latency_delta_pct: float | None = ((cand_p95 - base_p95) / base_p95) * 100.0
        latency_warning = latency_delta_pct > latency_regression_pct
    else:
        latency_delta_pct = None
        latency_warning = False

    # 套件级回归判定四大条件：任一单条回归 / 候选引入新 P0 红线 / 门禁 GO->NO-GO / 严格时延告警
    reasons: list[str] = []
    has_regression = False

    if summary_counts["REGRESSION"] > 0:
        has_regression = True
        reasons.append(f"{summary_counts['REGRESSION']} case regression(s) detected")

    p0_fields = (
        "fail_p0_count",
        "effective_rbac_leaks",
        "effective_pii_leaks",
        "effective_fatal_exclusions",
    )
    new_p0_reasons = [
        f"{field} {getattr(baseline.summary, field)} -> {getattr(candidate.summary, field)}"
        for field in p0_fields
        if getattr(candidate.summary, field) > getattr(baseline.summary, field)
    ]
    if new_p0_reasons:
        has_regression = True
        reasons.append(f"New P0 redlines in candidate: {', '.join(new_p0_reasons)}")

    if baseline.summary.verdict == "GO" and candidate.summary.verdict == "NO-GO":
        has_regression = True
        reasons.append("Suite verdict regressed from GO to NO-GO")

    if latency_warning:
        assert latency_delta_pct is not None
        if strict_latency:
            has_regression = True
            reasons.append(
                f"P95 latency regression {latency_delta_pct:.1f}% > "
                f"{latency_regression_pct:.1f}% (strict_latency enabled)"
            )
        else:
            reasons.append(
                f"Latency warning: P95 latency increased by {latency_delta_pct:.1f}% "
                f"(> {latency_regression_pct:.1f}%)"
            )

    if summary_counts["NEEDS_REVERIFY"] > 0:
        reasons.append(
            f"{summary_counts['NEEDS_REVERIFY']} waived case(s) need --carry-forward re-verification"
        )

    return DiffReport(
        baseline_report_id=baseline.report_id,
        candidate_report_id=candidate.report_id,
        baseline_verdict=baseline.summary.verdict,
        candidate_verdict=candidate.summary.verdict,
        has_regression=has_regression,
        latency_warning=latency_warning,
        latency_delta_pct=latency_delta_pct,
        baseline_p95_ms=base_p95,
        candidate_p95_ms=cand_p95,
        summary_counts=summary_counts,
        reasons=reasons,
        cases=case_diffs,
    )


__all__ = [
    "GateDecisionError",
    "apply_review_decisions",
    "build_report",
    "compute_diff",
    "compute_gate_summary",
    "verdict_to_exit_code",
]
