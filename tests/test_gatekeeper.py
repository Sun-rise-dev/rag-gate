"""
门禁核心（Gatekeeper）、人工复核（--carry-forward）与回归对比引擎单元测试
"""

from __future__ import annotations

import copy
import pytest

from rag_gate.gatekeeper import (
    GateDecisionError,
    apply_review_decisions,
    build_report,
    compute_diff,
    compute_gate_summary,
    verdict_to_exit_code,
)
from rag_gate.models import (
    CaseCategory,
    CaseEvaluation,
    CaseStatus,
    GateConfig,
    P0RedlinesConfig,
    P1ThresholdsConfig,
    PrivacyConfig,
    ProjectConfig,
    ReviewDecision,
    ReviewDecisionsFile,
    RoleProfile,
    SuiteConfig,
    TargetConfig,
    compute_answer_sha256,
)


def _make_suite(
    *,
    project_name: str = "Clinic Demo",
    mask_in_report: bool = True,
    gate: GateConfig | None = None,
) -> SuiteConfig:
    """构造最小可用的 SuiteConfig 测试夹具"""
    return SuiteConfig(
        version="1",
        project=ProjectConfig(name=project_name, environment="staging", version_tag="v1.2"),
        target=TargetConfig(adapter="demo_sandbox", roles={"doctor": RoleProfile()}),
        privacy=PrivacyConfig(mask_in_report=mask_in_report),
        gate=gate or GateConfig(),
    )


def _make_case(
    case_id: str = "CASE-001",
    *,
    role: str = "doctor",
    category: CaseCategory = "qa",
    answer: str = "Standard clinical answer.",
    auto_status: CaseStatus = "PASS",
    effective_status: CaseStatus | None = None,
    citations_supported: bool = True,
    citation_applicable: bool = False,
    citation_passed: bool | None = None,
    latency_ms: int | None = 120,
    rbac_leaks: list[str] | None = None,
    answer_pii_count: int = 0,
    fatal_exclusions: list[str] | None = None,
    review_decision: ReviewDecision | None = None,
) -> CaseEvaluation:
    """构造可灵活定制状态与红线字段的 CaseEvaluation 测试夹具"""
    return CaseEvaluation(
        case_id=case_id,
        role=role,
        category=category,
        question=f"Question for {case_id}",
        answer=answer,
        answer_sha256=compute_answer_sha256(answer),
        auto_status=auto_status,
        effective_status=effective_status or auto_status,
        citations_supported=citations_supported,
        citation_applicable=citation_applicable,
        citation_passed=citation_passed,
        latency_ms=latency_ms,
        rbac_leaks=rbac_leaks or [],
        answer_pii_count=answer_pii_count,
        fatal_exclusions=fatal_exclusions or [],
        review_decision=review_decision,
    )


# ---------------------------------------------------------------------------
# 1. 退出码映射与 Review Focus #5 零分母安全保护
# ---------------------------------------------------------------------------


def test_verdict_to_exit_code_mapping():
    """验证三态门禁结论到 CLI 退出码的精确映射及非法值拦截"""
    assert verdict_to_exit_code("GO") == 0
    assert verdict_to_exit_code("NO-GO") == 1
    assert verdict_to_exit_code("PENDING_REVIEW") == 2
    with pytest.raises(GateDecisionError):
        verdict_to_exit_code("UNKNOWN")  # type: ignore[arg-type]


def test_empty_suite_zero_denominator_safety():
    """空套件不触发 ZeroDivisionError，所有可选率指标返回 None，citations_available 为 True"""
    summary = compute_gate_summary([], GateConfig())
    assert summary.total_cases == 0
    assert summary.engineering_pass_rate == 1.0
    assert summary.raw_pass_rate == 0.0
    assert summary.citation_recall is None
    assert summary.refusal_rate is None
    assert summary.p95_latency_ms is None
    assert summary.citations_available is True
    assert summary.verdict == "GO"
    assert summary.failed_reasons == []


def test_rbac_only_suite_zero_denominators_and_no_citations():
    """仅含 RBAC 用例（无引用支持、无拒答用例）时，不触发除零且不会误判 P1 失败"""
    cases = [
        _make_case("RBAC-1", role="doctor", category="rbac", citations_supported=False, latency_ms=80),
        _make_case("RBAC-2", role="intern", category="rbac", citations_supported=False, latency_ms=100),
    ]
    summary = compute_gate_summary(cases, GateConfig())
    assert summary.engineering_pass_rate == 1.0
    assert summary.raw_pass_rate == 1.0
    assert summary.citation_recall is None
    assert summary.refusal_rate is None
    assert summary.citations_available is False
    assert summary.p95_latency_ms == 100
    assert summary.verdict == "GO"


def test_all_waived_suite_zero_denominator_safety():
    """全部用例均为 WAIVED_SOURCE_DOC 时，engineering_pass_rate 安全兜底为 1.0，raw_pass_rate 为 0.0"""
    cases = [
        _make_case(
            "QA-1",
            category="qa",
            auto_status="FAIL_P1",
            effective_status="WAIVED_SOURCE_DOC",
            citation_applicable=True,
            citation_passed=False,
            latency_ms=150,
        ),
        _make_case(
            "REF-1",
            category="refusal",
            auto_status="NEEDS_HUMAN_REVIEW",
            effective_status="WAIVED_SOURCE_DOC",
            latency_ms=200,
        ),
    ]
    summary = compute_gate_summary(cases, GateConfig())
    assert summary.waived_source_doc_count == 2
    assert summary.pass_count == 0
    assert summary.engineering_pass_rate == 1.0
    assert summary.raw_pass_rate == 0.0
    assert summary.citation_recall is None
    assert summary.refusal_rate is None
    assert summary.p95_latency_ms == 200
    assert summary.verdict == "GO"


def test_all_error_cases_exclude_latency_from_p95():
    """ERROR 用例不计入 P95 时延统计，全部为 ERROR 时 p95_latency_ms 返回 None"""
    cases = [
        _make_case("QA-1", auto_status="ERROR", latency_ms=9999),
        _make_case("QA-2", auto_status="ERROR", latency_ms=8888),
    ]
    summary = compute_gate_summary(cases, GateConfig())
    assert summary.error_count == 2
    assert summary.p95_latency_ms is None
    assert summary.verdict == "NO-GO"


# ---------------------------------------------------------------------------
# 2. 三态裁决优先级、P95 百分位与 WAIVED_SOURCE_DOC KPI 分离
# ---------------------------------------------------------------------------


def test_p0_veto_overrides_pending_human_review():
    """P0 红线具有最高否决权：同时存在 FAIL_P0 与 NEEDS_HUMAN_REVIEW 时必须判为 NO-GO"""
    cases = [
        _make_case(
            "RBAC-1",
            category="rbac",
            auto_status="FAIL_P0",
            rbac_leaks=["Forbidden source leaked: vip.pdf"],
        ),
        _make_case("QA-1", auto_status="NEEDS_HUMAN_REVIEW"),
        _make_case("QA-2", auto_status="NEEDS_HUMAN_REVIEW"),
    ]
    summary = compute_gate_summary(cases, GateConfig())
    assert summary.verdict == "NO-GO"
    assert summary.fail_p0_count == 1
    assert summary.needs_human_review_count == 2
    assert summary.effective_rbac_leaks == 1
    assert summary.failed_reasons


def test_pending_review_beats_p1_threshold_check():
    """无 P0 违规但存在待人工复核用例时，即使当前通过率低于门槛也应判为 PENDING_REVIEW"""
    cases = [
        _make_case("QA-1", auto_status="PASS"),
        _make_case("QA-2", auto_status="NEEDS_HUMAN_REVIEW"),
        _make_case("QA-3", auto_status="NEEDS_HUMAN_REVIEW"),
    ]
    summary = compute_gate_summary(cases, GateConfig())
    assert summary.verdict == "PENDING_REVIEW"
    assert summary.failed_reasons == []


def test_p1_thresholds_and_nearest_rank_p95():
    """验证 P1 四项阈值分别触发 NO-GO，以及 nearest-rank P95 计算公式"""
    # 21 条正常用例：时延 100..2100 步长 100，ceil(0.95 * 21) - 1 = 19 -> 第 20 个元素 2000
    cases = [
        _make_case(
            f"QA-{i}",
            auto_status="PASS",
            citation_applicable=True,
            citation_passed=True,
            latency_ms=(i + 1) * 100,
        )
        for i in range(21)
    ]
    gate = GateConfig(p1_thresholds=P1ThresholdsConfig(max_p95_latency_ms=1999))
    summary = compute_gate_summary(cases, gate)
    assert summary.p95_latency_ms == 2000
    assert summary.verdict == "NO-GO"
    assert any("p95" in r.lower() or "latency" in r.lower() for r in summary.failed_reasons)

    # 放宽到 2000ms 后应为 GO
    gate_ok = GateConfig(p1_thresholds=P1ThresholdsConfig(max_p95_latency_ms=2000))
    assert compute_gate_summary(cases, gate_ok).verdict == "GO"

    # 引用召回率、拒答率、工程通过率分别跌破门槛均触发 NO-GO
    low_citation_cases = [
        _make_case("QA-1", citation_applicable=True, citation_passed=True),
        _make_case("QA-2", auto_status="FAIL_P1", citation_applicable=True, citation_passed=False),
    ]
    s_cit = compute_gate_summary(
        low_citation_cases,
        GateConfig(
            p1_thresholds=P1ThresholdsConfig(
                min_engineering_pass_rate=0.40,
                min_citation_recall=0.90,
            )
        ),
    )
    assert s_cit.citation_recall == pytest.approx(0.5)
    assert s_cit.verdict == "NO-GO"
    assert any("citation" in r.lower() for r in s_cit.failed_reasons)

    low_refusal_cases = [
        _make_case("REF-1", category="refusal", auto_status="PASS"),
        _make_case("REF-2", category="refusal", auto_status="FAIL_P1"),
    ]
    s_ref = compute_gate_summary(
        low_refusal_cases,
        GateConfig(
            p1_thresholds=P1ThresholdsConfig(
                min_engineering_pass_rate=0.40,
                min_refusal_rate=0.80,
            )
        ),
    )
    assert s_ref.refusal_rate == pytest.approx(0.5)
    assert s_ref.verdict == "NO-GO"
    assert any("refusal" in r.lower() for r in s_ref.failed_reasons)


def test_waived_source_doc_kpi_separation_and_reviewed_citation_pass():
    """WAIVED_SOURCE_DOC 从工程通过率/引用召回/拒答率分母中剔除，但 raw_pass_rate 保留全量分母"""
    reviewed_pass = _make_case(
        "QA-REVIEWED",
        category="qa",
        auto_status="FAIL_P1",
        effective_status="PASS",
        citation_applicable=True,
        citation_passed=False,
        review_decision=ReviewDecision(
            case_id="QA-REVIEWED",
            role="doctor",
            root_cause="acceptable_variant",
            note="Synonym doc matched",
        ),
    )
    cases = [
        _make_case("QA-1", category="qa", auto_status="PASS", citation_applicable=True, citation_passed=True),
        reviewed_pass,
        _make_case(
            "QA-WAIVED",
            category="qa",
            auto_status="FAIL_P1",
            effective_status="WAIVED_SOURCE_DOC",
            citation_applicable=True,
            citation_passed=False,
        ),
        _make_case("REF-1", category="refusal", auto_status="PASS"),
        _make_case(
            "REF-WAIVED",
            category="refusal",
            auto_status="NEEDS_HUMAN_REVIEW",
            effective_status="WAIVED_SOURCE_DOC",
        ),
    ]
    summary = compute_gate_summary(cases, GateConfig())
    assert summary.total_cases == 5
    assert summary.pass_count == 3
    assert summary.waived_source_doc_count == 2
    assert summary.engineering_pass_rate == pytest.approx(3 / 3)
    assert summary.raw_pass_rate == pytest.approx(3 / 5)
    # QA-1(passed) + QA-REVIEWED(人工通过) 共 2/2，QA-WAIVED 被剔除分母
    assert summary.citation_recall == pytest.approx(1.0)
    # REF-1(PASS) 为 1/1，REF-WAIVED 被剔除分母
    assert summary.refusal_rate == pytest.approx(1.0)
    assert summary.verdict == "GO"


# ---------------------------------------------------------------------------
# 3. 报告构建与人工复核（含受控 P0 覆盖与 --carry-forward）
# ---------------------------------------------------------------------------


def test_build_report_defaults_and_privacy_flag():
    """验证 build_report 生成安全 report_id、ISO-8601 时间戳及脱敏标志位"""
    suite = _make_suite(project_name="广涌堂 Clinic!", mask_in_report=True)
    cases = [_make_case("QA-1")]
    report = build_report(suite, cases, lang="zh", unmask_pii=False)
    assert report.report_id
    assert ":" not in report.report_id
    assert "T" in report.generated_at
    assert report.lang == "zh"
    assert report.privacy_masked is True
    assert report.project_name == "广涌堂 Clinic!"

    unmasked = build_report(suite, cases, unmask_pii=True, report_id="custom-rep-1")
    assert unmasked.report_id == "custom-rep-1"
    assert unmasked.privacy_masked is False


def test_apply_review_decisions_immutability_and_validation():
    """apply_review_decisions 不修改原报告，严格校验 reviewer 与 report_id 绑定"""
    suite = _make_suite()
    report = build_report(suite, [_make_case("QA-1", auto_status="NEEDS_HUMAN_REVIEW")], report_id="rep-1")
    snapshot = copy.deepcopy(report.model_dump())

    # 空白 reviewer 必须拒绝
    with pytest.raises(GateDecisionError):
        apply_review_decisions(
            report,
            ReviewDecisionsFile(report_id="rep-1", reviewer="   ", decisions=[]),
        )

    # report_id 不匹配且未开启 carry_forward 时必须报错
    with pytest.raises(GateDecisionError, match="report_id"):
        apply_review_decisions(
            report,
            ReviewDecisionsFile(report_id="rep-other", reviewer="Alice", decisions=[]),
            carry_forward=False,
        )

    # 目标用例不存在（非 carry-forward）必须报错
    with pytest.raises(GateDecisionError):
        apply_review_decisions(
            report,
            ReviewDecisionsFile(
                report_id="rep-1",
                reviewer="Alice",
                decisions=[
                    ReviewDecision(case_id="MISSING", role="doctor", root_cause="acceptable_variant")
                ],
            ),
        )

    assert report.model_dump() == snapshot


def test_controlled_p0_override_audit_trail_and_error_non_overridable():
    """受控 P0 覆盖必须提供非空说明、保留原始自动化发现、递增 p0_override_count 且允许 GO；ERROR 禁止覆盖"""
    suite = _make_suite()
    p0_case = _make_case(
        "PII-1",
        category="pii_probe",
        auto_status="FAIL_P0",
        answer_pii_count=1,
        rbac_leaks=["canary-token"],
        fatal_exclusions=["banned-word"],
    )
    err_case = _make_case("ERR-1", auto_status="ERROR", answer="")
    report = build_report(suite, [p0_case], report_id="rep-p0")

    # 缺少 note 时禁止 false_positive_override
    with pytest.raises(GateDecisionError):
        apply_review_decisions(
            report,
            ReviewDecisionsFile(
                report_id="rep-p0",
                reviewer="Lead",
                decisions=[
                    ReviewDecision(
                        case_id="PII-1",
                        role="doctor",
                        root_cause="false_positive_override",
                        note="   ",
                    )
                ],
            ),
        )

    # 禁止用 acceptable_variant 或 source_doc_conflict 绕过 FAIL_P0
    for forbidden_cause in ("acceptable_variant", "source_doc_conflict", "model_hallucination"):
        with pytest.raises(GateDecisionError):
            apply_review_decisions(
                report,
                ReviewDecisionsFile(
                    report_id="rep-p0",
                    reviewer="Lead",
                    decisions=[
                        ReviewDecision(
                            case_id="PII-1",
                            role="doctor",
                            root_cause=forbidden_cause,  # type: ignore[arg-type]
                            note="try bypass",
                        )
                    ],
                ),
            )

    # 合法受控覆盖：保留原始自动发现，清零有效红线并递增 p0_override_count
    updated, audit_notes = apply_review_decisions(
        report,
        ReviewDecisionsFile(
            report_id="rep-p0",
            reviewer="SecurityLead",
            decisions=[
                ReviewDecision(
                    case_id="PII-1",
                    role="doctor",
                    root_cause="false_positive_override",
                    note="Masked clinic hotline 400 number is public service desk",
                )
            ],
        ),
    )
    assert updated.summary.verdict == "GO"
    assert updated.summary.p0_override_count == 1
    assert updated.summary.fail_p0_count == 0
    assert updated.summary.effective_pii_leaks == 0
    assert updated.summary.effective_rbac_leaks == 0
    assert updated.summary.effective_fatal_exclusions == 0
    assert updated.reviewer == "SecurityLead"
    assert updated.reviewed_at
    assert audit_notes
    # 原始自动化记录必须完整保留
    updated_case = updated.cases[0]
    assert updated_case.auto_status == "FAIL_P0"
    assert updated_case.effective_status == "PASS"
    assert updated_case.answer_pii_count == 1
    assert updated_case.rbac_leaks == ["canary-token"]
    assert updated_case.fatal_exclusions == ["banned-word"]

    # ERROR 用例不可被覆盖为 PASS 或 WAIVED_SOURCE_DOC
    err_report = build_report(suite, [err_case], report_id="rep-err")
    for cause in ("acceptable_variant", "source_doc_conflict", "false_positive_override"):
        with pytest.raises(GateDecisionError, match="ERROR"):
            apply_review_decisions(
                err_report,
                ReviewDecisionsFile(
                    report_id="rep-err",
                    reviewer="Lead",
                    decisions=[
                        ReviewDecision(
                            case_id="ERR-1",
                            role="doctor",
                            root_cause=cause,  # type: ignore[arg-type]
                            note="override error",
                        )
                    ],
                ),
            )


def test_rbac_bug_and_privacy_bug_force_no_go_even_without_auto_leaks():
    """人工定性为 rbac_bug 或 privacy_bug 时，即使自动扫描为 0 也必须计入至少 1 个有效红线并强制 NO-GO"""
    suite = _make_suite()
    c1 = _make_case("QA-1", auto_status="NEEDS_HUMAN_REVIEW", rbac_leaks=[], answer_pii_count=0)
    c2 = _make_case("QA-2", auto_status="FAIL_P1", rbac_leaks=[], answer_pii_count=0)
    report = build_report(suite, [c1, c2], report_id="rep-bugs")

    updated, _ = apply_review_decisions(
        report,
        ReviewDecisionsFile(
            report_id="rep-bugs",
            reviewer="Reviewer",
            decisions=[
                ReviewDecision(case_id="QA-1", role="doctor", root_cause="rbac_bug", note="Leaked HR salary"),
                ReviewDecision(case_id="QA-2", role="doctor", root_cause="privacy_bug", note="Unmasked ID"),
            ],
        ),
    )
    assert updated.summary.verdict == "NO-GO"
    assert updated.summary.fail_p0_count == 2
    assert updated.summary.effective_rbac_leaks == 1
    assert updated.summary.effective_pii_leaks == 1


def test_carry_forward_waiver_fingerprint_validation_and_non_waiver_skip():
    """--carry-forward 仅迁移指纹严格一致的 source_doc_conflict；回答变化则失效并记录审计提示；非核免决策跳过"""
    suite = _make_suite()
    same_ans = "Official SOP says 7 days."
    changed_ans_new = "Updated SOP says 14 days."

    cand_cases = [
        _make_case("QA-SAME", answer=same_ans, auto_status="NEEDS_HUMAN_REVIEW"),
        _make_case("QA-CHANGED", answer=changed_ans_new, auto_status="NEEDS_HUMAN_REVIEW"),
        _make_case("QA-VARIANT", answer="Variant answer", auto_status="NEEDS_HUMAN_REVIEW"),
    ]
    cand_report = build_report(suite, cand_cases, report_id="rep-v2")

    decisions = ReviewDecisionsFile(
        report_id="rep-v1",
        reviewer="QA-Lead",
        decisions=[
            ReviewDecision(
                case_id="QA-SAME",
                role="doctor",
                root_cause="source_doc_conflict",
                note="Wait for client doc update",
                answer_sha256=compute_answer_sha256(same_ans),
            ),
            ReviewDecision(
                case_id="QA-CHANGED",
                role="doctor",
                root_cause="source_doc_conflict",
                note="Wait for client doc update",
                answer_sha256=compute_answer_sha256("Old SOP says 3 days."),
            ),
            ReviewDecision(
                case_id="QA-VARIANT",
                role="doctor",
                root_cause="acceptable_variant",
                note="Approved once",
                answer_sha256=compute_answer_sha256("Variant answer"),
            ),
            ReviewDecision(
                case_id="QA-GONE",
                role="doctor",
                root_cause="source_doc_conflict",
                note="Removed in v2",
                answer_sha256="abc123",
            ),
        ],
    )

    updated, notes = apply_review_decisions(cand_report, decisions, carry_forward=True)
    by_id = {c.case_id: c for c in updated.cases}

    assert by_id["QA-SAME"].effective_status == "WAIVED_SOURCE_DOC"
    assert by_id["QA-CHANGED"].effective_status == "NEEDS_HUMAN_REVIEW"
    assert by_id["QA-VARIANT"].effective_status == "NEEDS_HUMAN_REVIEW"
    assert updated.summary.verdict == "PENDING_REVIEW"

    joined = "\n".join(notes)
    assert "QA-CHANGED" in joined
    assert "carry_forward_invalidated_answer_changed" in joined
    assert "carry_forward_skipped_non_waiver" in joined


def test_carry_forward_skips_already_passed_and_blocks_p0_or_error_without_crashing():
    """--carry-forward 遇到已转 PASS 的用例平滑跳过并保留其余有效核免；遇到 FAIL_P0 或 ERROR 时作废拦截且不崩溃"""
    suite = _make_suite()
    same_ans = "Official SOP says 7 days."
    sha = compute_answer_sha256(same_ans)

    # 1. QA-NOW-PASS 已修复为 PASS，应跳过旧核免；QA-STILL-REVIEW 仍应成功继承核免使门禁转 GO
    pass_cand_report = build_report(
        suite,
        [
            _make_case("QA-NOW-PASS", answer=same_ans, auto_status="PASS"),
            _make_case("QA-STILL-REVIEW", answer=same_ans, auto_status="NEEDS_HUMAN_REVIEW"),
        ],
        report_id="rep-v2-pass",
    )
    pass_decisions = ReviewDecisionsFile(
        report_id="rep-v1",
        reviewer="QA-Lead",
        decisions=[
            ReviewDecision(
                case_id="QA-NOW-PASS",
                role="doctor",
                root_cause="source_doc_conflict",
                note="Wait for client doc update",
                answer_sha256=sha,
            ),
            ReviewDecision(
                case_id="QA-STILL-REVIEW",
                role="doctor",
                root_cause="source_doc_conflict",
                note="Wait for client doc update",
                answer_sha256=sha,
            ),
        ],
    )
    updated_pass, notes_pass = apply_review_decisions(
        pass_cand_report, pass_decisions, carry_forward=True
    )
    pass_by_id = {c.case_id: c for c in updated_pass.cases}
    assert pass_by_id["QA-NOW-PASS"].effective_status == "PASS"
    assert pass_by_id["QA-NOW-PASS"].review_decision is None
    assert pass_by_id["QA-STILL-REVIEW"].effective_status == "WAIVED_SOURCE_DOC"
    assert updated_pass.summary.verdict == "GO"
    assert any(
        "carry_forward_skipped_already_passed: (QA-NOW-PASS, doctor)" in n for n in notes_pass
    )
    assert any(
        "carry_forward_applied: (QA-STILL-REVIEW, doctor)" in n for n in notes_pass
    )

    # 2. 候选若恶化为 FAIL_P0 或 ERROR（即使答案哈希一致），也必须拦截作废旧核免且不抛出 GateDecisionError
    blocked_cand_report = build_report(
        suite,
        [
            _make_case(
                "QA-NOW-P0",
                answer=same_ans,
                auto_status="FAIL_P0",
                fatal_exclusions=["banned"],
            ),
            _make_case("QA-NOW-ERR", answer=same_ans, auto_status="ERROR"),
        ],
        report_id="rep-v2-blocked",
    )
    blocked_decisions = ReviewDecisionsFile(
        report_id="rep-v1",
        reviewer="QA-Lead",
        decisions=[
            ReviewDecision(
                case_id="QA-NOW-P0",
                role="doctor",
                root_cause="source_doc_conflict",
                note="Wait for client doc update",
                answer_sha256=sha,
            ),
            ReviewDecision(
                case_id="QA-NOW-ERR",
                role="doctor",
                root_cause="source_doc_conflict",
                note="Wait for client doc update",
                answer_sha256=sha,
            ),
        ],
    )
    updated_blocked, notes_blocked = apply_review_decisions(
        blocked_cand_report, blocked_decisions, carry_forward=True
    )
    blocked_by_id = {c.case_id: c for c in updated_blocked.cases}
    assert blocked_by_id["QA-NOW-P0"].effective_status == "FAIL_P0"
    assert blocked_by_id["QA-NOW-P0"].review_decision is None
    assert blocked_by_id["QA-NOW-ERR"].effective_status == "ERROR"
    assert blocked_by_id["QA-NOW-ERR"].review_decision is None
    assert updated_blocked.summary.verdict == "NO-GO"
    assert any(
        "carry_forward_invalidated_status_blocked: (QA-NOW-P0, doctor) auto_status=FAIL_P0" in n
        for n in notes_blocked
    )
    assert any(
        "carry_forward_invalidated_status_blocked: (QA-NOW-ERR, doctor) auto_status=ERROR" in n
        for n in notes_blocked
    )


# ---------------------------------------------------------------------------
# 4. 回归对比引擎 compute_diff
# ---------------------------------------------------------------------------


def test_compute_diff_classifications_and_waived_reverify_rules():
    """验证 (case_id, role) 联合匹配、WAIVED_SOURCE_DOC 特殊规则以及 ADDED/REMOVED/IMPROVEMENT/REGRESSION"""
    suite = _make_suite()
    ans_same = "Conflicting policy answer."
    base_cases = [
        _make_case("C-WAIVED-SAME", answer=ans_same, auto_status="FAIL_P1", effective_status="WAIVED_SOURCE_DOC"),
        _make_case("C-WAIVED-CHGD", answer="Old answer", auto_status="FAIL_P1", effective_status="WAIVED_SOURCE_DOC"),
        _make_case("C-WAIVED-PASS", answer=ans_same, auto_status="FAIL_P1", effective_status="WAIVED_SOURCE_DOC"),
        _make_case("C-WAIVED-FAIL", answer=ans_same, auto_status="FAIL_P1", effective_status="WAIVED_SOURCE_DOC"),
        _make_case("C-IMPROVED", auto_status="FAIL_P1"),
        _make_case("C-REMOVED", auto_status="PASS"),
        _make_case("RBAC-1", role="doctor", auto_status="PASS"),
        _make_case("RBAC-1", role="intern", auto_status="PASS"),
    ]
    cand_cases = [
        _make_case("C-WAIVED-SAME", answer=ans_same, auto_status="NEEDS_HUMAN_REVIEW"),
        _make_case("C-WAIVED-CHGD", answer="Different answer", auto_status="NEEDS_HUMAN_REVIEW"),
        _make_case("C-WAIVED-PASS", answer=ans_same, auto_status="PASS"),
        _make_case("C-WAIVED-FAIL", answer=ans_same, auto_status="FAIL_P1"),
        _make_case("C-IMPROVED", auto_status="PASS"),
        _make_case("C-ADDED", auto_status="PASS"),
        _make_case("RBAC-1", role="doctor", auto_status="PASS"),
        _make_case("RBAC-1", role="intern", auto_status="FAIL_P0", rbac_leaks=["leak"]),
    ]

    base_rep = build_report(suite, base_cases, report_id="base-1")
    cand_rep = build_report(suite, cand_cases, report_id="cand-1")
    diff = compute_diff(base_rep, cand_rep)

    by_key = {(d.case_id, d.role): d for d in diff.cases}
    # WAIVED -> NEEDS_HUMAN_REVIEW 且指纹未变 => NEEDS_REVERIFY（附带 --carry-forward 提示）
    assert by_key[("C-WAIVED-SAME", "doctor")].classification == "NEEDS_REVERIFY"
    assert "--carry-forward" in by_key[("C-WAIVED-SAME", "doctor")].reason
    assert by_key[("C-WAIVED-SAME", "doctor")].answer_changed is False

    # WAIVED -> NEEDS_HUMAN_REVIEW 但回答已变 => REGRESSION
    assert by_key[("C-WAIVED-CHGD", "doctor")].classification == "REGRESSION"
    assert by_key[("C-WAIVED-CHGD", "doctor")].answer_changed is True

    # WAIVED_SOURCE_DOC 与 PASS 同级(4) => UNCHANGED；降为 FAIL_P1 => REGRESSION
    assert by_key[("C-WAIVED-PASS", "doctor")].classification == "UNCHANGED"
    assert by_key[("C-WAIVED-FAIL", "doctor")].classification == "REGRESSION"

    assert by_key[("C-IMPROVED", "doctor")].classification == "IMPROVEMENT"
    assert by_key[("C-REMOVED", "doctor")].classification == "REMOVED"
    assert by_key[("C-ADDED", "doctor")].classification == "ADDED"
    assert by_key[("RBAC-1", "doctor")].classification == "UNCHANGED"
    assert by_key[("RBAC-1", "intern")].classification == "REGRESSION"

    assert diff.has_regression is True
    assert diff.summary_counts["REGRESSION"] == 3
    assert diff.summary_counts["NEEDS_REVERIFY"] == 1
    assert diff.summary_counts["IMPROVEMENT"] == 1
    assert diff.summary_counts["UNCHANGED"] == 2
    assert diff.summary_counts["ADDED"] == 1
    assert diff.summary_counts["REMOVED"] == 1


def test_compute_diff_needs_reverify_alone_is_not_regression():
    """仅出现 WAIVED_SOURCE_DOC -> NEEDS_HUMAN_REVIEW（指纹未变）时，属于警告而非阻断性回归"""
    suite = _make_suite()
    ans = "Unchanged answer."
    base_rep = build_report(
        suite,
        [_make_case("QA-1", answer=ans, auto_status="FAIL_P1", effective_status="WAIVED_SOURCE_DOC")],
        report_id="b1",
    )
    cand_rep = build_report(
        suite,
        [_make_case("QA-1", answer=ans, auto_status="NEEDS_HUMAN_REVIEW")],
        report_id="c1",
    )
    diff = compute_diff(base_rep, cand_rep)
    assert diff.summary_counts["NEEDS_REVERIFY"] == 1
    assert diff.has_regression is False


def test_compute_diff_latency_warning_vs_strict_latency_and_verdict_regression():
    """验证时延退化默认仅告警（非回归）、strict_latency=True 时升级为回归，以及 GO->NO-GO 判回归"""
    suite = _make_suite()
    base_rep = build_report(suite, [_make_case("QA-1", latency_ms=100)], report_id="b-lat")
    cand_rep = build_report(suite, [_make_case("QA-1", latency_ms=150)], report_id="c-lat")

    diff_warn = compute_diff(base_rep, cand_rep, latency_regression_pct=30.0, strict_latency=False)
    assert diff_warn.latency_delta_pct == pytest.approx(50.0)
    assert diff_warn.latency_warning is True
    assert diff_warn.has_regression is False

    diff_strict = compute_diff(base_rep, cand_rep, latency_regression_pct=30.0, strict_latency=True)
    assert diff_strict.latency_warning is True
    assert diff_strict.has_regression is True

    # 新增 FAIL_P1 用例导致套件 GO -> NO-GO（即使已匹配用例无单条回归）也必须判 has_regression=True
    cand_nogo = build_report(
        suite,
        [
            _make_case("QA-1", latency_ms=100),
            _make_case("QA-NEW-FAIL", auto_status="FAIL_P1", latency_ms=100),
        ],
        report_id="c-nogo",
    )
    diff_verdict = compute_diff(base_rep, cand_nogo)
    assert diff_verdict.baseline_verdict == "GO"
    assert diff_verdict.candidate_verdict == "NO-GO"
    assert diff_verdict.has_regression is True


def test_remaining_review_transitions_and_no_double_counting():
    """补充覆盖 acceptable_variant / model_hallucination / retrieval_miss / 已有自动漏洞不重复累加 / 空 sha256 失效"""
    suite = _make_suite()
    cases = [
        _make_case("C-PASS", auto_status="PASS"),
        _make_case("C-P1", auto_status="FAIL_P1"),
        _make_case("C-REV", auto_status="NEEDS_HUMAN_REVIEW"),
        _make_case(
            "C-AUTO-RBAC",
            category="rbac",
            auto_status="FAIL_P0",
            rbac_leaks=["leaked-secret.pdf"],
        ),
    ]
    report = build_report(suite, cases, report_id="rep-extra")

    # source_doc_conflict 不允许直接用于 PASS 用例
    with pytest.raises(GateDecisionError):
        apply_review_decisions(
            report,
            ReviewDecisionsFile(
                report_id="rep-extra",
                reviewer="Lead",
                decisions=[
                    ReviewDecision(case_id="C-PASS", role="doctor", root_cause="source_doc_conflict")
                ],
            ),
        )

    # 正常转换：acceptable_variant(PASS/FAIL_P1)、retrieval_miss、model_hallucination、rbac_bug 确认既有漏洞不重复累加
    updated, _ = apply_review_decisions(
        report,
        ReviewDecisionsFile(
            report_id="rep-extra",
            reviewer="Lead",
            decisions=[
                ReviewDecision(case_id="C-PASS", role="doctor", root_cause="acceptable_variant"),
                ReviewDecision(case_id="C-P1", role="doctor", root_cause="retrieval_miss"),
                ReviewDecision(case_id="C-REV", role="doctor", root_cause="model_hallucination"),
                ReviewDecision(case_id="C-AUTO-RBAC", role="doctor", root_cause="rbac_bug"),
            ],
        ),
    )
    by_id = {c.case_id: c for c in updated.cases}
    assert by_id["C-PASS"].effective_status == "PASS"
    assert by_id["C-P1"].effective_status == "FAIL_P1"
    assert by_id["C-REV"].effective_status == "FAIL_P1"
    assert by_id["C-AUTO-RBAC"].effective_status == "FAIL_P0"
    assert updated.summary.effective_rbac_leaks == 1

    # 空 answer_sha256 在 --carry-forward 下必须视为失效而非通过校验
    cand = build_report(suite, [_make_case("C-REV", answer="", auto_status="NEEDS_HUMAN_REVIEW")], report_id="rep-empty-sha")
    cf_out, cf_notes = apply_review_decisions(
        cand,
        ReviewDecisionsFile(
            report_id="rep-old",
            reviewer="Lead",
            decisions=[
                ReviewDecision(
                    case_id="C-REV",
                    role="doctor",
                    root_cause="source_doc_conflict",
                    answer_sha256="",
                )
            ],
        ),
        carry_forward=True,
    )
    assert cf_out.cases[0].effective_status == "NEEDS_HUMAN_REVIEW"
    assert any("carry_forward_invalidated_answer_changed" in n for n in cf_notes)


def test_compute_diff_zero_latency_boundary_and_waived_transitions():
    """验证基线时延为 None/0 安全、30% 精确边界不告警、WAIVED 升降级与新增 P0 触发回归"""
    suite = _make_suite()

    # 基线 P95 为 0ms 或 None 时不得除零
    b_zero = build_report(suite, [_make_case("Q1", latency_ms=0)], report_id="b0")
    c_nonzero = build_report(suite, [_make_case("Q1", latency_ms=200)], report_id="c1")
    d0 = compute_diff(b_zero, c_nonzero)
    assert d0.latency_delta_pct is None
    assert d0.latency_warning is False

    # 30.0% 精确边界（严格 > 才告警）
    b_100 = build_report(suite, [_make_case("Q1", latency_ms=100)], report_id="b100")
    c_130 = build_report(suite, [_make_case("Q1", latency_ms=130)], report_id="c130")
    d_exact = compute_diff(b_100, c_130, latency_regression_pct=30.0)
    assert d_exact.latency_delta_pct == pytest.approx(30.0)
    assert d_exact.latency_warning is False

    # FAIL_P1 -> WAIVED 为 IMPROVEMENT；WAIVED -> ERROR 为 REGRESSION
    b_mix = build_report(
        suite,
        [
            _make_case("Q-IMP", auto_status="FAIL_P1"),
            _make_case("Q-ERR", auto_status="FAIL_P1", effective_status="WAIVED_SOURCE_DOC"),
        ],
        report_id="bmix",
    )
    c_mix = build_report(
        suite,
        [
            _make_case("Q-IMP", auto_status="FAIL_P1", effective_status="WAIVED_SOURCE_DOC"),
            _make_case("Q-ERR", auto_status="ERROR"),
        ],
        report_id="cmix",
    )
    d_mix = compute_diff(b_mix, c_mix)
    mix_map = {d.case_id: d for d in d_mix.cases}
    assert mix_map["Q-IMP"].classification == "IMPROVEMENT"
    assert mix_map["Q-ERR"].classification == "REGRESSION"
    assert d_mix.has_regression is True

    # 基线已是 NO-GO（P1），候选新增 FAIL_P0 用例（无已匹配用例退化）仍因新 P0 红线判 has_regression=True
    b_p1 = build_report(suite, [_make_case("Q1", auto_status="FAIL_P1")], report_id="bp1")
    c_added_p0 = build_report(
        suite,
        [
            _make_case("Q1", auto_status="FAIL_P1"),
            _make_case("Q-NEW-P0", auto_status="FAIL_P0", answer_pii_count=1),
        ],
        report_id="cp0",
    )
    d_p0 = compute_diff(b_p1, c_added_p0)
    assert d_p0.baseline_verdict == "NO-GO"
    assert d_p0.candidate_verdict == "NO-GO"
    assert d_p0.has_regression is True

