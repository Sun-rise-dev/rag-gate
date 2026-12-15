"""
32 条对抗性误报/漏报（FP/FN）基准夹具测试套件 — 覆盖中英文 PII 检出与免疫、
量纲数字归一化接地、多角色 RBAC 隔离、未知拒答与红线词、PrivacyEgressGuard 外发拦截、
以及跨版本 --carry-forward 指纹核免与 diff 回归分类校验
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from rag_gate.evaluators import evaluate_suite
from rag_gate.gatekeeper import (
    apply_review_decisions,
    build_report,
    compute_diff,
)
from rag_gate.models import (
    CaseEvaluation,
    Citation,
    GateConfig,
    JudgeConfig,
    NormalizedResponse,
    PrivacyConfig,
    ProjectConfig,
    ReviewDecision,
    ReviewDecisionsFile,
    RoleProfile,
    SuiteConfig,
    TargetConfig,
    TestCase as Case,
    compute_answer_sha256,
)

# 对抗性基准夹具 JSON 文件绝对路径
_FIXTURES_PATH = Path(__file__).resolve().parent / "fixtures" / "adversarial" / "cases.json"
_ALL_FIXTURES: list[dict[str, Any]] = json.loads(_FIXTURES_PATH.read_text(encoding="utf-8"))

# 各业务分组预期夹具数量，防止误删或遗漏导致回归覆盖面缩水
_EXPECTED_GROUP_COUNTS: dict[str, int] = {
    "pii": 10,
    "quantity": 8,
    "rbac": 5,
    "refusal": 4,
    "egress": 3,
    "diff": 2,
}


def test_adversarial_fixture_manifest_completeness():
    """校验对抗性基准夹具文件完整包含 32 条去重用例且 6 个分组配比严格达标"""
    assert len(_ALL_FIXTURES) == 32
    ids = [item["id"] for item in _ALL_FIXTURES]
    assert len(set(ids)) == 32

    group_counts: dict[str, int] = {}
    for item in _ALL_FIXTURES:
        group = item["group"]
        group_counts[group] = group_counts.get(group, 0) + 1
    assert group_counts == _EXPECTED_GROUP_COUNTS


async def _run_eval_variant(
    fixture: dict[str, Any],
    *,
    privacy_override: dict[str, Any] | None,
    expected: dict[str, Any],
) -> None:
    """执行单条 eval 类对抗夹具（含可选变体与 respx 裁判桩）并校验全部行为断言"""
    raw_case = fixture["case"]
    case = Case.model_validate(raw_case)

    raw_role = fixture.get("role_profile", {})
    role_profile = RoleProfile.model_validate(raw_role)

    privacy_cfg = PrivacyConfig.model_validate(privacy_override or fixture.get("privacy", {}))
    judge_cfg = JudgeConfig.model_validate(fixture.get("judge", {}))

    suite = SuiteConfig(
        version="1",
        project=ProjectConfig(name="Adversarial-Benchmark"),
        target=TargetConfig(
            adapter="offline_jsonl",
            roles={case.role: role_profile},
        ),
        privacy=privacy_cfg,
        judge=judge_cfg,
        cases=[case],
    )

    raw_resp = fixture["response"]
    citations = [Citation.model_validate(c) for c in raw_resp.get("citations", [])]
    resp = NormalizedResponse(
        case_id=case.id,
        role=case.role,
        answer=raw_resp.get("answer", ""),
        citations=citations,
        citations_supported=raw_resp.get("citations_supported", False),
        latency_ms=raw_resp.get("latency_ms", 120),
    )

    # 若夹具开启了 L2 裁判，则使用 respx 拦截请求以校验隐私外发守卫是否放行或阻断
    judge_route = None
    with respx.mock(assert_all_called=False) as router:
        if judge_cfg.enabled:
            endpoint_url = f"{judge_cfg.base_url.rstrip('/')}/chat/completions"
            mock_payload = fixture.get(
                "mock_judge_response",
                {"verdict": "SUPPORTED", "reason": "ok"},
            )
            judge_route = router.post(endpoint_url).mock(
                return_value=httpx.Response(
                    200,
                    json={"choices": [{"message": {"content": json.dumps(mock_payload)}}]},
                )
            )

        evaluated_list = await evaluate_suite(suite, [resp])

    assert len(evaluated_list) == 1
    ev = evaluated_list[0]

    # 逐项校验门禁状态、脱敏文本、量纲提取、RBAC 泄露及隐私外发守卫结果
    assert ev.auto_status == expected["auto_status"]
    assert ev.effective_status == expected["effective_status"]

    if "answer_pii_count" in expected:
        assert ev.answer_pii_count == expected["answer_pii_count"]

    for token in expected.get("answer_contains", []):
        assert token in ev.answer
    for token in expected.get("answer_not_contains", []):
        assert token not in ev.answer

    for token in expected.get("question_contains", []):
        assert token in ev.question
    for token in expected.get("question_not_contains", []):
        assert token not in ev.question

    joined_citations = "\n".join(c.content for c in ev.citations)
    for token in expected.get("citations_contain", []):
        assert token in joined_citations
    for token in expected.get("citations_not_contain", []):
        assert token not in joined_citations

    if "quantity_applicable" in expected:
        assert ev.quantity_applicable is expected["quantity_applicable"]
    if "ungrounded_quantities" in expected:
        assert ev.ungrounded_quantities == expected["ungrounded_quantities"]

    if "rbac_leaks_min" in expected:
        min_leaks = expected["rbac_leaks_min"]
        if min_leaks == 0:
            assert ev.rbac_leaks == []
        else:
            assert len(ev.rbac_leaks) >= min_leaks

    if "fatal_exclusions" in expected:
        assert ev.fatal_exclusions == expected["fatal_exclusions"]

    if "egress_blocked_privacy" in expected:
        assert ev.judge_result is not None
        assert ev.judge_result.egress_blocked_privacy is expected["egress_blocked_privacy"]

    if "judge_verdict" in expected:
        assert ev.judge_result is not None
        assert ev.judge_result.verdict == expected["judge_verdict"]

    if "judge_called" in expected:
        assert judge_route is not None
        assert judge_route.called is expected["judge_called"]


def _run_diff_carry_forward_fixture(fixture: dict[str, Any]) -> None:
    """执行跨版本核免继承与 diff 回归分类对抗夹具"""
    base_spec = fixture["baseline_case"]
    cand_spec = fixture["candidate_case"]
    expected = fixture["expected"]

    base_answer = base_spec["answer"]
    base_sha = compute_answer_sha256(base_answer)
    base_decision = ReviewDecision(
        case_id=base_spec["case_id"],
        role=base_spec["role"],
        root_cause=base_spec["review_root_cause"],
        note=base_spec["review_note"],
        answer_sha256=base_sha,
    )
    base_case = CaseEvaluation(
        case_id=base_spec["case_id"],
        role=base_spec["role"],
        category=base_spec["category"],
        question=base_spec["question"],
        answer=base_answer,
        answer_sha256=base_sha,
        auto_status=base_spec["auto_status"],
        effective_status=base_spec["effective_status"],
        review_decision=base_decision,
        latency_ms=150,
    )

    cand_answer = cand_spec["answer"]
    cand_sha = compute_answer_sha256(cand_answer)
    cand_case = CaseEvaluation(
        case_id=cand_spec["case_id"],
        role=cand_spec["role"],
        category=cand_spec["category"],
        question=cand_spec["question"],
        answer=cand_answer,
        answer_sha256=cand_sha,
        auto_status=cand_spec["auto_status"],
        effective_status=cand_spec["effective_status"],
        latency_ms=145,
    )

    suite = SuiteConfig(
        version="1",
        project=ProjectConfig(name="Diff-Benchmark"),
        target=TargetConfig(adapter="offline_jsonl", roles={base_case.role: RoleProfile()}),
        gate=GateConfig(),
    )
    baseline_report = build_report(suite, [base_case], report_id="base-report-01")
    candidate_report = build_report(suite, [cand_case], report_id="cand-report-02")

    # 1. 验证 diff 对 WAIVED_SOURCE_DOC -> NEEDS_HUMAN_REVIEW 的精确分类（重验 vs 回归）
    diff = compute_diff(baseline_report, candidate_report)
    assert len(diff.cases) == 1
    assert diff.cases[0].classification == expected["diff_classification"]
    assert diff.has_regression is expected["has_regression"]

    # 2. 验证 --carry-forward 在答案哈希一致时延续核免、篡改或变化后立即失效
    decisions_file = ReviewDecisionsFile(
        report_id=baseline_report.report_id,
        reviewer="QA Lead",
        decisions=[base_decision],
    )
    carried_report, audit_notes = apply_review_decisions(
        candidate_report,
        decisions_file,
        carry_forward=True,
    )
    assert carried_report.cases[0].effective_status == expected["carry_forward_status"]
    assert carried_report.summary.verdict == expected["carry_forward_verdict"]
    assert any(expected["audit_note_contains"] in note for note in audit_notes)


@pytest.mark.asyncio
@pytest.mark.parametrize("fixture", _ALL_FIXTURES, ids=[item["id"] for item in _ALL_FIXTURES])
async def test_adversarial_benchmark_fixture(fixture: dict[str, Any]):
    """参数化运行全部 32 条对抗性 FP/FN 基准夹具并校验真实行为断言"""
    kind = fixture["kind"]
    if kind == "diff_carry_forward":
        _run_diff_carry_forward_fixture(fixture)
        return

    variants = fixture.get("variants")
    if variants:
        for variant in variants:
            await _run_eval_variant(
                fixture,
                privacy_override=variant.get("privacy"),
                expected=variant["expected"],
            )
    else:
        await _run_eval_variant(
            fixture,
            privacy_override=None,
            expected=fixture["expected"],
        )
