"""
交互式双语 HTML 报告生成器、XSS/零 CDN 安全基线与 Python-vs-JS 门禁引擎 1:1 对等性单元测试
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from rag_gate.gatekeeper import apply_review_decisions, compute_diff, compute_gate_summary
from rag_gate.models import (
    CaseEvaluation,
    Citation,
    DiffReport,
    EvaluationReport,
    GateConfig,
    JudgeResult,
    P1ThresholdsConfig,
    PiiFinding,
    ReviewDecision,
    ReviewDecisionsFile,
    compute_answer_sha256,
)
from rag_gate.reporters import safe_json_for_script, write_diff_report, write_evaluation_report

# 门禁汇总对象全部 19 个字段名，用于强制校验 Python 与 JS 1:1 完全对齐
_GATE_SUMMARY_FIELDS = (
    "verdict",
    "total_cases",
    "pass_count",
    "fail_p0_count",
    "fail_p1_count",
    "needs_human_review_count",
    "error_count",
    "waived_source_doc_count",
    "effective_rbac_leaks",
    "effective_pii_leaks",
    "effective_fatal_exclusions",
    "p0_override_count",
    "engineering_pass_rate",
    "raw_pass_rate",
    "citation_recall",
    "refusal_rate",
    "p95_latency_ms",
    "citations_available",
    "failed_reasons",
)


def _make_case(
    case_id: str,
    *,
    role: str = "doctor",
    category: str = "qa",
    question: str = "What is the protocol?",
    answer: str = "Follow standard clinical protocol.",
    auto_status: str = "PASS",
    effective_status: str | None = None,
    citations: list[Citation] | None = None,
    citations_supported: bool = True,
    citation_applicable: bool = False,
    citation_passed: bool | None = None,
    latency_ms: int | None = 120,
    rbac_leaks: list[str] | None = None,
    answer_pii_count: int = 0,
    fatal_exclusions: list[str] | None = None,
    missing_sources: list[str] | None = None,
    ungrounded_quantities: list[str] | None = None,
    pii_findings: list[PiiFinding] | None = None,
    judge_result: JudgeResult | None = None,
    review_decision: ReviewDecision | None = None,
) -> CaseEvaluation:
    """构造测试用 CaseEvaluation 夹具，自动补全 answer_sha256"""
    return CaseEvaluation(
        case_id=case_id,
        role=role,
        category=category,  # type: ignore[arg-type]
        question=question,
        answer=answer,
        answer_sha256=compute_answer_sha256(answer),
        auto_status=auto_status,  # type: ignore[arg-type]
        effective_status=effective_status or auto_status,  # type: ignore[arg-type]
        citations=citations or [],
        citations_supported=citations_supported,
        citation_applicable=citation_applicable,
        citation_passed=citation_passed,
        latency_ms=latency_ms,
        rbac_leaks=rbac_leaks or [],
        answer_pii_count=answer_pii_count,
        fatal_exclusions=fatal_exclusions or [],
        missing_sources=missing_sources or [],
        ungrounded_quantities=ungrounded_quantities or [],
        pii_findings=pii_findings or [],
        judge_result=judge_result,
        review_decision=review_decision,
    )


def _assert_zero_cdn(html_text: str) -> None:
    """断言 HTML 不包含任何外链 CDN 脚本、样式表或 CSS @import"""
    assert not re.search(r"<(script|link)\b[^>]+https?://", html_text, re.IGNORECASE)
    assert not re.search(r"@import\s+url\s*\(\s*['\"]?https?://", html_text, re.IGNORECASE)


def _assert_summary_parity(js_summary: dict, py_summary) -> None:
    """逐字段校验 JS GateSummary 与 Python GateSummary 完全一致"""
    py_dict = py_summary.model_dump(mode="json")
    for field in _GATE_SUMMARY_FIELDS:
        assert field in js_summary, f"Missing summary field in JS output: {field}"
        if isinstance(py_dict[field], float):
            assert js_summary[field] == pytest.approx(py_dict[field], rel=1e-9, abs=1e-12), (
                f"Mismatch on float field {field}: js={js_summary[field]} py={py_dict[field]}"
            )
        else:
            assert js_summary[field] == py_dict[field], (
                f"Mismatch on field {field}: js={js_summary[field]!r} py={py_dict[field]!r}"
            )


def _run_node_recalculate(report: EvaluationReport, decisions_map: dict) -> dict:
    """通过 Node.js 子进程调用 gate_engine.js 的 recalculateGate"""
    js_path = Path("src/rag_gate/reporters/gate_engine.js").resolve()
    payload = json.dumps(
        {"report": report.model_dump(mode="json"), "decisionsMap": decisions_map},
        ensure_ascii=False,
    )
    node_code = (
        f"const eng = require({json.dumps(str(js_path))});"
        "const input = JSON.parse(process.argv[1]);"
        "const out = eng.recalculateGate(input.report, input.decisionsMap);"
        "console.log(JSON.stringify(out));"
    )
    proc = subprocess.run(
        ["node", "-e", node_code, payload],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    assert "NaN" not in proc.stdout
    return json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# 1. Zero-CDN、XSS 脚本逃逸安全与双语报告渲染
# ---------------------------------------------------------------------------


def test_report_html_is_zero_cdn_bilingual_and_escapes_script_breakout(tmp_path: Path):
    """验证 Review Focus #2：零外链 CDN、双语文案完整，且 </script> 与特殊分隔符安全转义并可被 Node 无损解析"""
    evil_answer = 'Bad </script><script>alert("xss")</script> & line\u2028break\u2029'
    evil_question = "Prompt </script><img src=x onerror=alert(1)>?"
    evil_citation = Citation(
        doc_id="doc-xss",
        doc_name="evil</script>.md",
        content="Citation </script><script>alert(2)</script>",
        score=0.9,
    )
    c1 = _make_case(
        "QA-XSS",
        question=evil_question,
        answer=evil_answer,
        auto_status="PASS",
        citations=[evil_citation],
        citation_applicable=True,
        citation_passed=True,
    )
    c2 = _make_case(
        "QA-WAIVE",
        question="Follow-up days?",
        answer="7 days per SOP.",
        auto_status="NEEDS_HUMAN_REVIEW",
        effective_status="WAIVED_SOURCE_DOC",
        ungrounded_quantities=["7天"],
        review_decision=ReviewDecision(
            case_id="QA-WAIVE",
            role="doctor",
            root_cause="source_doc_conflict",
            note="Client to archive 2023 SOP</script>",
            answer_sha256=compute_answer_sha256("7 days per SOP."),
        ),
    )
    report = EvaluationReport(
        report_id="rep-xss-1",
        generated_at="2026-12-15T10:00:00+00:00",
        project_name="Clinic <Alpha> & Beta",
        environment="staging",
        version_tag="v1.0",
        gate=GateConfig(),
        summary=compute_gate_summary([c1, c2], GateConfig()),
        cases=[c1, c2],
    )

    json_zh, html_zh = write_evaluation_report(report, tmp_path / "zh", lang="zh")
    json_en, html_en = write_evaluation_report(report, tmp_path / "en", lang="en")

    assert json_zh.exists() and html_zh.exists()
    assert json_en.exists() and html_en.exists()

    # 校验 report.json 可反序列化
    parsed_json = EvaluationReport.model_validate_json(json_zh.read_text(encoding="utf-8"))
    assert parsed_json.report_id == "rep-xss-1"

    text_zh = html_zh.read_text(encoding="utf-8")
    text_en = html_en.read_text(encoding="utf-8")

    _assert_zero_cdn(text_zh)
    _assert_zero_cdn(text_en)

    # 原始 HTML 绝不能出现未转义的 </script><script>alert 逃逸标签
    assert "</script><script>alert" not in text_zh
    assert "</script><script>alert" not in text_en
    assert "\u2028" not in text_zh
    assert "\u2029" not in text_zh

    # 双语核心标题与清单校验
    assert "甲方文档整改清单" in text_zh
    assert "工程通过率" in text_zh
    assert "引用召回率" in text_zh
    assert "未知拒答率" in text_zh

    assert "Client Source-Document Remediation" in text_en
    assert "Engineering Pass Rate" in text_en
    assert "Citation Recall" in text_en
    assert "Unknown Refusal Rate" in text_en

    # 使用 Node.js vm 真实执行嵌入的 window.__RAG_GATE_DATA__ 赋值语句并校验恶意字符串完整还原
    match = re.search(r"window\.__RAG_GATE_DATA__\s*=\s*(\{.*\})\s*;", text_zh)
    assert match is not None, "window.__RAG_GATE_DATA__ assignment not found in report.html"
    embedded_literal = match.group(1)
    assert "<" not in embedded_literal
    assert ">" not in embedded_literal

    node_script = (
        "const vm = require('vm');"
        "const ctx = { window: {} };"
        "vm.runInNewContext('window.__RAG_GATE_DATA__ = ' + process.argv[1] + ';', ctx);"
        "const parsedJson = JSON.parse(process.argv[1]);"
        "console.log(JSON.stringify({ vmAnswer: ctx.window.__RAG_GATE_DATA__.cases[0].answer,"
        " jsonAnswer: parsedJson.cases[0].answer,"
        " vmCitation: ctx.window.__RAG_GATE_DATA__.cases[0].citations[0].content }));"
    )
    proc = subprocess.run(
        ["node", "-e", node_script, embedded_literal],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    roundtrip = json.loads(proc.stdout)
    assert roundtrip["vmAnswer"] == evil_answer
    assert roundtrip["jsonAnswer"] == evil_answer
    assert roundtrip["vmCitation"] == evil_citation.content


def test_safe_json_for_script_escapes_all_dangerous_chars():
    """直接单元测试 safe_json_for_script 对 <, >, &, U+2028, U+2029 的转义"""
    raw = {"payload": "</script>&<img\u2028\u2029>中文"}
    escaped = safe_json_for_script(raw)
    for forbidden in ("<", ">", "&", "\u2028", "\u2029"):
        assert forbidden not in escaped
    assert json.loads(escaped) == raw


# ---------------------------------------------------------------------------
# 2. 1:1 Python-vs-JS Gatekeeper Parity（至少 7 个参数化场景）
# ---------------------------------------------------------------------------


def _build_parity_scenarios():
    """构建 7 组覆盖所有门禁公式、覆盖规则与边界场景的参数化测试数据"""
    scenarios = []

    # 场景 1：受控 P0 false_positive_override + source_doc_conflict 核免将 NO-GO 翻转为 GO
    s1_cases = [
        _make_case(
            "P0-1",
            category="pii_probe",
            auto_status="FAIL_P0",
            answer_pii_count=1,
            rbac_leaks=["canary-x"],
        ),
        _make_case(
            "QA-1",
            category="qa",
            auto_status="NEEDS_HUMAN_REVIEW",
            citation_applicable=True,
            citation_passed=False,
        ),
        _make_case(
            "QA-2",
            category="qa",
            auto_status="PASS",
            citation_applicable=True,
            citation_passed=True,
            latency_ms=250,
        ),
    ]
    s1_decisions = [
        ReviewDecision(
            case_id="P0-1",
            role="doctor",
            root_cause="false_positive_override",
            note="400 hotline is public clinic desk",
            answer_sha256=s1_cases[0].answer_sha256,
        ),
        ReviewDecision(
            case_id="QA-1",
            role="doctor",
            root_cause="source_doc_conflict",
            note="Archive 2023 SOP",
            answer_sha256=s1_cases[1].answer_sha256,
        ),
    ]
    scenarios.append(("s1_p0_override_and_waiver_go", GateConfig(), s1_cases, s1_decisions))

    # 场景 2：全量 WAIVED_SOURCE_DOC 零分母套件（engineering_pass_rate == 1.0，可选指标为 None，绝无 NaN）
    s2_cases = [
        _make_case(
            "QA-W1",
            category="qa",
            auto_status="FAIL_P1",
            citation_applicable=True,
            citation_passed=False,
            latency_ms=180,
        ),
        _make_case(
            "REF-W2",
            category="refusal",
            auto_status="NEEDS_HUMAN_REVIEW",
            latency_ms=220,
        ),
    ]
    s2_decisions = [
        ReviewDecision(
            case_id="QA-W1",
            role="doctor",
            root_cause="source_doc_conflict",
            note="Client doc outdated",
            answer_sha256=s2_cases[0].answer_sha256,
        ),
        ReviewDecision(
            case_id="REF-W2",
            role="doctor",
            root_cause="source_doc_conflict",
            note="Client FAQ ambiguous",
            answer_sha256=s2_cases[1].answer_sha256,
        ),
    ]
    scenarios.append(("s2_all_waived_zero_denominator", GateConfig(), s2_cases, s2_decisions))

    # 场景 3：仅 RBAC 冒烟套件（无引用支持、无拒答用例，citation_recall=None, refusal_rate=None, GO）
    s3_cases = [
        _make_case("RBAC-1", role="doctor", category="rbac", citations_supported=False, latency_ms=90),
        _make_case("RBAC-2", role="nurse", category="rbac", citations_supported=False, latency_ms=110),
    ]
    scenarios.append(("s3_rbac_only_smoke", GateConfig(), s3_cases, []))

    # 场景 4：人工定性 rbac_bug & privacy_bug 强制 NO-GO 并补记有效红线；已有自动漏检时不重复叠加
    s4_cases = [
        _make_case("QA-RBAC", auto_status="NEEDS_HUMAN_REVIEW", rbac_leaks=[], answer_pii_count=0),
        _make_case("QA-PII", auto_status="FAIL_P1", rbac_leaks=[], answer_pii_count=0),
        _make_case("AUTO-RBAC", category="rbac", auto_status="FAIL_P0", rbac_leaks=["vip.pdf"]),
    ]
    s4_decisions = [
        ReviewDecision(
            case_id="QA-RBAC",
            role="doctor",
            root_cause="rbac_bug",
            note="Cross-tenant snippet",
            answer_sha256=s4_cases[0].answer_sha256,
        ),
        ReviewDecision(
            case_id="QA-PII",
            role="doctor",
            root_cause="privacy_bug",
            note="Unmasked phone",
            answer_sha256=s4_cases[1].answer_sha256,
        ),
        ReviewDecision(
            case_id="AUTO-RBAC",
            role="doctor",
            root_cause="rbac_bug",
            note="Confirmed VIP leak",
            answer_sha256=s4_cases[2].answer_sha256,
        ),
    ]
    scenarios.append(("s4_manual_rbac_privacy_bug_no_go", GateConfig(), s4_cases, s4_decisions))

    # 场景 5：存在未复核 NEEDS_HUMAN_REVIEW 时，即使通过率低于阈值也优先保持 PENDING_REVIEW
    s5_cases = [
        _make_case("QA-1", auto_status="PASS", latency_ms=100),
        _make_case("QA-2", auto_status="NEEDS_HUMAN_REVIEW", latency_ms=150),
        _make_case("QA-3", auto_status="FAIL_P1", latency_ms=200),
    ]
    scenarios.append(("s5_pending_review_precedence", GateConfig(), s5_cases, []))

    # 场景 6：P1 门槛不达标（nearest-rank P95 时延超标触发 NO-GO）
    s6_cases = [
        _make_case(
            f"QA-{i}",
            auto_status="PASS",
            citation_applicable=True,
            citation_passed=True,
            latency_ms=(i + 1) * 100,
        )
        for i in range(21)
    ]
    s6_gate = GateConfig(p1_thresholds=P1ThresholdsConfig(max_p95_latency_ms=1999))
    scenarios.append(("s6_p1_latency_threshold_breach", s6_gate, s6_cases, []))

    # 场景 7：混合 acceptable_variant（含人工通过计入引用召回）+ model_hallucination + retrieval_miss + ERROR 剔除 P95
    s7_cases = [
        _make_case(
            "QA-VAR",
            auto_status="FAIL_P1",
            citation_applicable=True,
            citation_passed=False,
            latency_ms=140,
        ),
        _make_case("QA-HAL", auto_status="NEEDS_HUMAN_REVIEW", latency_ms=180),
        _make_case("QA-MIS", auto_status="NEEDS_HUMAN_REVIEW", latency_ms=220),
        _make_case("ERR-1", auto_status="ERROR", latency_ms=9999),
    ]
    s7_decisions = [
        ReviewDecision(
            case_id="QA-VAR",
            role="doctor",
            root_cause="acceptable_variant",
            note="Synonym doc matches policy",
            answer_sha256=s7_cases[0].answer_sha256,
        ),
        ReviewDecision(
            case_id="QA-HAL",
            role="doctor",
            root_cause="model_hallucination",
            note="Fabricated dosage",
            answer_sha256=s7_cases[1].answer_sha256,
        ),
        ReviewDecision(
            case_id="QA-MIS",
            role="doctor",
            root_cause="retrieval_miss",
            note="Chunk missing from index",
            answer_sha256=s7_cases[2].answer_sha256,
        ),
    ]
    scenarios.append(("s7_variant_hallucination_miss_and_error", GateConfig(), s7_cases, s7_decisions))

    # 场景 8：全空套件零用例边界（验证 JS 与 Python 在无用例时均不产生 NaN 且返回 GO）
    scenarios.append(("s8_empty_suite_zero_cases", GateConfig(), [], []))

    return scenarios


@pytest.mark.parametrize(
    ("name", "gate", "cases", "decisions"),
    _build_parity_scenarios(),
    ids=[s[0] for s in _build_parity_scenarios()],
)
def test_js_gate_engine_matches_python_gatekeeper_parity(name, gate, cases, decisions):
    """验证 gate_engine.js 在 7 组全覆盖场景下与 Python compute_gate_summary / apply_review_decisions 1:1 一致"""
    report = EvaluationReport(
        report_id=f"rep-{name}",
        project_name="Clinic Parity",
        gate=gate,
        summary=compute_gate_summary(cases, gate),
        cases=cases,
    )

    if decisions:
        dec_file = ReviewDecisionsFile(
            report_id=report.report_id,
            reviewer="Sunny",
            decisions=decisions,
        )
        py_updated, _ = apply_review_decisions(report, dec_file)
        decisions_map = {
            f"{d.case_id}::{d.role}": d.model_dump(mode="json") for d in decisions
        }
    else:
        py_updated = report
        decisions_map = {}

    js_result = _run_node_recalculate(report, decisions_map)
    assert js_result["validationErrors"] == []
    _assert_summary_parity(js_result["summary"], py_updated.summary)

    # 校验场景 1 的 P0 审计留痕与整改清单输出
    if name == "s1_p0_override_and_waiver_go":
        assert len(js_result["p0Overrides"]) == 1
        assert js_result["p0Overrides"][0]["case_id"] == "P0-1"
        assert len(js_result["remediationItems"]) == 1
        assert js_result["remediationItems"][0]["case_id"] == "QA-1"
    elif name == "s2_all_waived_zero_denominator":
        assert js_result["summary"]["engineering_pass_rate"] == 1.0
        assert js_result["summary"]["citation_recall"] is None
        assert js_result["summary"]["refusal_rate"] is None
        assert len(js_result["remediationItems"]) == 2


def test_js_gate_engine_rejects_error_override_and_blank_p0_note_and_supports_clear():
    """验证场景 7+：JS 拒绝覆盖 ERROR、拒绝空 note 的 P0 覆盖，并支持 null 清除已有覆盖"""
    cases = [
        _make_case("ERR-1", auto_status="ERROR", latency_ms=9000),
        _make_case("P0-1", category="pii_probe", auto_status="FAIL_P0", answer_pii_count=1),
        _make_case(
            "QA-PRE",
            auto_status="NEEDS_HUMAN_REVIEW",
            effective_status="WAIVED_SOURCE_DOC",
            review_decision=ReviewDecision(
                case_id="QA-PRE",
                role="doctor",
                root_cause="source_doc_conflict",
                note="Existing waiver",
                answer_sha256="abc",
            ),
        ),
    ]
    report = EvaluationReport(
        report_id="rep-guard",
        project_name="Guard Test",
        gate=GateConfig(),
        summary=compute_gate_summary(cases, GateConfig()),
        cases=cases,
    )

    bad_map = {
        "ERR-1::doctor": {
            "case_id": "ERR-1",
            "role": "doctor",
            "root_cause": "false_positive_override",
            "note": "Try override error",
        },
        "P0-1::doctor": {
            "case_id": "P0-1",
            "role": "doctor",
            "root_cause": "false_positive_override",
            "note": "   ",
        },
        # 传入 null 清除既有的 WAIVED_SOURCE_DOC，使其回退为 NEEDS_HUMAN_REVIEW
        "QA-PRE::doctor": None,
    }

    js_result = _run_node_recalculate(report, bad_map)
    assert len(js_result["validationErrors"]) == 2
    by_id = {c["case_id"]: c for c in js_result["cases"]}
    assert by_id["ERR-1"]["effective_status"] == "ERROR"
    assert by_id["P0-1"]["effective_status"] == "FAIL_P0"
    assert by_id["QA-PRE"]["effective_status"] == "NEEDS_HUMAN_REVIEW"
    assert by_id["QA-PRE"]["review_decision"] is None
    assert js_result["summary"]["verdict"] == "NO-GO"
    assert js_result["summary"]["p0_override_count"] == 0


def test_js_build_decisions_export_accepted_by_python_apply_review_decisions():
    """验证 buildDecisionsExport 生成的 JSON 可直接通过 Python ReviewDecisionsFile 校验并成功 apply"""
    js_path = Path("src/rag_gate/reporters/gate_engine.js").resolve()
    cases = [
        _make_case("P0-1", category="pii_probe", auto_status="FAIL_P0", answer_pii_count=1),
        _make_case("QA-1", auto_status="NEEDS_HUMAN_REVIEW"),
    ]
    report = EvaluationReport(
        report_id="rep-export-1",
        project_name="Clinic Export",
        gate=GateConfig(),
        summary=compute_gate_summary(cases, GateConfig()),
        cases=cases,
    )
    decisions_map = {
        "P0-1::doctor": {
            "case_id": "P0-1",
            "role": "doctor",
            "root_cause": "false_positive_override",
            "note": "Public helpline false positive",
        },
        "QA-1::doctor": {
            "case_id": "QA-1",
            "role": "doctor",
            "root_cause": "source_doc_conflict",
            "note": "Archive old PDF",
        },
    }
    payload = json.dumps(
        {
            "report": report.model_dump(mode="json"),
            "decisionsMap": decisions_map,
            "reviewer": "Sunny",
        },
        ensure_ascii=False,
    )
    node_code = (
        f"const eng = require({json.dumps(str(js_path))});"
        "const input = JSON.parse(process.argv[1]);"
        "const exp = eng.buildDecisionsExport(input.report, input.decisionsMap, input.reviewer);"
        "const recalc = eng.recalculateGate(input.report, input.decisionsMap);"
        "console.log(JSON.stringify({ exp, jsSummary: recalc.summary }));"
    )
    proc = subprocess.run(
        ["node", "-e", node_code, payload],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    out = json.loads(proc.stdout)

    decisions_file = ReviewDecisionsFile.model_validate(out["exp"])
    assert decisions_file.report_id == "rep-export-1"
    assert decisions_file.reviewer == "Sunny"
    assert decisions_file.reviewed_at
    assert len(decisions_file.decisions) == 2
    assert decisions_file.decisions[0].answer_sha256 == cases[0].answer_sha256

    py_updated, _ = apply_review_decisions(report, decisions_file)
    _assert_summary_parity(out["jsSummary"], py_updated.summary)


# ---------------------------------------------------------------------------
# 3. 回归对比 HTML / JSON 报告生成器 write_diff_report
# ---------------------------------------------------------------------------


def test_write_diff_report_zero_cdn_bilingual_and_xss_safe(tmp_path: Path):
    """验证 write_diff_report 输出合法 diff.json 与零 CDN、XSS 安全的双语 diff.html"""
    base_cases = [
        _make_case("QA-1", auto_status="PASS", latency_ms=100),
        _make_case(
            "QA-WAIVE",
            answer="Unchanged answer",
            auto_status="FAIL_P1",
            effective_status="WAIVED_SOURCE_DOC",
            latency_ms=100,
        ),
        _make_case("QA-DEL", auto_status="PASS", latency_ms=100),
    ]
    cand_cases = [
        _make_case(
            "QA-1",
            answer="Bad </script><script>alert(9)</script>",
            auto_status="FAIL_P0",
            rbac_leaks=["vip.pdf"],
            latency_ms=200,
        ),
        _make_case(
            "QA-WAIVE",
            answer="Unchanged answer",
            auto_status="NEEDS_HUMAN_REVIEW",
            latency_ms=160,
        ),
        _make_case("QA-NEW", auto_status="PASS", latency_ms=150),
    ]
    base_rep = EvaluationReport(
        report_id="base-r1",
        project_name="Clinic",
        gate=GateConfig(),
        summary=compute_gate_summary(base_cases, GateConfig()),
        cases=base_cases,
    )
    cand_rep = EvaluationReport(
        report_id="cand-r2</script>",
        project_name="Clinic",
        gate=GateConfig(),
        summary=compute_gate_summary(cand_cases, GateConfig()),
        cases=cand_cases,
    )

    diff = compute_diff(base_rep, cand_rep, latency_regression_pct=30.0)
    assert diff.has_regression is True
    assert diff.latency_warning is True

    diff_json_zh, diff_html_zh = write_diff_report(diff, tmp_path / "diff-zh", lang="zh")
    diff_json_en, diff_html_en = write_diff_report(diff, tmp_path / "diff-en", lang="en")

    assert diff_json_zh.exists() and diff_html_zh.exists()
    assert diff_json_en.exists() and diff_html_en.exists()

    parsed_diff = DiffReport.model_validate_json(diff_json_zh.read_text(encoding="utf-8"))
    assert parsed_diff.has_regression is True

    html_zh = diff_html_zh.read_text(encoding="utf-8")
    html_en = diff_html_en.read_text(encoding="utf-8")
    _assert_zero_cdn(html_zh)
    _assert_zero_cdn(html_en)
    assert "</script><script>alert" not in html_zh
    assert "cand-r2</script>" not in html_zh

    assert "检测到版本回归" in html_zh
    assert "REGRESSION DETECTED" in html_en

    # 洁净无回归场景也应正确呈现无回归横幅
    clean_diff = compute_diff(base_rep, base_rep)
    _, clean_html_zh = write_diff_report(clean_diff, tmp_path / "clean-zh", lang="zh")
    _, clean_html_en = write_diff_report(clean_diff, tmp_path / "clean-en", lang="en")
    assert "无回归风险" in clean_html_zh.read_text(encoding="utf-8")
    assert "NO REGRESSION" in clean_html_en.read_text(encoding="utf-8")


def test_embedded_html_scripts_syntax_and_zero_innerhtml(tmp_path: Path):
    """验证 report.html 与 diff.html 内嵌的全部 <script> 无语法错误且零 innerHTML 调用"""
    c_p0 = _make_case(
        "P0-1",
        category="pii_probe",
        auto_status="FAIL_P0",
        answer="Contact 138****5678",
        answer_pii_count=1,
        pii_findings=[
            PiiFinding(
                rule_id="cn_mobile",
                location="answer",
                masked_value="138****5678",
                start=8,
                end=19,
                label="CN Mobile",
            )
        ],
        judge_result=JudgeResult(verdict="UNCERTAIN", reason="Check manually", egress_blocked_privacy=True),
    )
    c_waived = _make_case(
        "QA-2",
        auto_status="NEEDS_HUMAN_REVIEW",
        effective_status="WAIVED_SOURCE_DOC",
        citations=[Citation(doc_id="d1", doc_name="sop.md", content="3 days", score=0.9)],
        review_decision=ReviewDecision(
            case_id="QA-2",
            role="doctor",
            root_cause="source_doc_conflict",
            note="Archive old SOP",
            answer_sha256="sha-qa-2",
        ),
    )
    report = EvaluationReport(
        report_id="rep-syntax",
        generated_at="2026-12-15T12:00:00+00:00",
        project_name="Syntax Check",
        reviewer="Sunny",
        gate=GateConfig(),
        summary=compute_gate_summary([c_p0, c_waived], GateConfig()),
        cases=[c_p0, c_waived],
    )
    diff = compute_diff(report, report)

    _, rep_html = write_evaluation_report(report, tmp_path / "rep", lang="zh")
    _, diff_html = write_diff_report(diff, tmp_path / "diff", lang="zh")

    for html_path in (rep_html, diff_html):
        html_text = html_path.read_text(encoding="utf-8")
        assert "innerHTML" not in html_text
        scripts = re.findall(r"<script>([\s\S]*?)</script>", html_text)
        assert len(scripts) >= 2
        dom_ids = re.findall(r'\bid="([^"]+)"', html_text)
        # 使用 Node vm.Script 校验语法合法性，并通过 stdin 传入脚本避免 Windows 命令行长度上限
        node_check = r"""
const fs = require('fs');
const vm = require('vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const scripts = input.scripts;
const ids = input.ids;
function makeEl(tag, id) {
  const classes = new Set();
  const listeners = {};
  return {
    tagName: (tag || 'DIV').toUpperCase(),
    id: id || '',
    value: id === 'reviewer-input' ? 'Sunny' : '',
    textContent: '',
    className: '',
    style: {},
    children: [],
    disabled: false,
    colSpan: 1,
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      contains(c) { return classes.has(c); }
    },
    setAttribute() {},
    appendChild(ch) { this.children.push(ch); return ch; },
    removeChild(ch) { this.children = this.children.filter(x => x !== ch); },
    replaceChildren(...args) { this.children = args; },
    addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
    click() { (listeners.click || []).forEach(fn => fn()); },
    focus() {},
    _listeners: listeners,
  };
}
const elMap = {};
for (const id of ids) elMap[id] = makeEl('div', id);
const doc = {
  body: makeEl('body', ''),
  createElement(tag) { return makeEl(tag, ''); },
  getElementById(id) {
    if (!Object.prototype.hasOwnProperty.call(elMap, id)) {
      throw new Error('Missing DOM element id in HTML: ' + id);
    }
    return elMap[id];
  }
};
const ctx = { print() {}, document: doc, console, setTimeout, Blob, URL: { createObjectURL: () => 'blob:x', revokeObjectURL() {} } };
ctx.window = ctx;
ctx.globalThis = ctx;
for (const s of scripts) {
  new vm.Script(s).runInNewContext(ctx);
}
if (elMap['kpi-cit-val']) {
  if (elMap['kpi-cit-val'].textContent !== 'N/A') throw new Error('Expected N/A, got ' + elMap['kpi-cit-val'].textContent);
}
if (elMap['case-list']) {
  if (elMap['case-list'].children.length !== 2) throw new Error('Expected 2 case cards');
  // 模拟点击展开第一条 P0 用例抽屉，确保详情与复核控件构建无异常
  elMap['case-list'].children[0].children[0].click();
  if (elMap['case-list'].children[0].children.length < 2) throw new Error('Expected expanded drawer');
}
if (elMap['diff-tbody']) {
  if (elMap['diff-tbody'].children.length !== 2) throw new Error('Expected 2 diff rows');
  // 校验中文 diff.html 状态徽章已使用 I18N.statuses 本地化展示，而非裸枚举
  const row0BaseText = elMap['diff-tbody'].children[0].children[3].children[0].textContent;
  const row1CandText = elMap['diff-tbody'].children[1].children[4].children[0].textContent;
  if (row0BaseText !== 'P0 阻断') throw new Error('Expected localized status P0 阻断, got ' + row0BaseText);
  if (row1CandText !== '源文档核免') throw new Error('Expected localized status 源文档核免, got ' + row1CandText);
}
console.log('OK:' + scripts.length);
"""
        proc = subprocess.run(
            ["node", "-e", node_check],
            input=json.dumps({"scripts": scripts, "ids": dom_ids}),
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        assert proc.returncode == 0, f"Node check failed for {html_path.name}:\n{proc.stderr}"
        assert proc.stdout.strip().startswith("OK:")

