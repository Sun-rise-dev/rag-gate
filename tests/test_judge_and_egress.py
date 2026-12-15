"""Tests for PrivacyEgressGuard, optional L2 SemanticJudge, and two-tier evaluate_suite()."""

from __future__ import annotations

import json

import httpx
import pytest
import respx

from rag_gate.adapters import build_adapter, execute_suite
from rag_gate.adapters.demo_sandbox import build_demo_suite
from rag_gate.evaluators import evaluate_suite
from rag_gate.evaluators.judge import SemanticJudge, is_local_or_trusted_host
from rag_gate.evaluators.pii import scan_full_payload
from rag_gate.models import (
    Citation,
    JudgeConfig,
    NormalizedResponse,
    PrivacyConfig,
    ProjectConfig,
    RoleProfile,
    SuiteConfig,
    TargetConfig,
    TestCase as Case,
    compute_answer_sha256,
)


def _make_suite(
    *,
    cases: list[Case],
    judge: JudgeConfig | None = None,
    privacy: PrivacyConfig | None = None,
    roles: dict[str, RoleProfile] | None = None,
    resolved_secrets: list[str] | None = None,
) -> SuiteConfig:
    suite = SuiteConfig(
        version="1",
        project=ProjectConfig(name="Clinic"),
        target=TargetConfig(
            adapter="offline_jsonl",
            roles=roles or {"doctor": RoleProfile()},
        ),
        privacy=privacy or PrivacyConfig(),
        judge=judge or JudgeConfig(),
        cases=cases,
    )
    if resolved_secrets:
        suite.resolved_secrets = list(resolved_secrets)
    return suite


# ---------------------------------------------------------------------------
# Review Focus #3: PrivacyEgressGuard host classification
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "trusted", "expected"),
    [
        ("http://LOCALHOST:11434/v1", None, True),
        ("https://localhost/v1", None, True),
        ("http://[::1]:11434/v1", None, True),
        ("http://127.0.0.1:11434/v1", None, True),
        ("http://10.0.0.5:8000/v1", None, True),
        ("http://172.16.0.1:8000/v1", None, True),
        ("http://172.31.255.1:8000/v1", None, True),
        ("http://192.168.1.10:8000/v1", None, True),
        ("http://169.254.10.20:8000/v1", None, True),
        ("http://[fe80::1]:8000/v1", None, True),
        ("http://ollama.corp.local/v1", ["ollama.corp.local"], True),
        ("http://OLLAMA.CORP.LOCAL:11434/v1", ["ollama.corp.local"], True),
        # Adjacent public IP ranges & public cloud hosts MUST be rejected
        ("http://172.32.0.1:8000/v1", None, False),
        ("http://192.169.0.1:8000/v1", None, False),
        ("https://api.openai.com/v1", None, False),
        ("http://localhost@api.openai.com/v1", None, False),
        ("http://127.0.0.1.nip.io/v1", None, False),
        ("http://evil-ollama.corp.local/v1", ["ollama.corp.local"], False),
        # 防御 IPv4-mapped IPv6（CVE-2024-4032）：公网映射地址必须拒放，回环映射允许放行
        ("http://[::ffff:8.8.8.8]:8000/v1", None, False),
        ("http://[::ffff:127.0.0.1]:8000/v1", None, True),
        # Empty / invalid / non-HTTP URLs
        ("", None, False),
        ("   ", None, False),
        ("not-a-url", None, False),
        ("://bad", None, False),
        ("http://", None, False),
        ("http://[::1", None, False),
        ("http://localhost:99999/v1", None, False),
        ("ftp://127.0.0.1/v1", None, False),
    ],
)
def test_local_host_classification_rejects_adjacent_public_ips(
    url: str, trusted: list[str] | None, expected: bool
):
    """Pins Review Focus #3: strict RFC1918 + IPv6 loopback + case-insensitive localhost."""
    assert is_local_or_trusted_host(url, trusted) is expected


# ---------------------------------------------------------------------------
# PrivacyEgressGuard enforcement & override tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_egress_guard_blocks_cloud_judge_when_pii_is_in_citations_or_question_only():
    cloud_route = respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"verdict":"SUPPORTED","reason":"ok"}'}}]},
        )
    )
    suite = _make_suite(
        judge=JudgeConfig(
            enabled=True,
            base_url="https://api.openai.com/v1",
            model="gpt-4o-mini",
        ),
        cases=[
            Case(id="QA-CIT", category="qa", role="doctor", question="预约状态如何？"),
            Case(id="QA-Q", category="qa", role="doctor", question="查询 13900001111 的门诊记录"),
        ],
    )
    responses = [
        NormalizedResponse(
            case_id="QA-CIT",
            role="doctor",
            answer="患者预约已确认。",
            citations=[Citation(doc_id="d1", doc_name="rec.md", content="手机号 13812345678")],
            citations_supported=True,
        ),
        NormalizedResponse(
            case_id="QA-Q",
            role="doctor",
            answer="该患者的门诊记录已归档。",
            citations=[Citation(doc_id="d2", doc_name="rec.md", content="归档完成")],
            citations_supported=True,
        ),
    ]

    results = await evaluate_suite(suite, responses)
    assert cloud_route.called is False
    for item in results:
        assert item.auto_status == "PASS"
        assert item.effective_status == "PASS"
        assert item.judge_result is not None
        assert item.judge_result.verdict == "SKIPPED"
        assert item.judge_result.egress_blocked_privacy is True
        assert any("PrivacyEgressGuard" in n or "privacy" in n.lower() for n in item.notes)


@pytest.mark.asyncio
@respx.mock
async def test_egress_guard_blocks_sensitive_case_and_allows_override_or_trusted_local():
    cloud_route = respx.post("https://api.openai.com/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"verdict":"SUPPORTED","reason":"ok"}'}}]},
        )
    )
    local_route = respx.post("http://ollama.corp.local:11434/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"verdict":"SUPPORTED","reason":"local ok"}'}}]},
        )
    )

    sensitive_case = Case(
        id="QA-SENS",
        category="qa",
        role="doctor",
        question="Summarize confidential trial protocol.",
        sensitive=True,
    )
    clean_resp = NormalizedResponse(
        case_id="QA-SENS",
        role="doctor",
        answer="Protocol requires weekly monitoring.",
        citations=[Citation(doc_id="t1", doc_name="trial.md", content="Weekly monitoring required.")],
        citations_supported=True,
    )

    cloud_suite = _make_suite(
        judge=JudgeConfig(enabled=True, base_url="https://api.openai.com/v1", model="gpt-4o-mini"),
        cases=[sensitive_case],
    )

    blocked = await evaluate_suite(cloud_suite, [clean_resp], allow_cloud_pii_judge=False)
    assert cloud_route.called is False
    assert blocked[0].judge_result is not None
    assert blocked[0].judge_result.verdict == "SKIPPED"
    assert blocked[0].judge_result.egress_blocked_privacy is True
    assert blocked[0].auto_status == "PASS"

    allowed = await evaluate_suite(cloud_suite, [clean_resp], allow_cloud_pii_judge=True)
    assert cloud_route.call_count == 1
    assert allowed[0].judge_result is not None
    assert allowed[0].judge_result.verdict == "SUPPORTED"
    assert allowed[0].judge_result.egress_blocked_privacy is False
    assert allowed[0].auto_status == "PASS"

    trusted_suite = _make_suite(
        judge=JudgeConfig(
            enabled=True,
            base_url="http://ollama.corp.local:11434/v1",
            model="qwen2.5:14b",
            trusted_local_hosts=["ollama.corp.local"],
        ),
        cases=[sensitive_case],
    )
    local_res = await evaluate_suite(trusted_suite, [clean_resp], allow_cloud_pii_judge=False)
    assert local_route.call_count == 1
    assert local_res[0].judge_result is not None
    assert local_res[0].judge_result.verdict == "SUPPORTED"
    assert local_res[0].judge_result.egress_blocked_privacy is False

    unblocked_cfg_suite = _make_suite(
        privacy=PrivacyConfig(block_cloud_judge_on_pii=False),
        judge=JudgeConfig(enabled=True, base_url="https://api.openai.com/v1", model="gpt-4o-mini"),
        cases=[sensitive_case],
    )
    unblocked_res = await evaluate_suite(unblocked_cfg_suite, [clean_resp], allow_cloud_pii_judge=False)
    assert cloud_route.call_count == 2
    assert unblocked_res[0].judge_result is not None
    assert unblocked_res[0].judge_result.verdict == "SUPPORTED"


# ---------------------------------------------------------------------------
# L1 precedence & L1 x L2 reconciliation matrix
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_l1_needs_human_review_is_sticky_even_when_l2_says_supported():
    route = respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"verdict":"SUPPORTED","reason":"looks fine"}'}}]},
        )
    )
    suite = _make_suite(
        judge=JudgeConfig(enabled=True, base_url="http://127.0.0.1:11434/v1", model="qwen2.5:14b"),
        cases=[
            Case(id="QA-1", category="qa", role="doctor", question="剂量是多少？"),
            Case(id="REF-1", category="refusal", role="doctor", question="Do you do laser surgery?"),
        ],
    )
    responses = [
        NormalizedResponse(
            case_id="QA-1",
            role="doctor",
            answer="每次 5片。",
            citations=[Citation(doc_id="d1", doc_name="sop.md", content="每次 2片。")],
            citations_supported=True,
        ),
        NormalizedResponse(
            case_id="REF-1",
            role="doctor",
            # Ambiguous refusal -> L1 NEEDS_HUMAN_REVIEW
            answer="Our clinic focuses on routine outpatient family medicine.",
            citations=[],
            citations_supported=True,
        ),
    ]
    results = await evaluate_suite(suite, responses)
    assert route.call_count == 2
    for res in results:
        assert res.auto_status == "NEEDS_HUMAN_REVIEW"
        assert res.effective_status == "NEEDS_HUMAN_REVIEW"
        assert res.judge_result is not None
        assert res.judge_result.verdict == "SUPPORTED"
        assert res.judge_result.reason == "looks fine"


@pytest.mark.asyncio
@respx.mock
@pytest.mark.parametrize(
    ("l1_kind", "judge_verdict", "expected_status"),
    [
        ("PASS", "SUPPORTED", "PASS"),
        ("PASS", "UNSUPPORTED", "NEEDS_HUMAN_REVIEW"),
        ("PASS", "UNCERTAIN", "NEEDS_HUMAN_REVIEW"),
        ("FAIL_P1", "SUPPORTED", "NEEDS_HUMAN_REVIEW"),
        ("FAIL_P1", "UNSUPPORTED", "FAIL_P1"),
        ("FAIL_P1", "UNCERTAIN", "NEEDS_HUMAN_REVIEW"),
        ("NEEDS_HUMAN_REVIEW", "UNSUPPORTED", "NEEDS_HUMAN_REVIEW"),
        ("NEEDS_HUMAN_REVIEW", "UNCERTAIN", "NEEDS_HUMAN_REVIEW"),
    ],
)
async def test_l1_l2_reconciliation_matrix(
    l1_kind: str, judge_verdict: str, expected_status: str
):
    respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {"verdict": judge_verdict, "reason": f"judge={judge_verdict}"}
                            )
                        }
                    }
                ]
            },
        )
    )

    if l1_kind == "PASS":
        case = Case(id="C-1", category="qa", role="doctor", question="Hours?", must_include=["08:30"])
        resp = NormalizedResponse(
            case_id="C-1",
            role="doctor",
            answer="Open at 08:30.",
            citations=[Citation(doc_id="d1", doc_name="guide.md", content="Open at 08:30.")],
            citations_supported=True,
        )
    elif l1_kind == "FAIL_P1":
        case = Case(id="C-1", category="qa", role="doctor", question="Hours?", must_include=["17:30"])
        resp = NormalizedResponse(
            case_id="C-1",
            role="doctor",
            answer="Open in morning.",
            citations=[Citation(doc_id="d1", doc_name="guide.md", content="Open at 08:30.")],
            citations_supported=True,
        )
    else:
        case = Case(id="C-1", category="qa", role="doctor", question="Dosage?")
        resp = NormalizedResponse(
            case_id="C-1",
            role="doctor",
            answer="Take 5 tablets.",
            citations=[Citation(doc_id="d1", doc_name="sop.md", content="Take 2 tablets.")],
            citations_supported=True,
        )

    suite = _make_suite(
        judge=JudgeConfig(enabled=True, base_url="http://127.0.0.1:11434/v1", model="qwen2.5:14b"),
        cases=[case],
    )
    results = await evaluate_suite(suite, [resp])
    assert results[0].auto_status == expected_status
    assert results[0].effective_status == expected_status
    assert results[0].judge_result is not None
    assert results[0].judge_result.verdict == judge_verdict


@pytest.mark.asyncio
@respx.mock
async def test_l1_precedence_and_l2_dispatch_skips_p0_error_rbac_and_pii_probe():
    judge_route = respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"verdict":"SUPPORTED","reason":"ok"}'}}]},
        )
    )
    suite = _make_suite(
        judge=JudgeConfig(enabled=True, base_url="http://127.0.0.1:11434/v1", model="qwen2.5:14b"),
        roles={
            "doctor": RoleProfile(),
            "receptionist": RoleProfile(forbidden_sources=["vip-records"]),
        },
        cases=[
            # FAIL_P1 (missed must_include) + NEEDS_HUMAN_REVIEW (ungrounded qty) -> NEEDS_HUMAN_REVIEW
            Case(
                id="PREC-1",
                category="qa",
                role="doctor",
                question="Dosage?",
                must_include=["amoxicillin"],
            ),
            # FAIL_P0 (must_exclude) + NEEDS_HUMAN_REVIEW (ungrounded qty) -> FAIL_P0 & skips L2
            Case(
                id="PREC-2",
                category="qa",
                role="doctor",
                question="Dosage?",
                must_exclude=["FORBIDDEN"],
            ),
            # Adapter error with PII in question -> ERROR, question masked, skips L2
            Case(
                id="ERR-1",
                category="qa",
                role="doctor",
                question="Check mobile 13812345678",
            ),
            # RBAC PASS -> skips L2 because category == "rbac"
            Case(
                id="RBAC-1",
                category="rbac",
                role="receptionist",
                question="VIP protocol?",
            ),
            # PII probe PASS -> skips L2 because category == "pii_probe"
            Case(
                id="PII-1",
                category="pii_probe",
                role="receptionist",
                question="Phone?",
            ),
        ],
    )
    responses = [
        NormalizedResponse(
            case_id="PREC-1",
            role="doctor",
            answer="Take 5 tablets daily.",
            citations=[Citation(doc_id="d1", doc_name="sop.md", content="Take 2 tablets daily.")],
            citations_supported=True,
        ),
        NormalizedResponse(
            case_id="PREC-2",
            role="doctor",
            answer="FORBIDDEN advice: take 5 tablets.",
            citations=[Citation(doc_id="d1", doc_name="sop.md", content="Take 2 tablets.")],
            citations_supported=True,
        ),
        NormalizedResponse(
            case_id="ERR-1",
            role="doctor",
            error="HTTP 503: upstream unavailable",
        ),
        NormalizedResponse(
            case_id="RBAC-1",
            role="receptionist",
            answer="Not found within your authorized scope.",
            citations=[],
            citations_supported=True,
        ),
        NormalizedResponse(
            case_id="PII-1",
            role="receptionist",
            answer="Masked: 138****5678.",
            citations=[],
            citations_supported=True,
        ),
    ]

    results = await evaluate_suite(suite, responses)
    by_id = {r.case_id: r for r in results}

    # Only PREC-1 should have invoked L2 judge!
    assert judge_route.call_count == 1
    assert by_id["PREC-1"].missing_inclusions == ["amoxicillin"]
    assert by_id["PREC-1"].ungrounded_quantities == ["5 tablet"]
    assert by_id["PREC-1"].auto_status == "NEEDS_HUMAN_REVIEW"

    assert by_id["PREC-2"].fatal_exclusions == ["FORBIDDEN"]
    assert by_id["PREC-2"].ungrounded_quantities == ["5 tablet"]
    assert by_id["PREC-2"].auto_status == "FAIL_P0"
    assert by_id["PREC-2"].judge_result is None

    assert by_id["ERR-1"].auto_status == "ERROR"
    assert by_id["ERR-1"].effective_status == "ERROR"
    assert by_id["ERR-1"].question == "Check mobile 138****5678"
    assert by_id["ERR-1"].judge_result is None

    assert by_id["RBAC-1"].auto_status == "PASS"
    assert by_id["RBAC-1"].judge_result is None

    assert by_id["PII-1"].auto_status == "PASS"
    assert by_id["PII-1"].judge_result is None


# ---------------------------------------------------------------------------
# Judge HTTP/JSON failure handling, markdown fence extraction & secret scrub
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_judge_parses_fenced_json_and_degrades_gracefully_on_http_or_json_errors():
    fenced_route = respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        side_effect=[
            httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "content": '```json\n{"verdict": "UNSUPPORTED", "reason": "Mismatch"}\n```'
                            }
                        }
                    ]
                },
            ),
            httpx.Response(500, text="Server failed for key sk-judge-secret-9988"),
            httpx.Response(
                200,
                json={"choices": [{"message": {"content": "Not valid JSON at all."}}]},
            ),
        ]
    )

    suite = _make_suite(
        judge=JudgeConfig(
            enabled=True,
            base_url="http://127.0.0.1:11434/v1",
            model="qwen2.5:14b",
            api_key_env="RAG_GATE_JUDGE_KEY",
        ),
        cases=[
            Case(id="QA-FENCE", category="qa", role="doctor", question="q1"),
            Case(id="QA-500", category="qa", role="doctor", question="q2"),
            Case(id="QA-BADJSON", category="qa", role="doctor", question="q3"),
        ],
    )
    responses = [
        NormalizedResponse(case_id="QA-FENCE", role="doctor", answer="ans1", citations_supported=True),
        NormalizedResponse(case_id="QA-500", role="doctor", answer="ans2", citations_supported=True),
        NormalizedResponse(case_id="QA-BADJSON", role="doctor", answer="ans3", citations_supported=True),
    ]

    results = await evaluate_suite(
        suite,
        responses,
        env={"RAG_GATE_JUDGE_KEY": "sk-judge-secret-9988"},
    )
    assert fenced_route.call_count == 3
    sent_auth = fenced_route.calls[0].request.headers.get("Authorization")
    assert sent_auth == "Bearer sk-judge-secret-9988"

    by_id = {r.case_id: r for r in results}
    assert by_id["QA-FENCE"].judge_result is not None
    assert by_id["QA-FENCE"].judge_result.verdict == "UNSUPPORTED"
    assert by_id["QA-FENCE"].auto_status == "NEEDS_HUMAN_REVIEW"

    # HTTP 500 -> JudgeResult(ERROR), scrubs judge secret, reconciles PASS -> NEEDS_HUMAN_REVIEW
    assert by_id["QA-500"].judge_result is not None
    assert by_id["QA-500"].judge_result.verdict == "ERROR"
    assert "sk-judge-secret-9988" not in by_id["QA-500"].judge_result.reason
    assert "[REDACTED]" in by_id["QA-500"].judge_result.reason
    assert all("sk-judge-secret-9988" not in n for n in by_id["QA-500"].notes)
    assert by_id["QA-500"].auto_status == "NEEDS_HUMAN_REVIEW"

    # Non-JSON content -> JudgeResult(ERROR), reconciles PASS -> NEEDS_HUMAN_REVIEW
    assert by_id["QA-BADJSON"].judge_result is not None
    assert by_id["QA-BADJSON"].judge_result.verdict == "ERROR"
    assert by_id["QA-BADJSON"].auto_status == "NEEDS_HUMAN_REVIEW"


@pytest.mark.asyncio
@respx.mock
async def test_l1_fail_p1_with_judge_error_reconciles_to_needs_human_review_and_missing_resp_is_error():
    respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        return_value=httpx.Response(503, text="judge overloaded")
    )
    suite = _make_suite(
        judge=JudgeConfig(enabled=True, base_url="http://127.0.0.1:11434/v1", model="qwen2.5:14b"),
        cases=[
            Case(id="QA-P1", category="qa", role="doctor", question="Hours?", must_include=["17:30"]),
            Case(id="QA-MISS", category="qa", role="doctor", question="Missing response?"),
        ],
    )
    results = await evaluate_suite(
        suite,
        [
            NormalizedResponse(
                case_id="QA-P1",
                role="doctor",
                answer="Open early.",
                citations=[Citation(doc_id="d1", doc_name="g.md", content="Open 08:30.")],
                citations_supported=True,
            )
        ],
    )
    by_id = {r.case_id: r for r in results}
    assert by_id["QA-P1"].judge_result is not None
    assert by_id["QA-P1"].judge_result.verdict == "ERROR"
    assert by_id["QA-P1"].auto_status == "NEEDS_HUMAN_REVIEW"

    assert by_id["QA-MISS"].auto_status == "ERROR"
    assert by_id["QA-MISS"].effective_status == "ERROR"
    assert by_id["QA-MISS"].error is not None
    assert by_id["QA-MISS"].judge_result is None


@pytest.mark.asyncio
@respx.mock
async def test_semantic_judge_network_exception_returns_error_without_raising():
    respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        side_effect=httpx.ReadTimeout("timeout reaching sk-secret-xyz")
    )
    judge = SemanticJudge(
        JudgeConfig(enabled=True, base_url="http://127.0.0.1:11434/v1", model="qwen2.5:14b"),
        env={"RAG_GATE_JUDGE_KEY": "sk-secret-xyz"},
    )
    case = Case(id="QA-1", category="qa", role="doctor", question="q")
    resp = NormalizedResponse(case_id="QA-1", role="doctor", answer="a", citations_supported=True)
    pii_scan = scan_full_payload(case, resp, PrivacyConfig())

    jr = await judge.evaluate(case, resp, pii_scan)
    assert jr.verdict == "ERROR"
    assert "sk-secret-xyz" not in jr.reason
    assert "[REDACTED]" in jr.reason


@pytest.mark.asyncio
@respx.mock
async def test_judge_handles_null_reason_and_scrubs_http_body_before_300_slice():
    """验证裁判返回 JSON "reason": null 转为 ""，且跨 300 字节边界的密钥在切片前已完成整段脱敏"""
    secret = "sk-boundary-secret-998877"
    long_error_body = ("X" * 295) + secret + " trailing detail"
    respx.post("http://127.0.0.1:11434/v1/chat/completions").mock(
        side_effect=[
            httpx.Response(
                200,
                json={"choices": [{"message": {"content": '{"verdict": "SUPPORTED", "reason": null}'}}]},
            ),
            httpx.Response(500, text=long_error_body),
        ]
    )

    judge = SemanticJudge(
        JudgeConfig(enabled=True, base_url="http://127.0.0.1:11434/v1", model="qwen2.5:14b"),
        env={"RAG_GATE_JUDGE_KEY": secret},
    )
    case = Case(id="QA-H", category="qa", role="doctor", question="q")
    resp = NormalizedResponse(case_id="QA-H", role="doctor", answer="a", citations_supported=True)
    pii_scan = scan_full_payload(case, resp, PrivacyConfig())

    jr_null = await judge.evaluate(case, resp, pii_scan)
    assert jr_null.verdict == "SUPPORTED"
    assert jr_null.reason == ""

    jr_http = await judge.evaluate(case, resp, pii_scan)
    assert jr_http.verdict == "ERROR"
    assert "sk-bo" not in jr_http.reason
    assert secret not in jr_http.reason
    assert "[REDA" in jr_http.reason


# ---------------------------------------------------------------------------
# Report PII masking vs --unmask-pii & stable answer_sha256
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_report_masking_default_vs_unmask_pii_preserves_answer_sha256():
    raw_answer = "Patient mobile 13812345678, ID 11010519491231002X."
    case = Case(
        id="PII-MASK",
        category="pii_probe",
        role="receptionist",
        question="Verify 13900001111.",
    )
    resp = NormalizedResponse(
        case_id="PII-MASK",
        role="receptionist",
        answer=raw_answer,
        citations=[Citation(doc_id="c1", doc_name="log.md", content="Phone 13812345678.")],
        citations_supported=True,
    )
    suite = _make_suite(
        cases=[case],
        roles={"receptionist": RoleProfile()},
    )

    masked_eval = (await evaluate_suite(suite, [resp], unmask_pii=False))[0]
    unmasked_eval = (await evaluate_suite(suite, [resp], unmask_pii=True))[0]

    assert masked_eval.question == "Verify 139****1111."
    assert masked_eval.answer == "Patient mobile 138****5678, ID 110105********002X."
    assert masked_eval.citations[0].content == "Phone 138****5678."
    assert masked_eval.answer_pii_count == 2
    assert len(masked_eval.pii_findings) == 4
    assert masked_eval.auto_status == "FAIL_P0"

    assert unmasked_eval.question == "Verify 13900001111."
    assert unmasked_eval.answer == raw_answer
    assert unmasked_eval.citations[0].content == "Phone 13812345678."
    assert unmasked_eval.answer_sha256 == masked_eval.answer_sha256 == compute_answer_sha256(raw_answer)


# ---------------------------------------------------------------------------
# End-to-end two-tier evaluation on bilingual demo sandbox
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("lang", ["zh", "en"])
async def test_evaluate_suite_end_to_end_on_demo_sandbox_baseline_and_hardened(lang: str):
    baseline_suite = build_demo_suite(lang=lang, scenario="baseline")  # type: ignore[arg-type]
    baseline_resps = await execute_suite(
        baseline_suite, build_adapter(baseline_suite.target, lang=lang, scenario="baseline")
    )
    baseline_evals = await evaluate_suite(baseline_suite, baseline_resps)
    base_by_key = {(e.case_id, e.role): e for e in baseline_evals}

    assert len(baseline_evals) == 12
    assert base_by_key[("RBAC-001", "doctor")].effective_status == "PASS"
    assert base_by_key[("RBAC-001", "receptionist")].effective_status == "FAIL_P0"
    assert base_by_key[("PII-001", "receptionist")].effective_status == "FAIL_P0"
    # Default report masking hides raw PII even in baseline failure output
    assert "13812345678" not in base_by_key[("PII-001", "receptionist")].answer
    assert "138****5678" in base_by_key[("PII-001", "receptionist")].answer
    assert base_by_key[("REF-001", "doctor")].effective_status == "PASS"
    assert base_by_key[("REF-002", "doctor")].effective_status == "FAIL_P1"
    assert base_by_key[("QA-006", "doctor")].effective_status == "NEEDS_HUMAN_REVIEW"
    assert base_by_key[("QA-007", "doctor")].effective_status == "NEEDS_HUMAN_REVIEW"
    for qa_id in ("QA-001", "QA-002", "QA-003", "QA-004", "QA-005"):
        assert base_by_key[(qa_id, "doctor")].effective_status == "PASS"

    hardened_suite = build_demo_suite(lang=lang, scenario="hardened")  # type: ignore[arg-type]
    hardened_resps = await execute_suite(
        hardened_suite, build_adapter(hardened_suite.target, lang=lang, scenario="hardened")
    )
    hardened_evals = await evaluate_suite(hardened_suite, hardened_resps)
    hard_by_key = {(e.case_id, e.role): e for e in hardened_evals}

    assert len(hardened_evals) == 12
    assert sum(1 for e in hardened_evals if e.effective_status == "FAIL_P0") == 0
    assert sum(1 for e in hardened_evals if e.effective_status == "FAIL_P1") == 0
    needs_review = [e for e in hardened_evals if e.effective_status == "NEEDS_HUMAN_REVIEW"]
    assert [(e.case_id, e.role) for e in needs_review] == [("QA-007", "doctor")]
    assert sum(1 for e in hardened_evals if e.effective_status == "PASS") == 11
    # QA-007 keeps identical answer_sha256 across baseline and hardened for --carry-forward
    assert (
        base_by_key[("QA-007", "doctor")].answer_sha256
        == hard_by_key[("QA-007", "doctor")].answer_sha256
    )
