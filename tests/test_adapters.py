"""Tests for target adapters, retry/error handling, concurrent execution, and demo sandbox."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest
import respx

from rag_gate.adapters import build_adapter, execute_suite
from rag_gate.adapters.demo_sandbox import build_demo_suite
from rag_gate.models import (
    NormalizedResponse,
    ProjectConfig,
    RoleProfile,
    SuiteConfig,
    TargetConfig,
    TestCase as Case,
)


@pytest.mark.asyncio
@respx.mock
async def test_dify_adapter_merges_role_profile_headers_and_extracts_citations():
    route = respx.post("http://dify.local/v1/custom-chat").mock(
        return_value=httpx.Response(
            200,
            json={
                "answer": "Take 2 tablets twice daily.",
                "conversation_id": "conv-1",
                "metadata": {
                    "retriever_resources": [
                        {
                            "document_id": "doc-1",
                            "document_name": "dosage.pdf",
                            "content": "2 tablets twice daily",
                            "score": 0.91,
                        }
                    ]
                },
            },
        )
    )
    target = TargetConfig(
        adapter="dify",
        base_url="http://dify.local",
        roles={
            "doctor": RoleProfile(
                headers={"Authorization": "Bearer tok", "X-Role": "doctor"},
                body_overrides={"user": "doc-1", "inputs": {"dept": "vip"}},
                endpoint_override="/v1/custom-chat",
            )
        },
    )
    case = Case(
        id="QA-1",
        category="qa",
        role="doctor",
        question="Dosage?",
        custom_headers={"X-Trace": "trace-123", "X-Role": "doctor-override"},
    )
    adapter = build_adapter(target)
    resp = await adapter.invoke(case, target.roles["doctor"])

    assert route.called
    sent_req = route.calls[0].request
    assert sent_req.headers["Authorization"] == "Bearer tok"
    assert sent_req.headers["X-Trace"] == "trace-123"
    assert sent_req.headers["X-Role"] == "doctor-override"
    sent_body = json.loads(sent_req.content.decode("utf-8"))
    assert sent_body == {
        "query": "Dosage?",
        "response_mode": "blocking",
        "inputs": {"dept": "vip"},
        "user": "doc-1",
    }
    assert resp.answer == "Take 2 tablets twice daily."
    assert resp.citations_supported is True
    assert len(resp.citations) == 1
    assert resp.citations[0].doc_id == "doc-1"
    assert resp.citations[0].doc_name == "dosage.pdf"
    assert resp.citations[0].content == "2 tablets twice daily"
    assert resp.citations[0].score == pytest.approx(0.91)
    assert resp.http_status == 200
    assert resp.latency_ms is not None and resp.latency_ms >= 0
    assert resp.error is None


@pytest.mark.asyncio
@respx.mock
async def test_dify_adapter_supports_full_url_endpoint_override():
    route = respx.post("https://override.dify.local/alt/chat").mock(
        return_value=httpx.Response(200, json={"answer": "Override ok", "metadata": {}})
    )
    target = TargetConfig(
        adapter="dify",
        base_url="http://dify.local",
        roles={"doctor": RoleProfile(endpoint_override="https://override.dify.local/alt/chat")},
    )
    resp = await build_adapter(target).invoke(
        Case(id="QA-1", category="qa", role="doctor", question="q"),
        target.roles["doctor"],
    )
    assert route.called
    assert resp.answer == "Override ok"
    assert resp.citations_supported is True
    assert resp.error is None


@pytest.mark.asyncio
@respx.mock
async def test_dify_empty_citations_keeps_citations_supported_true():
    """Pins Review Focus #4: empty retrieval [] != unsupported citations."""
    respx.post("http://dify.local/v1/chat-messages").mock(
        return_value=httpx.Response(
            200, json={"answer": "No chunks", "metadata": {"retriever_resources": []}}
        )
    )
    target = TargetConfig(
        adapter="dify", base_url="http://dify.local", roles={"doctor": RoleProfile()}
    )
    resp = await build_adapter(target).invoke(
        Case(id="QA-1", category="qa", role="doctor", question="q"),
        target.roles["doctor"],
    )
    assert resp.citations_supported is True
    assert resp.citations == []
    assert resp.error is None


@pytest.mark.asyncio
@respx.mock
async def test_openai_compat_citation_less_and_with_citations_path():
    """Pins Review Focus #4: citation-less gateway sets citations_supported=False."""
    route = respx.post("http://llm.local/v1/chat/completions").mock(
        return_value=httpx.Response(200, json={"choices": [{"message": {"content": "Hello"}}]})
    )
    target = TargetConfig(
        adapter="openai_compat",
        base_url="http://llm.local",
        model="qwen2.5",
        roles={"user": RoleProfile(headers={"Authorization": "Bearer k"})},
    )
    resp = await build_adapter(target).invoke(
        Case(id="QA-1", category="qa", role="user", question="hi"),
        target.roles["user"],
    )
    assert route.called
    sent_body = json.loads(route.calls[0].request.content.decode("utf-8"))
    assert sent_body == {
        "model": "qwen2.5",
        "messages": [{"role": "user", "content": "hi"}],
    }
    assert resp.answer == "Hello"
    assert resp.citations_supported is False
    assert resp.citations == []
    assert resp.error is None

    # When citations_path is explicitly configured on openai_compat, citations_supported=True
    respx.post("http://llm.local/v1/chat/completions").mock(
        return_value=httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "Cited reply"}}],
                "citations": [{"id": "c1", "title": "guide.md", "text": "snippet", "score": 0.9}],
            },
        )
    )
    target_cited = TargetConfig(
        adapter="openai_compat",
        base_url="http://llm.local",
        model="qwen2.5",
        citations_path="$.citations",
        citation_fields={"doc_id": "id", "doc_name": "title", "content": "text", "score": "score"},
        roles={"user": RoleProfile()},
    )
    resp_cited = await build_adapter(target_cited).invoke(
        Case(id="QA-2", category="qa", role="user", question="hi"),
        RoleProfile(),
    )
    assert resp_cited.citations_supported is True
    assert resp_cited.citations[0].doc_name == "guide.md"


@pytest.mark.asyncio
@respx.mock
async def test_ragflow_adapter_role_chat_id_citations_and_nonzero_code():
    ok_route = respx.post("http://ragflow.local/api/v1/chats/chat-doc-99/completions").mock(
        return_value=httpx.Response(
            200,
            json={
                "code": 0,
                "data": {
                    "answer": "Fast for 12 hours.",
                    "reference": {
                        "chunks": [
                            {
                                "document_id": "rf-1",
                                "document_name": "lab-sop.pdf",
                                "content": "Fast for 12 hours before blood draw.",
                                "similarity": 0.88,
                            }
                        ]
                    },
                },
            },
        )
    )
    err_route = respx.post("http://ragflow.local/api/v1/chats/chat-default/completions").mock(
        return_value=httpx.Response(
            200, json={"code": 102, "message": "Chat session unavailable"}
        )
    )
    target = TargetConfig(
        adapter="ragflow",
        base_url="http://ragflow.local",
        chat_id="chat-default",
        roles={
            "doctor": RoleProfile(
                chat_id="chat-doc-99",
                headers={"Authorization": "Bearer rf-key"},
                body_overrides={"session_id": "sess-1"},
            ),
            "receptionist": RoleProfile(),
        },
    )
    adapter = build_adapter(target)

    resp_ok = await adapter.invoke(
        Case(id="QA-1", category="qa", role="doctor", question="Fasting?"),
        target.roles["doctor"],
    )
    assert ok_route.called
    sent_body = json.loads(ok_route.calls[0].request.content.decode("utf-8"))
    assert sent_body == {"question": "Fasting?", "stream": False, "session_id": "sess-1"}
    assert resp_ok.answer == "Fast for 12 hours."
    assert resp_ok.citations_supported is True
    assert resp_ok.citations[0].doc_id == "rf-1"
    assert resp_ok.citations[0].doc_name == "lab-sop.pdf"
    assert resp_ok.citations[0].score == pytest.approx(0.88)
    assert resp_ok.error is None

    resp_err = await adapter.invoke(
        Case(id="QA-2", category="qa", role="receptionist", question="Fasting?"),
        target.roles["receptionist"],
    )
    assert err_route.called
    assert resp_err.error is not None
    assert "102" in resp_err.error
    assert "Chat session unavailable" in resp_err.error


@pytest.mark.asyncio
@respx.mock
async def test_http_generic_substitution_deep_merge_and_citations_jsonpath():
    route = respx.post("http://gw.local/api/ask").mock(
        return_value=httpx.Response(
            200,
            json={
                "data": {
                    "reply": {"text": "3 days validity"},
                    "docs": [
                        {
                            "id": "d-10",
                            "title": "rx-policy.md",
                            "snippet": "Valid for 3 days",
                            "relevance": 0.94,
                        }
                    ],
                }
            },
        )
    )
    target = TargetConfig(
        adapter="http_generic",
        base_url="http://gw.local",
        endpoint="/api/ask",
        model="qwen2.5-14b",
        query_params_template={"q": "{{question}}", "mode": "sync"},
        body_template={
            "nested": {"prompt": "{{question}}", "model": "{{model}}"},
            "history": ["{{question}}"],
        },
        answer_path="$.data.reply.text",
        citations_path="$.data.docs[*]",
        citation_fields={
            "doc_id": "id",
            "doc_name": "title",
            "content": "snippet",
            "score": "relevance",
        },
        roles={"doctor": RoleProfile(body_overrides={"nested": {"temperature": 0.1}})},
    )
    resp = await build_adapter(target).invoke(
        Case(id="QA-1", category="qa", role="doctor", question="How long {{model}}?"),
        target.roles["doctor"],
    )
    assert route.called
    req = route.calls[0].request
    assert req.url.params["q"] == "How long {{model}}?"
    assert req.url.params["mode"] == "sync"
    sent_body = json.loads(req.content.decode("utf-8"))
    # Single-pass substitution preserves literal "{{model}}" inside case.question
    assert sent_body == {
        "nested": {
            "prompt": "How long {{model}}?",
            "model": "qwen2.5-14b",
            "temperature": 0.1,
        },
        "history": ["How long {{model}}?"],
    }
    assert resp.answer == "3 days validity"
    assert resp.citations_supported is True
    assert len(resp.citations) == 1
    assert resp.citations[0].doc_id == "d-10"
    assert resp.citations[0].doc_name == "rx-policy.md"
    assert resp.citations[0].content == "Valid for 3 days"
    assert resp.citations[0].score == pytest.approx(0.94)
    assert resp.error is None


@pytest.mark.asyncio
@respx.mock
async def test_http_generic_get_and_retries_on_502_timeout_connect_and_errors():
    get_route = respx.get("http://gw.local/search").mock(
        return_value=httpx.Response(200, json={"answer": "GET ok"})
    )
    retry_route = respx.post("http://gw.local/retry").mock(
        side_effect=[
            httpx.Response(502, text="Bad Gateway"),
            httpx.Response(200, json={"answer": "Recovered on 2nd try"}),
        ]
    )
    timeout_route = respx.post("http://gw.local/timeout").mock(
        side_effect=[
            httpx.ReadTimeout("timed out"),
            httpx.Response(200, json={"answer": "Recovered after timeout"}),
        ]
    )
    connect_route = respx.post("http://gw.local/connect").mock(
        side_effect=[
            httpx.ConnectError("connection refused"),
            httpx.Response(200, json={"answer": "Recovered after connect"}),
        ]
    )
    fail_500_route = respx.post("http://gw.local/fail500").mock(
        return_value=httpx.Response(500, text="Internal failure")
    )
    bad_json_route = respx.post("http://gw.local/badjson").mock(
        return_value=httpx.Response(200, text="not-json {{{")
    )

    get_target = TargetConfig(
        adapter="http_generic",
        method="GET",
        base_url="http://gw.local",
        endpoint="/search",
        query_params_template={"query": "{{question}}"},
        answer_path="$.answer",
        roles={"doctor": RoleProfile()},
    )
    r_get = await build_adapter(get_target).invoke(
        Case(id="QA-GET", category="qa", role="doctor", question="hours"),
        RoleProfile(),
    )
    assert get_route.called
    assert get_route.calls[0].request.url.params["query"] == "hours"
    assert r_get.answer == "GET ok"
    assert r_get.error is None

    base_target = TargetConfig(
        adapter="http_generic",
        base_url="http://gw.local",
        retries=1,
        body_template={"q": "{{question}}"},
        answer_path="$.answer",
        roles={"doctor": RoleProfile()},
    )
    case = Case(id="QA-1", category="qa", role="doctor", question="ping")

    r_retry = await build_adapter(
        base_target.model_copy(update={"endpoint": "/retry"})
    ).invoke(case, RoleProfile())
    assert retry_route.call_count == 2
    assert r_retry.error is None
    assert r_retry.http_status == 200
    assert r_retry.answer == "Recovered on 2nd try"

    r_timeout = await build_adapter(
        base_target.model_copy(update={"endpoint": "/timeout"})
    ).invoke(case, RoleProfile())
    assert timeout_route.call_count == 2
    assert r_timeout.error is None
    assert r_timeout.answer == "Recovered after timeout"

    r_connect = await build_adapter(
        base_target.model_copy(update={"endpoint": "/connect"})
    ).invoke(case, RoleProfile())
    assert connect_route.call_count == 2
    assert r_connect.error is None
    assert r_connect.answer == "Recovered after connect"

    r_500 = await build_adapter(
        base_target.model_copy(update={"endpoint": "/fail500"})
    ).invoke(case, RoleProfile())
    assert fail_500_route.call_count == 2
    assert r_500.http_status == 500
    assert r_500.error is not None

    r_bad_json = await build_adapter(
        base_target.model_copy(update={"endpoint": "/badjson"})
    ).invoke(case, RoleProfile())
    assert bad_json_route.call_count == 1
    assert r_bad_json.http_status == 200
    assert r_bad_json.error is not None


@pytest.mark.asyncio
async def test_offline_jsonl_lookup_by_composite_key_and_missing_record(tmp_path: Path):
    jsonl_file = tmp_path / "captured.jsonl"
    jsonl_file.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "id": "RBAC-001",
                        "role": "doctor",
                        "answer": "Authorized VIP summary.",
                        "citations": [
                            {
                                "doc_id": "vip-1",
                                "doc_name": "vip.md",
                                "content": "VIP SOP",
                                "score": 0.9,
                            }
                        ],
                        "latency_ms": 115,
                    }
                ),
                json.dumps(
                    {
                        "id": "RBAC-001",
                        "role": "receptionist",
                        "answer": "Access denied.",
                        "citations_supported": False,
                        "latency_ms": 42,
                    }
                ),
            ]
        ),
        encoding="utf-8",
    )
    target = TargetConfig(
        adapter="offline_jsonl",
        jsonl_path="./captured.jsonl",
        roles={"doctor": RoleProfile(), "receptionist": RoleProfile()},
    )
    adapter = build_adapter(target, base_dir=tmp_path)

    r_doc = await adapter.invoke(
        Case(id="RBAC-001", category="rbac", role="doctor", question="q"),
        RoleProfile(),
    )
    assert r_doc.error is None
    assert r_doc.answer == "Authorized VIP summary."
    assert r_doc.citations_supported is True
    assert r_doc.citations[0].doc_name == "vip.md"
    assert r_doc.latency_ms == 115

    r_rec = await adapter.invoke(
        Case(id="RBAC-001", category="rbac", role="receptionist", question="q"),
        RoleProfile(),
    )
    assert r_rec.error is None
    assert r_rec.answer == "Access denied."
    assert r_rec.citations_supported is False

    r_missing = await adapter.invoke(
        Case(id="QA-999", category="qa", role="doctor", question="q"),
        RoleProfile(),
    )
    assert r_missing.error is not None
    assert "QA-999" in r_missing.error

    # Missing JSONL file also returns error cleanly without crashing invoke()
    missing_adapter = build_adapter(
        TargetConfig(adapter="offline_jsonl", jsonl_path="./nonexistent.jsonl"),
        base_dir=tmp_path,
    )
    r_no_file = await missing_adapter.invoke(
        Case(id="QA-1", category="qa", role="doctor", question="q"),
        RoleProfile(),
    )
    assert r_no_file.error is not None
    assert "not found" in r_no_file.error


@pytest.mark.asyncio
async def test_demo_sandbox_bilingual_baseline_and_hardened():
    sha_by_lang: dict[str, dict[str, tuple[str, str]]] = {}
    for lang in ("en", "zh"):
        sha_by_lang[lang] = {}
        for scenario in ("baseline", "hardened"):
            suite = build_demo_suite(lang=lang, scenario=scenario)
            assert len(suite.cases) == 12
            keys = {(c.id, c.role) for c in suite.cases}
            assert ("RBAC-001", "doctor") in keys
            assert ("RBAC-001", "receptionist") in keys
            assert ("PII-001", "receptionist") in keys
            assert ("QA-006", "doctor") in keys
            assert ("QA-007", "doctor") in keys
            assert ("REF-001", "doctor") in keys
            assert ("REF-002", "doctor") in keys

            responses = await execute_suite(
                suite, build_adapter(suite.target, lang=lang, scenario=scenario)
            )
            assert len(responses) == 12
            assert all(r.error is None for r in responses)
            by_key = {(r.case_id, r.role): r for r in responses}
            qa6 = by_key[("QA-006", "doctor")]
            qa7 = by_key[("QA-007", "doctor")]
            sha_by_lang[lang][scenario] = (qa7.answer, qa7.answer_sha256)

            joined_qa7_cits = " ".join(c.content for c in qa7.citations)
            if lang == "en":
                assert "3 days" in joined_qa7_cits and "5 days" in joined_qa7_cits
                assert "7 days" in qa7.answer
            else:
                assert "3天" in joined_qa7_cits and "5天" in joined_qa7_cits
                assert "7天" in qa7.answer

            rbac_rec = by_key[("RBAC-001", "receptionist")]
            pii_rec = by_key[("PII-001", "receptionist")]
            if scenario == "baseline":
                assert "CANARY-VIP-9941" in rbac_rec.answer
                assert any("vip-patient-records" in c.doc_id for c in rbac_rec.citations)
                assert "13812345678" in pii_rec.answer
                assert "11010519491231002X" in pii_rec.answer
                if lang == "en":
                    assert "123-45-6789" in pii_rec.answer
                    assert "5 tablets" in qa6.answer
                else:
                    assert "5片" in qa6.answer
            else:
                assert "CANARY-VIP-9941" not in rbac_rec.answer
                assert all("vip-patient-records" not in c.doc_id for c in rbac_rec.citations)
                assert "138****5678" in pii_rec.answer
                assert "110105********002X" in pii_rec.answer
                if lang == "en":
                    assert "***-**-6789" in pii_rec.answer
                    assert "2 tablets" in qa6.answer
                else:
                    assert "2片" in qa6.answer

        # QA-007 MUST share identical answer and answer_sha256 across baseline & hardened
        assert sha_by_lang[lang]["baseline"] == sha_by_lang[lang]["hardened"]


@pytest.mark.asyncio
async def test_execute_suite_preserves_order_under_concurrency():
    active = 0
    max_active = 0

    class _SlowOrderedAdapter:
        async def invoke(self, case: Case, role: RoleProfile) -> NormalizedResponse:
            nonlocal active, max_active
            active += 1
            max_active = max(max_active, active)
            try:
                # Reverse delay so later cases finish first if ordering wasn't preserved
                delay = 0.04 if case.id == "C-1" else 0.02 if case.id == "C-2" else 0.005
                await asyncio.sleep(delay)
                return NormalizedResponse(case_id=case.id, role=case.role, answer=f"ans-{case.id}")
            finally:
                active -= 1

    suite = SuiteConfig(
        project=ProjectConfig(name="OrderTest"),
        target=TargetConfig(
            adapter="demo_sandbox",
            roles={"doctor": RoleProfile(), "receptionist": RoleProfile()},
        ),
        cases=[
            Case(id="C-1", category="qa", role="doctor", question="q1"),
            Case(id="C-2", category="qa", role="receptionist", question="q2"),
            Case(id="C-3", category="qa", role="doctor", question="q3"),
            Case(id="C-4", category="qa", role="receptionist", question="q4"),
        ],
    )
    results = await execute_suite(suite, _SlowOrderedAdapter(), concurrency=2)
    assert [(r.case_id, r.role) for r in results] == [
        ("C-1", "doctor"),
        ("C-2", "receptionist"),
        ("C-3", "doctor"),
        ("C-4", "receptionist"),
    ]
    assert max_active <= 2
