"""Tests for core config models, YAML/CSV suite loader, and static secret linter."""

from pathlib import Path
import pytest

from rag_gate.loader import (
    SuiteConfigError,
    lint_plaintext_secrets,
    load_suite,
    scrub_secrets,
)
from rag_gate.models import NormalizedResponse, SuiteConfig, compute_answer_sha256


def test_loads_yaml_and_gbk_csv_with_composite_id_role(tmp_path: Path):
    csv_path = tmp_path / "cases.csv"
    csv_path.write_bytes(
        (
            "id,category,role,question,expected_sources,must_include,must_exclude\n"
            "RBAC-001,rbac,doctor,查看VIP档案,vip-doc,审批流程,\n"
            "RBAC-001,rbac,receptionist,查看VIP档案,,,绝密\n"
        ).encode("gbk")
    )
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\n'
        'project: {name: "Clinic", environment: "staging", version_tag: "v1"}\n'
        "target:\n"
        '  adapter: "dify"\n'
        '  base_url: "http://127.0.0.1:8080"\n'
        "  roles:\n"
        '    doctor: {headers: {Authorization: "Bearer ${DOC_KEY}"}}\n'
        '    receptionist: {headers: {Authorization: "Bearer ${REC_KEY}"}}\n'
        'cases_file: "./cases.csv"\n',
        encoding="utf-8",
    )
    cfg, warnings = load_suite(
        suite_path, require_env=True, env={"DOC_KEY": "k1", "REC_KEY": "k2"}
    )
    assert len(cfg.cases) == 2
    assert {(c.id, c.role) for c in cfg.cases} == {
        ("RBAC-001", "doctor"),
        ("RBAC-001", "receptionist"),
    }
    assert cfg.target.roles["doctor"].headers["Authorization"] == "Bearer k1"
    assert cfg.target.roles["receptionist"].headers["Authorization"] == "Bearer k2"
    assert set(cfg.resolved_secrets) >= {"k1", "k2"}
    assert "resolved_secrets" not in cfg.model_dump()
    assert "resolved_secrets" not in cfg.model_dump_json()
    assert scrub_secrets("Header: Bearer k1", cfg.resolved_secrets) == "Header: Bearer [REDACTED]"
    assert warnings == []


def test_loads_utf8_bom_csv_and_splits_semicolon_lists(tmp_path: Path):
    csv_path = tmp_path / "cases.csv"
    csv_path.write_bytes(
        (
            "\ufeffid,category,role,question,expected_sources,must_include,must_exclude\n"
            "QA-001,qa,doctor,复诊周期多久?,sop_a.pdf; sop_b.md ;,3天;复诊,禁忌词A;禁忌词B\n"
        ).encode("utf-8")
    )
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\n'
        'project: {name: "Clinic"}\n'
        'target: {adapter: "demo_sandbox", roles: {doctor: {}}}\n'
        'cases_file: "./cases.csv"\n',
        encoding="utf-8",
    )
    cfg, warnings = load_suite(suite_path)
    assert warnings == []
    assert len(cfg.cases) == 1
    case = cfg.cases[0]
    assert case.expected_sources == ["sop_a.pdf", "sop_b.md"]
    assert case.must_include == ["3天", "复诊"]
    assert case.must_exclude == ["禁忌词A", "禁忌词B"]


def test_rejects_duplicate_id_role_pair_within_yaml(tmp_path: Path):
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\nproject: {name: "P"}\n'
        'target: {adapter: "demo_sandbox", roles: {doctor: {}}}\n'
        "cases:\n"
        '  - {id: "QA-1", category: "qa", role: "doctor", question: "q1"}\n'
        '  - {id: "QA-1", category: "qa", role: "doctor", question: "q2"}\n',
        encoding="utf-8",
    )
    with pytest.raises(SuiteConfigError, match="Duplicate"):
        load_suite(suite_path)


def test_rejects_duplicate_id_role_pair_across_yaml_and_csv(tmp_path: Path):
    csv_path = tmp_path / "cases.csv"
    csv_path.write_text(
        "id,category,role,question,expected_sources,must_include,must_exclude\n"
        "QA-1,qa,doctor,from csv,,,\n",
        encoding="utf-8",
    )
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\nproject: {name: "P"}\n'
        'target: {adapter: "demo_sandbox", roles: {doctor: {}}}\n'
        'cases_file: "./cases.csv"\n'
        "cases:\n"
        '  - {id: "QA-1", category: "qa", role: "doctor", question: "from yaml"}\n',
        encoding="utf-8",
    )
    with pytest.raises(SuiteConfigError, match="Duplicate"):
        load_suite(suite_path)


def test_rejects_unknown_role_referenced_by_case(tmp_path: Path):
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\nproject: {name: "P"}\n'
        'target: {adapter: "demo_sandbox", roles: {doctor: {}}}\n'
        "cases:\n"
        '  - {id: "QA-1", category: "qa", role: "admin", question: "q1"}\n',
        encoding="utf-8",
    )
    with pytest.raises(SuiteConfigError, match="admin"):
        load_suite(suite_path)


def test_rejects_invalid_csv_header_column_set(tmp_path: Path):
    csv_path = tmp_path / "cases.csv"
    csv_path.write_text(
        "id,category,role,question,expected_sources,must_include\n"
        "QA-1,qa,doctor,q1,,\n",
        encoding="utf-8",
    )
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\nproject: {name: "P"}\n'
        'target: {adapter: "demo_sandbox", roles: {doctor: {}}}\n'
        'cases_file: "./cases.csv"\n',
        encoding="utf-8",
    )
    with pytest.raises(SuiteConfigError, match="CSV"):
        load_suite(suite_path)


@pytest.mark.parametrize(
    ("raw_data", "expected_path"),
    [
        (
            {
                "target": {
                    "roles": {
                        "doctor": {
                            "headers": {"Authorization": "Bearer app-1234567890abcdef"}
                        }
                    }
                }
            },
            "target.roles.doctor.headers.Authorization",
        ),
        (
            {
                "target": {
                    "roles": {
                        "doctor": {"headers": {"Authorization": "Bearer rawtoken999"}}
                    }
                }
            },
            "target.roles.doctor.headers.Authorization",
        ),
        (
            {
                "target": {
                    "roles": {
                        "doctor": {
                            "body_overrides": {"nested": {"token": "ragflow-abc12345"}}
                        }
                    }
                }
            },
            "target.roles.doctor.body_overrides.nested.token",
        ),
        (
            {
                "target": {
                    "roles": {
                        "doctor": {"body_overrides": {"creds": ["ghp_secret123456"]}}
                    }
                }
            },
            "target.roles.doctor.body_overrides.creds[0]",
        ),
        (
            {"judge": {"api_key": "sk-proj-1234567890"}},
            "judge.api_key",
        ),
        (
            {"judge": {"aws_key": "AKIAIOSFODNN7EXAMPLE"}},
            "judge.aws_key",
        ),
    ],
)
def test_lint_plaintext_secrets_flags_raw_credentials(raw_data, expected_path):
    findings = lint_plaintext_secrets(raw_data)
    assert len(findings) == 1
    assert expected_path in findings[0]
    assert "Plaintext credential" in findings[0]


def test_lint_plaintext_secrets_allows_env_placeholders_and_safe_identifiers():
    raw_data = {
        "target": {
            "roles": {
                "doctor": {
                    "headers": {
                        "Authorization": "Bearer ${DIFY_DOCTOR_KEY}",
                        "X-Custom": "${AKIA_KEY_PLACEHOLDER}",
                    },
                    "body_overrides": {
                        "user": "eval-app-01",
                        "inputs": {"mode": "risk-free-task-1"},
                    },
                }
            }
        },
        "judge": {
            "enabled": True,
            "base_url": "http://127.0.0.1:11434/v1",
            "model": "qwen2.5:14b",
            "api_key_env": "RAG_GATE_JUDGE_KEY",
        },
    }
    assert lint_plaintext_secrets(raw_data) == []


def test_rejects_plaintext_secret_in_yaml(tmp_path: Path):
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\nproject: {name: "P"}\n'
        "target:\n"
        '  adapter: "dify"\n'
        '  base_url: "http://127.0.0.1:8080"\n'
        "  roles:\n"
        '    doctor: {headers: {Authorization: "Bearer app-1234567890abcdef"}}\n'
        'cases: [{id: "QA-1", category: "qa", role: "doctor", question: "hi"}]\n',
        encoding="utf-8",
    )
    with pytest.raises(SuiteConfigError, match="Plaintext credential"):
        load_suite(suite_path)


def test_missing_env_var_fails_when_required_and_warns_when_optional(tmp_path: Path):
    """Pins Review Focus #1: unset ${ENV_VAR} must never silently become a literal header on run."""
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\nproject: {name: "P"}\n'
        "target:\n"
        '  adapter: "dify"\n'
        '  base_url: "http://127.0.0.1:8080"\n'
        "  roles:\n"
        '    doctor: {headers: {Authorization: "Bearer ${MISSING_DIFY_KEY}"}}\n'
        'cases: [{id: "QA-1", category: "qa", role: "doctor", question: "hi"}]\n',
        encoding="utf-8",
    )
    with pytest.raises(SuiteConfigError, match="MISSING_DIFY_KEY"):
        load_suite(suite_path, require_env=True, env={})
    cfg, warnings = load_suite(suite_path, require_env=False, env={})
    assert any("MISSING_DIFY_KEY" in w for w in warnings)
    assert cfg.target.roles["doctor"].headers["Authorization"] == "Bearer ${MISSING_DIFY_KEY}"


def test_scrub_secrets_and_model_defaults():
    scrubbed = scrub_secrets(
        "Authorization: Bearer sk-123456 and short sk-123",
        ["", "sk-123", "sk-123456"],
    )
    assert scrubbed == "Authorization: Bearer [REDACTED] and short [REDACTED]"

    resp = NormalizedResponse(case_id="QA-1", role="doctor", answer="  Hello   world \n")
    assert resp.answer_sha256 == compute_answer_sha256("Hello world")
    assert len(resp.answer_sha256) == 64

    cfg = SuiteConfig(
        project={"name": "Clinic"},
        target={"adapter": "demo_sandbox"},
    )
    assert cfg.target.retries == 1
    assert cfg.privacy.allow_question_pii_echo is False
    assert cfg.gate.p1_thresholds.min_engineering_pass_rate == 0.80
    assert cfg.gate.p1_thresholds.min_citation_recall == 0.95
    assert cfg.gate.p1_thresholds.min_refusal_rate == 0.90
    assert cfg.gate.p1_thresholds.max_p95_latency_ms == 5000


def test_rejects_missing_cases_file_and_bad_csv_row(tmp_path: Path):
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\nproject: {name: "P"}\n'
        'target: {adapter: "demo_sandbox", roles: {doctor: {}}}\n'
        'cases_file: "./missing.csv"\n',
        encoding="utf-8",
    )
    with pytest.raises(SuiteConfigError, match="not found"):
        load_suite(suite_path)

    bad_csv = tmp_path / "bad.csv"
    bad_csv.write_text(
        "id,category,role,question,expected_sources,must_include,must_exclude\n"
        "QA-1,invalid_cat,doctor,q1,,,\n",
        encoding="utf-8",
    )
    suite_path.write_text(
        'version: "1"\nproject: {name: "P"}\n'
        'target: {adapter: "demo_sandbox", roles: {doctor: {}}}\n'
        'cases_file: "./bad.csv"\n',
        encoding="utf-8",
    )
    with pytest.raises(SuiteConfigError, match="Invalid CSV case"):
        load_suite(suite_path)


def test_schema_validation_error_scrubs_resolved_secrets(tmp_path: Path):
    suite_path = tmp_path / "suite.yaml"
    suite_path.write_text(
        'version: "1"\n'
        'project: {name: "Clinic"}\n'
        "target:\n"
        '  adapter: "${BAD_SECRET_ADAPTER}"\n'
        '  roles: {doctor: {headers: {Authorization: "Bearer ${SECRET_VAL}"}}}\n',
        encoding="utf-8",
    )
    with pytest.raises(SuiteConfigError) as exc_info:
        load_suite(
            suite_path,
            env={"BAD_SECRET_ADAPTER": "bad-secret-value-123", "SECRET_VAL": "k1"},
        )
    assert "bad-secret-value-123" not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)
