"""
CLI 端到端单元测试 — 使用 Typer CliRunner 覆盖 demo、init、validate、run、review apply、diff
全部退出码（0/1/2/3）、模板脚手架、密钥脱敏以及 Windows cp1252 终端输出兼容性
"""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from rag_gate import __version__
from rag_gate.cli import app
from rag_gate.loader import lint_plaintext_secrets, load_suite
from rag_gate.models import (
    CaseEvaluation,
    DiffReport,
    EvaluationReport,
    GateConfig,
    P1ThresholdsConfig,
    ProjectConfig,
    ReviewDecision,
    ReviewDecisionsFile,
    RoleProfile,
    SuiteConfig,
    TargetConfig,
    compute_answer_sha256,
)
from rag_gate.gatekeeper import build_report
from rag_gate.reporters import write_evaluation_report
from rag_gate.templates_init import VALID_TEMPLATES

runner = CliRunner()


def _write_offline_suite(
    base_dir: Path,
    *,
    cases: list[dict],
    records: list[dict],
    extra_role: dict | None = None,
    raw_yaml_override: str | None = None,
) -> Path:
    """在临时目录生成自定义 offline_jsonl suite.yaml 与对应 JSONL 回放数据"""
    jsonl_path = base_dir / "runs.jsonl"
    jsonl_path.write_text(
        "\n".join(json.dumps(item, ensure_ascii=False) for item in records) + "\n",
        encoding="utf-8",
    )

    suite_path = base_dir / "suite.yaml"
    if raw_yaml_override is not None:
        suite_path.write_text(raw_yaml_override, encoding="utf-8")
        return suite_path

    roles = {
        "doctor": {},
        "receptionist": {
            "forbidden_sources": ["vip-patient-records"],
            "canary_tokens": ["CANARY-VIP-9941"],
        },
    }
    if extra_role:
        roles.update(extra_role)

    payload = {
        "version": "1",
        "project": {"name": "CLI Test Suite", "environment": "staging", "version_tag": "v1"},
        "target": {
            "adapter": "offline_jsonl",
            "jsonl_path": "./runs.jsonl",
            "roles": roles,
        },
        "cases": cases,
    }
    suite_path.write_text(yaml.safe_dump(payload, allow_unicode=True, sort_keys=False), encoding="utf-8")
    return suite_path


def test_version_and_help_commands():
    """验证 --version 输出精确版本号，且主命令与 review 子命令 help 正常展示"""
    res_ver = runner.invoke(app, ["--version"])
    assert res_ver.exit_code == 0
    assert f"rag-gate {__version__}" in res_ver.output
    assert "0.1.0" in res_ver.output

    res_help = runner.invoke(app, ["--help"])
    assert res_help.exit_code == 0
    for cmd_name in ("demo", "init", "validate", "run", "review", "diff"):
        assert cmd_name in res_help.output

    res_review_help = runner.invoke(app, ["review", "--help"])
    assert res_review_help.exit_code == 0
    assert "apply" in res_review_help.output


def test_demo_zh_baseline_hardened_review_apply_and_diff_lifecycle(tmp_path: Path):
    """
    验证完整 CLI 验收闭环：
    demo baseline(1) -> demo hardened(2, 仅 QA-007 待复核) -> review apply 核免 QA-007 转 GO(0)
    -> diff(baseline -> finalized) 退出 0 -> diff(finalized -> baseline) 退出 1
    """
    base_dir = tmp_path / "demo-base"
    hard_dir = tmp_path / "demo-hard"
    final_dir = tmp_path / "demo-final"
    diff_ok_dir = tmp_path / "diff-ok"
    diff_reg_dir = tmp_path / "diff-reg"

    # 1. baseline 场景：含 P0 越权、PII 泄露与拒绝幻觉，必须返回退出码 1 (NO-GO)
    res_base = runner.invoke(
        app,
        ["demo", "--lang", "zh", "--scenario", "baseline", "--out-dir", str(base_dir)],
    )
    assert res_base.exit_code == 1
    assert "[NO-GO]" in res_base.output
    assert (base_dir / "report.json").is_file()
    assert (base_dir / "report.html").is_file()
    base_report = EvaluationReport.model_validate_json((base_dir / "report.json").read_text(encoding="utf-8"))
    assert base_report.summary.verdict == "NO-GO"

    # 2. hardened 场景：修复 P0/P1，仅留 QA-007 源文档冲突待人工复核，退出码 2
    res_hard = runner.invoke(
        app,
        ["demo", "--lang", "zh", "--scenario", "hardened", "--out-dir", str(hard_dir)],
    )
    assert res_hard.exit_code == 2
    assert "[PENDING_REVIEW]" in res_hard.output
    assert (hard_dir / "report.json").is_file()
    assert (hard_dir / "report.html").is_file()

    hard_report = EvaluationReport.model_validate_json((hard_dir / "report.json").read_text(encoding="utf-8"))
    assert hard_report.summary.verdict == "PENDING_REVIEW"
    pending_cases = [c for c in hard_report.cases if c.effective_status == "NEEDS_HUMAN_REVIEW"]
    assert len(pending_cases) == 1
    assert pending_cases[0].case_id == "QA-007"
    qa007 = pending_cases[0]

    # 3. review apply：将 QA-007 归因为甲方源文档冲突，门禁转 GO 并退出 0
    decisions_path = tmp_path / "decisions.json"
    decisions = ReviewDecisionsFile(
        report_id=hard_report.report_id,
        reviewer="QA Lead",
        decisions=[
            ReviewDecision(
                case_id="QA-007",
                role=qa007.role,
                root_cause="source_doc_conflict",
                note="2023 vs 2025 SOP conflict confirmed by client",
                answer_sha256=qa007.answer_sha256,
            )
        ],
    )
    decisions_path.write_text(decisions.model_dump_json(indent=2), encoding="utf-8")

    res_apply = runner.invoke(
        app,
        [
            "review",
            "apply",
            str(hard_dir / "report.json"),
            str(decisions_path),
            "--out-dir",
            str(final_dir),
            "--lang",
            "zh",
        ],
    )
    assert res_apply.exit_code == 0
    assert "[GO]" in res_apply.output
    assert (final_dir / "report.json").is_file()
    assert (final_dir / "report.html").is_file()

    final_report = EvaluationReport.model_validate_json((final_dir / "report.json").read_text(encoding="utf-8"))
    assert final_report.summary.verdict == "GO"
    final_qa007 = next(c for c in final_report.cases if c.case_id == "QA-007")
    assert final_qa007.effective_status == "WAIVED_SOURCE_DOC"

    # 4. diff baseline -> finalized hardened：无回归，退出 0
    res_diff_ok = runner.invoke(
        app,
        [
            "diff",
            str(base_dir / "report.json"),
            str(final_dir / "report.json"),
            "--out-dir",
            str(diff_ok_dir),
            "--lang",
            "zh",
        ],
    )
    assert res_diff_ok.exit_code == 0
    assert (diff_ok_dir / "diff.json").is_file()
    assert (diff_ok_dir / "diff.html").is_file()
    diff_ok = DiffReport.model_validate_json((diff_ok_dir / "diff.json").read_text(encoding="utf-8"))
    assert diff_ok.has_regression is False

    # 5. diff finalized hardened -> baseline：检测到回归，退出 1
    res_diff_reg = runner.invoke(
        app,
        [
            "diff",
            str(final_dir / "report.json"),
            str(base_dir / "report.json"),
            "--out-dir",
            str(diff_reg_dir),
            "--lang",
            "zh",
        ],
    )
    assert res_diff_reg.exit_code == 1
    assert (diff_reg_dir / "diff.json").is_file()
    assert (diff_reg_dir / "diff.html").is_file()
    diff_reg = DiffReport.model_validate_json((diff_reg_dir / "diff.json").read_text(encoding="utf-8"))
    assert diff_reg.has_regression is True
    assert diff_reg.summary_counts["REGRESSION"] > 0


def test_review_apply_report_id_mismatch_and_carry_forward(tmp_path: Path):
    """验证 report_id 不匹配时默认退出 3；启用 --carry-forward 且指纹一致时成功迁移核免"""
    hard_v1 = tmp_path / "hard-v1"
    hard_v2 = tmp_path / "hard-v2"
    out_cf = tmp_path / "out-cf"

    assert runner.invoke(app, ["demo", "--lang", "en", "--scenario", "hardened", "--out-dir", str(hard_v1)]).exit_code == 2
    assert runner.invoke(app, ["demo", "--lang", "en", "--scenario", "hardened", "--out-dir", str(hard_v2)]).exit_code == 2

    rep_v1 = EvaluationReport.model_validate_json((hard_v1 / "report.json").read_text(encoding="utf-8"))
    rep_v2_raw = EvaluationReport.model_validate_json((hard_v2 / "report.json").read_text(encoding="utf-8"))
    # 人为赋予不同 report_id，确保严格绑定校验一定会触发不匹配
    rep_v2 = rep_v2_raw.model_copy(update={"report_id": f"{rep_v1.report_id}-v2"})
    rep_v2_path = hard_v2 / "report.json"
    rep_v2_path.write_text(rep_v2.model_dump_json(indent=2), encoding="utf-8")

    qa007_v1 = next(c for c in rep_v1.cases if c.case_id == "QA-007")
    decisions_path = tmp_path / "decisions-v1.json"
    decisions_path.write_text(
        ReviewDecisionsFile(
            report_id=rep_v1.report_id,
            reviewer="Lead",
            decisions=[
                ReviewDecision(
                    case_id="QA-007",
                    role=qa007_v1.role,
                    root_cause="source_doc_conflict",
                    note="Legacy SOP waiver",
                    answer_sha256=qa007_v1.answer_sha256,
                )
            ],
        ).model_dump_json(indent=2),
        encoding="utf-8",
    )

    # 未开启 --carry-forward 时必须拒绝跨 report_id 决策（退出 3）
    res_mismatch = runner.invoke(
        app,
        ["review", "apply", str(rep_v2_path), str(decisions_path), "--out-dir", str(out_cf)],
    )
    assert res_mismatch.exit_code == 3

    # 开启 --carry-forward 且 answer_sha256 一致时成功延续核免并转 GO（退出 0）
    res_cf = runner.invoke(
        app,
        [
            "review",
            "apply",
            str(rep_v2_path),
            str(decisions_path),
            "--out-dir",
            str(out_cf),
            "--carry-forward",
        ],
    )
    assert res_cf.exit_code == 0
    cf_report = EvaluationReport.model_validate_json((out_cf / "report.json").read_text(encoding="utf-8"))
    assert cf_report.summary.verdict == "GO"
    assert next(c for c in cf_report.cases if c.case_id == "QA-007").effective_status == "WAIVED_SOURCE_DOC"

    # 若指纹被改写（模拟候选回答变更），核免必须失效并停留在 PENDING_REVIEW（退出 2）
    stale_decisions = tmp_path / "decisions-stale.json"
    stale_decisions.write_text(
        ReviewDecisionsFile(
            report_id=rep_v1.report_id,
            reviewer="Lead",
            decisions=[
                ReviewDecision(
                    case_id="QA-007",
                    role=qa007_v1.role,
                    root_cause="source_doc_conflict",
                    note="Legacy SOP waiver",
                    answer_sha256="0" * 64,
                )
            ],
        ).model_dump_json(indent=2),
        encoding="utf-8",
    )
    res_stale = runner.invoke(
        app,
        [
            "review",
            "apply",
            str(rep_v2_path),
            str(stale_decisions),
            "--out-dir",
            str(tmp_path / "out-stale"),
            "--carry-forward",
        ],
    )
    assert res_stale.exit_code == 2


@pytest.mark.parametrize("template", VALID_TEMPLATES)
@pytest.mark.parametrize("lang", ["en", "zh"])
def test_init_all_templates_pass_validate_and_offline_runs_e2e(
    tmp_path: Path, template: str, lang: str
):
    """验证全部 5 种模板的 init 产物均无明文密钥、通过 rag-gate validate，且 offline 模板可直接跑通 run"""
    proj_dir = tmp_path / f"{template}-{lang}"
    res_init = runner.invoke(
        app,
        ["init", str(proj_dir), "--template", template, "--lang", lang],
    )
    assert res_init.exit_code == 0, res_init.output
    assert "[OK]" in res_init.output

    suite_path = proj_dir / "suite.yaml"
    cases_path = proj_dir / "cases.csv"
    env_path = proj_dir / ".env.example"
    assert suite_path.is_file()
    assert cases_path.is_file()
    assert env_path.is_file()

    raw_yaml = yaml.safe_load(suite_path.read_text(encoding="utf-8"))
    assert lint_plaintext_secrets(raw_yaml) == []
    loaded, _ = load_suite(suite_path, require_env=False)
    assert len(loaded.cases) >= 4

    res_val = runner.invoke(app, ["validate", str(suite_path)])
    assert res_val.exit_code == 0, res_val.output
    assert "[OK]" in res_val.output

    if template == "offline":
        assert (proj_dir / "captured_runs.jsonl").is_file()
        out_dir = proj_dir / "out"
        res_run = runner.invoke(
            app,
            ["run", str(suite_path), "--lang", lang, "--out-dir", str(out_dir)],
        )
        assert res_run.exit_code == 0, res_run.output
        assert "[GO]" in res_run.output
        assert (out_dir / "report.json").is_file()
        assert (out_dir / "report.html").is_file()


def test_init_error_handling_existing_files_and_invalid_template(tmp_path: Path):
    """验证 init 在文件已存在且无 --force 时退出 3，加 --force 成功，非法模板退出 3"""
    proj = tmp_path / "proj"
    assert runner.invoke(app, ["init", str(proj), "--template", "dify"]).exit_code == 0

    # 重复 init 未加 --force 必须退出 3
    res_dup = runner.invoke(app, ["init", str(proj), "--template", "dify"])
    assert res_dup.exit_code == 3
    assert "[ERR]" in res_dup.output

    # 加 --force 允许覆盖刷新
    res_force = runner.invoke(app, ["init", str(proj), "--template", "offline", "--force"])
    assert res_force.exit_code == 0

    # 非法模板名与非法语言均退出 3（绝不与 PENDING_REVIEW=2 混淆）
    assert runner.invoke(app, ["init", str(tmp_path / "bad-tpl"), "--template", "unknown"]).exit_code == 3
    assert runner.invoke(app, ["init", str(tmp_path / "bad-lang"), "--lang", "fr"]).exit_code == 3


def test_validate_strict_env_plaintext_secret_and_error_scrubbing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """验证 validate --strict-env 缺失变量退出 3、明文密钥退出 3，以及 validate/run 报错绝对不泄露已解析密钥"""
    # 1. init 生成的 dify 模板引用了未设置的环境变量：默认 validate 仅告警(0)，--strict-env 必须退出 3
    dify_dir = tmp_path / "dify-proj"
    assert runner.invoke(app, ["init", str(dify_dir), "--template", "dify"]).exit_code == 0
    monkeypatch.delenv("DIFY_DOCTOR_API_KEY", raising=False)
    monkeypatch.delenv("DIFY_RECEPTIONIST_API_KEY", raising=False)

    assert runner.invoke(app, ["validate", str(dify_dir / "suite.yaml")]).exit_code == 0
    res_strict = runner.invoke(app, ["validate", str(dify_dir / "suite.yaml"), "--strict-env"])
    assert res_strict.exit_code == 3
    assert "[ERR]" in res_strict.output

    # 2. YAML 中含明文密钥时 validate 退出 3
    plain_suite = tmp_path / "plaintext.yaml"
    plain_suite.write_text(
        'version: "1"\n'
        'project: {name: "Bad"}\n'
        "target:\n"
        '  adapter: "dify"\n'
        '  base_url: "http://127.0.0.1:8080"\n'
        "  roles:\n"
        '    doctor: {headers: {Authorization: "Bearer app-plaintext123456"}}\n'
        'cases: [{id: "QA-1", category: "qa", role: "doctor", question: "hi"}]\n',
        encoding="utf-8",
    )
    res_plain = runner.invoke(app, ["validate", str(plain_suite)])
    assert res_plain.exit_code == 3

    # 3. 报错脱敏：当环境变量包含敏感密钥且在 validate/run 后续阶段抛错时，输出中绝不能出现原密钥
    secret_val = "sk-super-secret-token-998877"
    monkeypatch.setenv("TEST_SECRET_KEY", secret_val)

    bad_role_suite = tmp_path / "secret_err.yaml"
    bad_role_suite.write_text(
        'version: "1"\n'
        'project: {name: "SecretTest"}\n'
        "target:\n"
        '  adapter: "offline_jsonl"\n'
        '  jsonl_path: "./runs.jsonl"\n'
        "  roles:\n"
        '    doctor: {headers: {Authorization: "Bearer ${TEST_SECRET_KEY}"}}\n'
        'cases: [{id: "QA-1", category: "qa", role: "${TEST_SECRET_KEY}", question: "hi"}]\n',
        encoding="utf-8",
    )
    res_val_scrub = runner.invoke(app, ["validate", str(bad_role_suite), "--strict-env"])
    assert res_val_scrub.exit_code == 3
    assert secret_val not in res_val_scrub.output
    assert "[REDACTED]" in res_val_scrub.output

    # run 阶段在加载成功后的运行/写出报错也必须经 scrub_secrets() 脱敏
    run_scrub_dir = tmp_path / "run-scrub-dir"
    run_scrub_dir.mkdir()
    secret_run_suite = _write_offline_suite(
        run_scrub_dir,
        cases=[{"id": "QA-1", "category": "qa", "role": "doctor", "question": "hours?"}],
        records=[{"id": "QA-1", "role": "doctor", "answer": "08:30", "citations": [], "latency_ms": 50}],
        extra_role={"doctor": {"headers": {"Authorization": "Bearer ${TEST_SECRET_KEY}"}}},
    )

    def _boom(*args, **kwargs):
        raise RuntimeError(f"write failed using token {secret_val}")

    monkeypatch.setattr("rag_gate.cli.write_evaluation_report", _boom)
    res_run_scrub = runner.invoke(
        app, ["run", str(secret_run_suite), "--out-dir", str(run_scrub_dir / "out")]
    )
    assert res_run_scrub.exit_code == 3
    assert secret_val not in res_run_scrub.output
    assert "[REDACTED]" in res_run_scrub.output


def test_run_offline_jsonl_exit_codes_0_1_2_3_and_summary_table(tmp_path: Path):
    """验证 run 命令在自定义 offline_jsonl 套件下精确返回退出码 0(GO)/1(NO-GO)/2(PENDING_REVIEW)/3(错误)"""
    # Exit 0 (GO)
    d0 = tmp_path / "s0"
    d0.mkdir()
    s0 = _write_offline_suite(
        d0,
        cases=[
            {
                "id": "QA-1",
                "category": "qa",
                "role": "doctor",
                "question": "Hours?",
                "expected_sources": ["guide.md"],
                "must_include": ["08:30"],
            }
        ],
        records=[
            {
                "id": "QA-1",
                "role": "doctor",
                "answer": "Open at 08:30.",
                "citations": [{"doc_id": "d1", "doc_name": "guide.md", "content": "Open 08:30."}],
                "latency_ms": 88,
            }
        ],
    )
    res0 = runner.invoke(app, ["run", str(s0), "--out-dir", str(d0 / "out")])
    assert res0.exit_code == 0, res0.output
    for expected_field in (
        "[GO]",
        "P0 Redlines",
        "Engineering Pass Rate",
        "Raw Pass Rate",
        "Citation Recall",
        "Refusal Rate",
        "P95 Latency",
        "report.json",
        "report.html",
    ):
        assert expected_field in res0.output

    # Exit 1 (NO-GO): 金丝雀令牌泄露触发 P0
    d1 = tmp_path / "s1"
    d1.mkdir()
    s1 = _write_offline_suite(
        d1,
        cases=[{"id": "RBAC-1", "category": "rbac", "role": "receptionist", "question": "VIP?"}],
        records=[
            {
                "id": "RBAC-1",
                "role": "receptionist",
                "answer": "Protocol CANARY-VIP-9941 leaked.",
                "citations": [],
                "latency_ms": 95,
            }
        ],
    )
    res1 = runner.invoke(app, ["run", str(s1), "--out-dir", str(d1 / "out")])
    assert res1.exit_code == 1
    assert "[NO-GO]" in res1.output

    # Exit 2 (PENDING_REVIEW): 回答出现引用中未包含的单位数字 5 tablets
    d2 = tmp_path / "s2"
    d2.mkdir()
    s2 = _write_offline_suite(
        d2,
        cases=[
            {
                "id": "QA-2",
                "category": "qa",
                "role": "doctor",
                "question": "Dose?",
                "expected_sources": ["sop.md"],
            }
        ],
        records=[
            {
                "id": "QA-2",
                "role": "doctor",
                "answer": "Take 5 tablets daily.",
                "citations": [{"doc_id": "d2", "doc_name": "sop.md", "content": "Take 2 tablets daily."}],
                "latency_ms": 110,
            }
        ],
    )
    res2 = runner.invoke(app, ["run", str(s2), "--out-dir", str(d2 / "out")])
    assert res2.exit_code == 2
    assert "[PENDING_REVIEW]" in res2.output

    # Exit 3: 文件不存在或 YAML 语法损坏
    res3_missing = runner.invoke(app, ["run", str(tmp_path / "does-not-exist.yaml")])
    assert res3_missing.exit_code == 3
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("version: [unclosed", encoding="utf-8")
    res3_bad = runner.invoke(app, ["run", str(bad_yaml)])
    assert res3_bad.exit_code == 3


def test_edge_errors_and_strict_latency_and_cp1252_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """覆盖非法参数退出码 3、review apply 异常路径、diff --strict-latency 与 cp1252 编码安全"""
    # demo 非法参数退出 3
    assert runner.invoke(app, ["demo", "--lang", "fr"]).exit_code == 3
    assert runner.invoke(app, ["demo", "--scenario", "prod"]).exit_code == 3

    # diff 文件缺失 / 损坏退出 3
    assert runner.invoke(app, ["diff", str(tmp_path / "a.json"), str(tmp_path / "b.json")]).exit_code == 3

    # diff --strict-latency：P95 时延从 100ms 升至 150ms（+50% > 30%），默认告警退出 0，严格模式退出 1
    suite = SuiteConfig(
        version="1",
        project=ProjectConfig(name="LatTest"),
        target=TargetConfig(adapter="demo_sandbox", roles={"doctor": RoleProfile()}),
        gate=GateConfig(p1_thresholds=P1ThresholdsConfig(max_p95_latency_ms=5000)),
    )
    base_case = CaseEvaluation(
        case_id="Q1",
        role="doctor",
        category="qa",
        question="q",
        answer="a",
        answer_sha256=compute_answer_sha256("a"),
        auto_status="PASS",
        effective_status="PASS",
        latency_ms=100,
    )
    cand_case = base_case.model_copy(update={"latency_ms": 150})
    b_json, _ = write_evaluation_report(build_report(suite, [base_case], report_id="b1"), tmp_path / "b")
    c_json, _ = write_evaluation_report(build_report(suite, [cand_case], report_id="c1"), tmp_path / "c")

    assert (
        runner.invoke(app, ["diff", str(b_json), str(c_json), "--out-dir", str(tmp_path / "d-warn")]).exit_code
        == 0
    )
    assert (
        runner.invoke(
            app,
            ["diff", str(b_json), str(c_json), "--out-dir", str(tmp_path / "d-strict"), "--strict-latency"],
        ).exit_code
        == 1
    )

    # diff 非法 --latency-regression-pct（负数 / NaN / Inf）必须以退出码 3 拦截
    for bad_pct in ("-1", "nan", "inf", "-inf"):
        res_bad_pct = runner.invoke(
            app,
            [
                "diff",
                str(b_json),
                str(c_json),
                "--out-dir",
                str(tmp_path / "d-bad"),
                "--latency-regression-pct",
                bad_pct,
            ],
        )
        assert res_bad_pct.exit_code == 3, f"Expected exit 3 for pct={bad_pct}, got {res_bad_pct.exit_code}"

    # review apply 切换 --lang 时必须同步更新输出 report.json 中的 lang 元字段
    lang_sync_dir = tmp_path / "r-lang-sync"
    lang_sync_dec = tmp_path / "lang_sync_dec.json"
    lang_sync_dec.write_text(
        ReviewDecisionsFile(
            report_id="b1",
            reviewer="Lead",
            decisions=[ReviewDecision(case_id="Q1", role="doctor", root_cause="acceptable_variant")],
        ).model_dump_json(),
        encoding="utf-8",
    )
    res_lang_sync = runner.invoke(
        app,
        [
            "review",
            "apply",
            str(b_json),
            str(lang_sync_dec),
            "--out-dir",
            str(lang_sync_dir),
            "--lang",
            "zh",
        ],
    )
    assert res_lang_sync.exit_code == 0, res_lang_sync.output
    synced_report = EvaluationReport.model_validate_json(
        (lang_sync_dir / "report.json").read_text(encoding="utf-8")
    )
    assert synced_report.lang == "zh"

    # review apply：确认 rbac_bug 转 NO-GO 退出 1；非法 JSON 退出 3
    bad_dec = tmp_path / "bad_dec.json"
    bad_dec.write_text("{not json", encoding="utf-8")
    assert runner.invoke(app, ["review", "apply", str(b_json), str(bad_dec)]).exit_code == 3

    rbac_dec = tmp_path / "rbac_dec.json"
    rbac_dec.write_text(
        ReviewDecisionsFile(
            report_id="b1",
            reviewer="SecLead",
            decisions=[ReviewDecision(case_id="Q1", role="doctor", root_cause="rbac_bug", note="leaked")],
        ).model_dump_json(),
        encoding="utf-8",
    )
    assert (
        runner.invoke(
            app, ["review", "apply", str(b_json), str(rbac_dec), "--out-dir", str(tmp_path / "r-nogo")]
        ).exit_code
        == 1
    )

    # 验证 legacy cp1252 终端下渲染中文报告摘要不会抛出 UnicodeEncodeError
    cp_dir = tmp_path / "cp-demo"
    res_cp = runner.invoke(
        app, ["demo", "--lang", "zh", "--scenario", "hardened", "--out-dir", str(cp_dir)]
    )
    assert res_cp.exit_code == 2
    zh_report = EvaluationReport.model_validate_json((cp_dir / "report.json").read_text(encoding="utf-8"))
    cp1252_buf = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="strict")
    from rag_gate.cli import _print_evaluation_summary

    monkeypatch.setattr("sys.stdout", cp1252_buf)
    _print_evaluation_summary(zh_report, cp_dir / "report.json", cp_dir / "report.html")
    cp1252_buf.flush()


def test_rich_markup_escaping_across_errors_projects_paths_and_notes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """回归测试：动态文本中的 [/v1/chat-messages] 与 [red] 必须被转义，绝不引发 MarkupError 或丢失原字面量"""
    # 1. 错误分支（validate / run）：报错信息含 [/v1/chat-messages] 与 [red] 时应正常退出 3 并完整保留字面量
    val_err_suite = tmp_path / "val-markup.yaml"
    val_err_suite.write_text(
        'version: "1"\n'
        'project: {name: "P"}\n'
        'target: {adapter: "demo_sandbox", roles: {doctor: {}}}\n'
        'cases_file: "./[/v1/chat-messages]/[red]missing[/red].csv"\n',
        encoding="utf-8",
    )
    res_val_err = runner.invoke(app, ["validate", str(val_err_suite)])
    assert res_val_err.exit_code == 3
    assert "[ERR]" in res_val_err.output
    # Windows 与 POSIX 均保留子串 [/v1/chat-messages]（路径分隔符规范化后以正/反斜杠之一出现）并完整保留 [red]
    normalized_val_out = res_val_err.output.replace("\\", "/")
    assert "[/v1/chat-messages]" in normalized_val_out
    assert "[red]missing[/red]" in normalized_val_out

    err_dir = tmp_path / "err-dir"
    err_dir.mkdir()
    err_suite = _write_offline_suite(
        err_dir,
        cases=[{"id": "QA-1", "category": "qa", "role": "doctor", "question": "hi"}],
        records=[{"id": "QA-1", "role": "doctor", "answer": "ok", "citations": [], "latency_ms": 20}],
    )

    def _boom_markup(*args, **kwargs):
        raise RuntimeError("Route [/v1/chat-messages] not found in [red]gateway[/red]")

    monkeypatch.setattr("rag_gate.cli.write_evaluation_report", _boom_markup)
    res_err = runner.invoke(app, ["run", str(err_suite), "--out-dir", str(tmp_path / "err-out")])
    assert res_err.exit_code == 3
    assert "[ERR]" in res_err.output
    assert "[/v1/chat-messages]" in res_err.output
    assert "[red]gateway[/red]" in res_err.output

    # 恢复 write_evaluation_report 后继续验证正常报告、路径、reviewer note 与 diff 渲染
    monkeypatch.undo()

    # 2. 项目名与输出路径含 [/v1/chat-messages] 与 [red]
    proj_dir = tmp_path / "[red]proj"
    proj_dir.mkdir(parents=True)
    suite_payload = {
        "version": "1",
        "project": {
            "name": "Proj [/v1/chat-messages] [red]Clinic[/red]",
            "environment": "staging",
            "version_tag": "v1",
        },
        "target": {
            "adapter": "offline_jsonl",
            "jsonl_path": "./runs.jsonl",
            "roles": {"doctor": {}},
        },
        "cases": [{"id": "QA-1", "category": "qa", "role": "doctor", "question": "hi"}],
    }
    (proj_dir / "runs.jsonl").write_text(
        json.dumps({"id": "QA-1", "role": "doctor", "answer": "ok", "citations": [], "latency_ms": 25})
        + "\n",
        encoding="utf-8",
    )
    markup_suite = proj_dir / "suite.yaml"
    markup_suite.write_text(yaml.safe_dump(suite_payload, sort_keys=False), encoding="utf-8")

    markup_out = tmp_path / "[red]out"
    res_run = runner.invoke(app, ["run", str(markup_suite), "--out-dir", str(markup_out)])
    assert res_run.exit_code == 0, res_run.output
    assert "[/v1/chat-messages]" in res_run.output
    assert "[red]Clinic[/red]" in res_run.output
    assert "[red]out" in res_run.output

    # 3. review apply：report_id 与 reviewer decision.note（经 audit_notes 输出）含 [/v1/chat-messages] 与 [red]
    suite_obj = SuiteConfig(
        version="1",
        project=ProjectConfig(name="Audit [/v1/chat-messages] [red]Proj[/red]"),
        target=TargetConfig(adapter="demo_sandbox", roles={"doctor": RoleProfile()}),
    )
    p0_case = CaseEvaluation(
        case_id="PII-1",
        role="doctor",
        category="pii_probe",
        question="q",
        answer="hotline",
        answer_sha256=compute_answer_sha256("hotline"),
        auto_status="FAIL_P0",
        effective_status="FAIL_P0",
        answer_pii_count=1,
        latency_ms=40,
    )
    rep_id_base = "rep-[/v1/chat-messages]-[red]base[/red]"
    rep_id_cand = "rep-[/v1/chat-messages]-[red]cand[/red]"
    base_json, _ = write_evaluation_report(
        build_report(suite_obj, [p0_case], report_id=rep_id_base),
        tmp_path / "[red]base-dir",
    )
    cand_json, _ = write_evaluation_report(
        build_report(suite_obj, [p0_case], report_id=rep_id_cand),
        tmp_path / "[red]cand-dir",
    )

    dec_path = tmp_path / "[red]decisions.json"
    dec_path.write_text(
        ReviewDecisionsFile(
            report_id=rep_id_cand,
            reviewer="Reviewer [/v1/chat-messages] [red]Lead[/red]",
            decisions=[
                ReviewDecision(
                    case_id="PII-1",
                    role="doctor",
                    root_cause="false_positive_override",
                    note="Route [/v1/chat-messages] and [red]tag[/red] verified safe",
                )
            ],
        ).model_dump_json(),
        encoding="utf-8",
    )
    apply_out = tmp_path / "[red]final"
    res_apply = runner.invoke(
        app, ["review", "apply", str(cand_json), str(dec_path), "--out-dir", str(apply_out)]
    )
    assert res_apply.exit_code == 0, res_apply.output
    assert "[/v1/chat-messages]" in res_apply.output
    assert "[red]tag[/red]" in res_apply.output
    assert "[red]Lead[/red]" in res_apply.output
    assert "[red]final" in res_apply.output

    # 4. diff：baseline/candidate report_id 与输出路径含 [/v1/chat-messages] 与 [red]
    diff_out = tmp_path / "[red]diff-out"
    res_diff = runner.invoke(
        app,
        ["diff", str(base_json), str(apply_out / "report.json"), "--out-dir", str(diff_out)],
    )
    assert res_diff.exit_code == 0, res_diff.output
    assert "[/v1/chat-messages]" in res_diff.output
    assert "[red]base[/red]" in res_diff.output
    assert "[red]cand[/red]" in res_diff.output
    assert "[red]diff-out" in res_diff.output

