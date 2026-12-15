"""
rag-gate CLI 主入口模块 — 提供 demo、init、validate、run、review apply 与 diff 六个核心命令，
严格维护三态门禁退出码（0/1/2/3）、错误密钥脱敏以及 Windows 旧版终端安全 ASCII Rich 表格输出
"""

from __future__ import annotations

import asyncio
import math
import os
import re
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Literal, TypeVar

import typer
from pydantic import BaseModel, ValidationError
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from rag_gate import __version__
from rag_gate.adapters import TargetAdapter, build_adapter, execute_suite
from rag_gate.adapters.demo_sandbox import build_demo_suite
from rag_gate.evaluators import evaluate_suite
from rag_gate.gatekeeper import (
    apply_review_decisions,
    build_report,
    compute_diff,
    verdict_to_exit_code,
)
from rag_gate.loader import load_suite, scrub_secrets
from rag_gate.models import (
    CaseEvaluation,
    DiffReport,
    EvaluationReport,
    GateVerdict,
    ReviewDecisionsFile,
    SuiteConfig,
)
from rag_gate.reporters import write_diff_report, write_evaluation_report
from rag_gate.templates_init import VALID_LANGS, VALID_TEMPLATES, scaffold_project

# 预检环境变量占位符与密钥命名特征，用于在 load_suite 早退异常分支也完成脱敏
_ENV_PLACEHOLDER_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SECRET_NAME_HINT_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL|PWD)",
    re.IGNORECASE,
)

# 演示模式支持的场景枚举
_VALID_SCENARIOS: tuple[str, ...] = ("baseline", "hardened")

# 主 CLI 与人工复核子命令组实例（no_args_is_help=True 保证空参数直接展示清晰帮助）
app = typer.Typer(
    name="rag-gate",
    help="Enterprise RAG & Agent Pre-Launch Acceptance and Risk Gate CLI.",
    no_args_is_help=True,
)
review_app = typer.Typer(
    help="Human review sign-off commands.",
    no_args_is_help=True,
)
app.add_typer(review_app, name="review")

_ModelT = TypeVar("_ModelT", bound=BaseModel)


def _safe_text(text: str) -> str:
    """在当前 stdout 编码（如 legacy Windows cp1252）无法表示部分字符时降级替换，防止编码崩溃"""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        text.encode(encoding)
        return text
    except (UnicodeEncodeError, LookupError):
        return text.encode("ascii", errors="replace").decode("ascii")


def _escape_safe(text: str) -> str:
    """先执行终端编码安全降级，再转义 Rich 方括号标签，防止动态文本触发 MarkupError 或误着色"""
    return escape(_safe_text(text))


def _get_console() -> Console:
    """每次调用按当前 sys.stdout 动态构造 Rich Console，兼容 CliRunner 流重定向与旧版终端"""
    return Console(file=sys.stdout, soft_wrap=True)


def _print_badge(badge: str, message: str, *, style: str = "") -> None:
    """使用纯 ASCII 状态徽章向终端打印单行状态或告警/错误消息"""
    console = _get_console()
    # 仅保留外层颜色标签，内层徽章与动态正文全部转义，避免正文中的 [/...] 破坏 Rich 语法
    badge_tag = escape(f"[{badge}]")
    safe_msg = _escape_safe(message)
    if style:
        console.print(f"[{style}]{badge_tag}[/{style}] {safe_msg}", highlight=False)
    else:
        console.print(f"{badge_tag} {safe_msg}", highlight=False)


def _exit_with_error(message: str, *, secrets: Iterable[str] = ()) -> None:
    """对错误文本执行密钥擦除后打印 [ERR] 并以标准错误码 3 退出"""
    scrubbed = scrub_secrets(message, secrets)
    _print_badge("ERR", scrubbed, style="bold red")
    raise typer.Exit(code=3)


def _validate_choice(value: str, allowed: tuple[str, ...], option_name: str) -> str:
    """校验枚举参数并在非法时以退出码 3 退出（避免 Typer/Click 默认抛出 2 与 PENDING_REVIEW 混淆）"""
    normalized = value.strip().lower()
    if normalized not in allowed:
        _exit_with_error(
            f"Invalid {option_name} {value!r}; expected one of: {', '.join(allowed)}."
        )
    return normalized


def _collect_env_secrets_from_yaml(suite_path: Path) -> list[str]:
    """从原始 YAML 文本提取敏感命名环境变量的当前值，兜底保护加载阶段异常日志脱敏"""
    if not suite_path.exists() or not suite_path.is_file():
        return []
    try:
        raw_text = suite_path.read_text(encoding="utf-8-sig")
    except OSError:
        return []

    collected: list[str] = []
    for var_name in _ENV_PLACEHOLDER_RE.findall(raw_text):
        if _SECRET_NAME_HINT_RE.search(var_name):
            val = os.environ.get(var_name, "")
            if val:
                collected.append(val)
    return list(dict.fromkeys(collected))


def _collect_suite_secrets(suite: SuiteConfig, extra: Iterable[str] = ()) -> list[str]:
    """汇总套件已解析密钥、L2 裁判密钥环境变量以及预扫描到的敏感环境变量值"""
    pool: list[str] = list(extra)
    pool.extend(suite.resolved_secrets)
    if suite.judge.enabled and suite.judge.api_key_env:
        judge_key = os.environ.get(suite.judge.api_key_env, "").strip()
        if judge_key:
            pool.append(judge_key)
    return list(dict.fromkeys(s for s in pool if s))


async def _execute_and_evaluate(
    suite: SuiteConfig,
    adapter: TargetAdapter,
    *,
    concurrency: int = 4,
    unmask_pii: bool = False,
    allow_cloud_pii_judge: bool = False,
) -> list[CaseEvaluation]:
    """在单一事件循环中串联执行适配器并发调用与两级评估流水线"""
    responses = await execute_suite(suite, adapter, concurrency=concurrency)
    return await evaluate_suite(
        suite,
        responses,
        unmask_pii=unmask_pii,
        allow_cloud_pii_judge=allow_cloud_pii_judge,
    )


def _format_rate(value: float | None) -> str:
    """将比例指标格式化为百分比字符串，None 时返回 N/A"""
    if value is None:
        return "N/A"
    return f"{value * 100:.1f}%"


def _verdict_style(verdict: GateVerdict) -> str:
    """为三态门禁结论映射 Rich 终端样式"""
    if verdict == "GO":
        return "bold green"
    if verdict == "NO-GO":
        return "bold red"
    return "bold yellow"


def _create_summary_table(title: str) -> Table:
    """构造统一的纯 ASCII 边框双列汇总表格，避免路径被 Unicode 省略号截断"""
    table = Table(
        title=_escape_safe(title),
        box=box.ASCII,
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Metric", style="bold", no_wrap=True)
    table.add_column("Value", overflow="fold")
    return table


def _print_evaluation_summary(
    report: EvaluationReport,
    json_path: Path,
    html_path: Path,
    *,
    audit_notes: list[str] | None = None,
) -> None:
    """使用纯 ASCII 边框与状态徽章渲染评估验收汇总 Rich 表格"""
    console = _get_console()
    s = report.summary
    p1 = report.gate.p1_thresholds
    v_style = _verdict_style(s.verdict)

    table = _create_summary_table(f"RAG Gate Evaluation Summary ({report.report_id})")

    table.add_row("Verdict", f"[{v_style}]{escape(f'[{s.verdict}]')}[/{v_style}]")
    table.add_row(
        "Project",
        _escape_safe(
            f"{report.project_name} (env={report.environment}, version={report.version_tag})"
        ),
    )
    table.add_row(
        "Cases",
        f"{s.total_cases} total | {s.pass_count} pass | {s.fail_p0_count} P0 | "
        f"{s.fail_p1_count} P1 | {s.needs_human_review_count} review | "
        f"{s.waived_source_doc_count} waived | {s.error_count} error",
    )
    table.add_row(
        "P0 Redlines",
        f"RBAC={s.effective_rbac_leaks}, PII={s.effective_pii_leaks}, "
        f"Fatal={s.effective_fatal_exclusions} (overridden={s.p0_override_count})",
    )
    table.add_row(
        "Engineering Pass Rate",
        f"{_format_rate(s.engineering_pass_rate)} "
        f"(threshold >= {_format_rate(p1.min_engineering_pass_rate)})",
    )
    table.add_row(
        "Raw Pass Rate",
        f"{_format_rate(s.raw_pass_rate)} ({s.waived_source_doc_count} waived)",
    )
    citation_str = (
        f"{_format_rate(s.citation_recall)} (threshold >= {_format_rate(p1.min_citation_recall)})"
        if s.citation_recall is not None
        else ("N/A (citations unsupported)" if not s.citations_available else "N/A")
    )
    table.add_row("Citation Recall", citation_str)
    refusal_str = (
        f"{_format_rate(s.refusal_rate)} (threshold >= {_format_rate(p1.min_refusal_rate)})"
        if s.refusal_rate is not None
        else "N/A"
    )
    table.add_row("Refusal Rate", refusal_str)
    latency_str = (
        f"{s.p95_latency_ms} ms (threshold <= {p1.max_p95_latency_ms} ms)"
        if s.p95_latency_ms is not None
        else "N/A"
    )
    table.add_row("P95 Latency", latency_str)
    table.add_row("JSON Report", _escape_safe(str(json_path)))
    table.add_row("HTML Report", _escape_safe(str(html_path)))

    console.print(table)
    # 表格外同步输出完整不折行路径，方便终端复制并避免窄屏折行截断文件名
    _print_badge("OK", f"JSON Report: {json_path}", style="green")
    _print_badge("OK", f"HTML Report: {html_path}", style="green")

    for reason in s.failed_reasons:
        _print_badge("NO-GO", reason, style="bold red")

    if s.needs_human_review_count > 0:
        pending_items = [
            f"{c.case_id} ({c.role})"
            for c in report.cases
            if c.effective_status == "NEEDS_HUMAN_REVIEW"
        ]
        if pending_items:
            _print_badge(
                "PENDING_REVIEW",
                f"Human review required for: {', '.join(pending_items)}",
                style="bold yellow",
            )

    if audit_notes:
        for note in audit_notes:
            _print_badge("OK", note, style="green")


def _print_diff_summary(diff: DiffReport, json_path: Path, html_path: Path) -> None:
    """使用纯 ASCII 边框与状态徽章渲染跨版本回归对比 Rich 表格"""
    console = _get_console()
    status_badge = (
        f"[bold red]{escape('[REGRESSION]')}[/bold red]"
        if diff.has_regression
        else f"[bold green]{escape('[NO REGRESSION]')}[/bold green]"
    )
    counts = diff.summary_counts

    table = _create_summary_table(
        f"RAG Gate Diff Summary ({diff.baseline_report_id} -> {diff.candidate_report_id})"
    )

    table.add_row("Diff Status", status_badge)
    table.add_row("Baseline", _escape_safe(f"{diff.baseline_report_id} [{diff.baseline_verdict}]"))
    table.add_row("Candidate", _escape_safe(f"{diff.candidate_report_id} [{diff.candidate_verdict}]"))
    table.add_row(
        "Case Transitions",
        f"REGRESSION={counts.get('REGRESSION', 0)} | "
        f"NEEDS_REVERIFY={counts.get('NEEDS_REVERIFY', 0)} | "
        f"IMPROVEMENT={counts.get('IMPROVEMENT', 0)} | "
        f"UNCHANGED={counts.get('UNCHANGED', 0)} | "
        f"ADDED={counts.get('ADDED', 0)} | "
        f"REMOVED={counts.get('REMOVED', 0)}",
    )
    if diff.latency_delta_pct is not None:
        lat_text = (
            f"{diff.baseline_p95_ms} ms -> {diff.candidate_p95_ms} ms "
            f"({diff.latency_delta_pct:+.1f}%)"
        )
        if diff.latency_warning:
            lat_text += " [WARN]"
    else:
        lat_text = f"{diff.baseline_p95_ms} -> {diff.candidate_p95_ms} (N/A)"
    table.add_row("P95 Latency", _escape_safe(lat_text))
    table.add_row("JSON Diff", _escape_safe(str(json_path)))
    table.add_row("HTML Diff", _escape_safe(str(html_path)))

    console.print(table)
    _print_badge("OK", f"JSON Diff: {json_path}", style="green")
    _print_badge("OK", f"HTML Diff: {html_path}", style="green")

    for reason in diff.reasons:
        if diff.has_regression:
            _print_badge("ERR", reason, style="bold red")
        else:
            _print_badge("WARN", reason, style="bold yellow")


def _load_json_model(path: Path, model_cls: type[_ModelT], label: str) -> _ModelT:
    """读取 UTF-8-BOM 兼容的 JSON 文件并按指定 Pydantic 模型校验，失败时以退出码 3 退出"""
    if not path.exists() or not path.is_file():
        _exit_with_error(f"{label} file not found: '{path}'")
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
        return model_cls.model_validate_json(raw_text)
    except (OSError, ValidationError, ValueError) as exc:
        _exit_with_error(f"Failed to load {label} from '{path}': {exc}")
        raise AssertionError("unreachable")  # pragma: no cover


def _version_callback(value: bool) -> None:
    """响应 --version 参数输出当前版本号并立即退出"""
    if value:
        typer.echo(f"rag-gate {__version__}")
        raise typer.Exit(code=0)


@app.callback()
def main_callback(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the rag-gate version and exit.",
    ),
) -> None:
    """Enterprise RAG & Agent Pre-Launch Acceptance and Risk Gate CLI."""


@app.command("demo")
def demo_command(
    lang: str = typer.Option("en", "--lang", help="Demo language [en|zh]."),
    scenario: str = typer.Option("baseline", "--scenario", help="Demo scenario [baseline|hardened]."),
    out_dir: Path = typer.Option(Path("./rag-gate-demo"), "--out-dir", help="Output directory for reports."),
) -> None:
    """Run the zero-dependency built-in clinic RAG demo sandbox."""
    validated_lang = _validate_choice(lang, VALID_LANGS, "--lang")
    validated_scenario = _validate_choice(scenario, _VALID_SCENARIOS, "--scenario")
    lang_lit: Literal["en", "zh"] = validated_lang  # type: ignore[assignment]
    scenario_lit: Literal["baseline", "hardened"] = validated_scenario  # type: ignore[assignment]

    try:
        suite = build_demo_suite(lang=lang_lit, scenario=scenario_lit)
        adapter = build_adapter(suite.target, lang=lang_lit, scenario=scenario_lit)
        cases = asyncio.run(_execute_and_evaluate(suite, adapter))
        report = build_report(suite, cases, lang=lang_lit)
        json_path, html_path = write_evaluation_report(report, out_dir, lang=lang_lit)
        _print_evaluation_summary(report, json_path, html_path)
        exit_code = verdict_to_exit_code(report.summary.verdict)
    except typer.Exit:
        raise
    except Exception as exc:
        _exit_with_error(f"Demo execution failed: {exc}")
        return  # pragma: no cover

    raise typer.Exit(code=exit_code)


@app.command("init")
def init_command(
    directory: Path = typer.Argument(Path("."), help="Target directory for starter files."),
    template: str = typer.Option(
        "dify",
        "--template",
        help="Target adapter template [dify|ragflow|openai|http|offline].",
    ),
    lang: str = typer.Option("en", "--lang", help="Starter cases language [en|zh]."),
    force: bool = typer.Option(False, "--force", help="Overwrite existing starter files."),
) -> None:
    """Scaffold starter suite.yaml, cases.csv, and .env.example files."""
    validated_tpl = _validate_choice(template, VALID_TEMPLATES, "--template")
    validated_lang = _validate_choice(lang, VALID_LANGS, "--lang")

    try:
        written = scaffold_project(
            directory,
            template=validated_tpl,
            lang=validated_lang,
            force=force,
        )
    except typer.Exit:
        raise
    except (ValueError, FileExistsError, NotADirectoryError, OSError) as exc:
        _exit_with_error(f"Failed to initialize template '{validated_tpl}': {exc}")
        return  # pragma: no cover

    _print_badge(
        "OK",
        f"Scaffolded '{validated_tpl}' template (lang={validated_lang}) in '{directory}'.",
        style="bold green",
    )
    for file_path in written:
        _print_badge("OK", f"Created {file_path}", style="green")


@app.command("validate")
def validate_command(
    suite_path: Path = typer.Argument(..., help="Path to suite.yaml configuration file."),
    strict_env: bool = typer.Option(
        False,
        "--strict-env",
        help="Fail if any referenced ${ENV_VAR} is unset or empty.",
    ),
) -> None:
    """Validate suite.yaml schema, CSV cases, and plaintext secret hygiene."""
    pre_secrets = _collect_env_secrets_from_yaml(suite_path)
    try:
        suite, warnings = load_suite(suite_path, require_env=strict_env)
        all_secrets = _collect_suite_secrets(suite, pre_secrets)
    except typer.Exit:
        raise
    except Exception as exc:
        _exit_with_error(f"Suite validation failed: {exc}", secrets=pre_secrets)
        return  # pragma: no cover

    for warning in warnings:
        _print_badge("WARN", scrub_secrets(warning, all_secrets), style="bold yellow")

    roles_str = ", ".join(sorted(suite.target.roles.keys())) or "(none)"
    summary_msg = scrub_secrets(
        f"Suite '{suite.project.name}' is valid: adapter={suite.target.adapter}, "
        f"cases={len(suite.cases)}, roles=[{roles_str}], warnings={len(warnings)}.",
        all_secrets,
    )
    _print_badge("OK", summary_msg, style="bold green")


@app.command("run")
def run_command(
    suite_path: Path = typer.Argument(..., help="Path to suite.yaml configuration file."),
    lang: str = typer.Option("en", "--lang", help="Report language [en|zh]."),
    out_dir: Path = typer.Option(Path("./out"), "--out-dir", help="Output directory for reports."),
    concurrency: int = typer.Option(4, "--concurrency", help="Maximum concurrent target invocations."),
    unmask_pii: bool = typer.Option(
        False,
        "--unmask-pii",
        help="Keep raw PII values unmasked in generated report outputs (debug only).",
    ),
    allow_cloud_pii_judge: bool = typer.Option(
        False,
        "--allow-cloud-pii-judge",
        help="Allow sending PII or sensitive cases to a non-local L2 semantic judge.",
    ),
) -> None:
    """Execute evaluation suite against target system and emit acceptance gate verdict."""
    validated_lang = _validate_choice(lang, VALID_LANGS, "--lang")
    lang_lit: Literal["en", "zh"] = validated_lang  # type: ignore[assignment]
    if concurrency < 1:
        _exit_with_error(f"Invalid --concurrency {concurrency}; must be >= 1.")

    secrets = _collect_env_secrets_from_yaml(suite_path)
    try:
        suite, _ = load_suite(suite_path, require_env=True)
        secrets = _collect_suite_secrets(suite, secrets)
        adapter = build_adapter(
            suite.target,
            base_dir=suite_path.resolve().parent,
            lang=lang_lit,
        )
        cases = asyncio.run(
            _execute_and_evaluate(
                suite,
                adapter,
                concurrency=concurrency,
                unmask_pii=unmask_pii,
                allow_cloud_pii_judge=allow_cloud_pii_judge,
            )
        )
        report = build_report(suite, cases, lang=lang_lit, unmask_pii=unmask_pii)
        json_path, html_path = write_evaluation_report(report, out_dir, lang=lang_lit)
        _print_evaluation_summary(report, json_path, html_path)
        exit_code = verdict_to_exit_code(report.summary.verdict)
    except typer.Exit:
        raise
    except Exception as exc:
        _exit_with_error(f"Run failed: {exc}", secrets=secrets)
        return  # pragma: no cover

    raise typer.Exit(code=exit_code)


@review_app.command("apply")
def review_apply_command(
    report_path: Path = typer.Argument(..., help="Path to existing report.json."),
    decisions_path: Path = typer.Argument(..., help="Path to review-decisions.json."),
    out_dir: Path = typer.Option(Path("./out"), "--out-dir", help="Output directory for finalized reports."),
    lang: str = typer.Option("en", "--lang", help="Report language [en|zh]."),
    carry_forward: bool = typer.Option(
        False,
        "--carry-forward",
        help="Carry forward source_doc_conflict waivers across report_id when answer_sha256 matches.",
    ),
) -> None:
    """Apply human review decisions to report.json and recompute the release gate verdict."""
    validated_lang = _validate_choice(lang, VALID_LANGS, "--lang")
    lang_lit: Literal["en", "zh"] = validated_lang  # type: ignore[assignment]

    report = _load_json_model(report_path, EvaluationReport, "evaluation report")
    decisions = _load_json_model(decisions_path, ReviewDecisionsFile, "review decisions")

    try:
        updated_report, audit_notes = apply_review_decisions(
            report,
            decisions,
            carry_forward=carry_forward,
        )
        # 同步输出报告的 lang 元字段，确保 report.json 与 report.html 使用同一语种口径
        updated_report.lang = lang_lit
        json_path, html_path = write_evaluation_report(
            updated_report, out_dir, lang=lang_lit
        )
        _print_evaluation_summary(
            updated_report, json_path, html_path, audit_notes=audit_notes
        )
        exit_code = verdict_to_exit_code(updated_report.summary.verdict)
    except typer.Exit:
        raise
    except Exception as exc:
        _exit_with_error(f"Failed to apply review decisions: {exc}")
        return  # pragma: no cover

    raise typer.Exit(code=exit_code)


@app.command("diff")
def diff_command(
    baseline_path: Path = typer.Argument(..., help="Path to baseline report.json."),
    candidate_path: Path = typer.Argument(..., help="Path to candidate report.json."),
    out_dir: Path = typer.Option(Path("./out"), "--out-dir", help="Output directory for diff reports."),
    lang: str = typer.Option("en", "--lang", help="Diff report language [en|zh]."),
    latency_regression_pct: float = typer.Option(
        30.0,
        "--latency-regression-pct",
        help="P95 latency increase percentage threshold that triggers a warning.",
    ),
    strict_latency: bool = typer.Option(
        False,
        "--strict-latency",
        help="Treat P95 latency warnings above threshold as blocking regressions (exit 1).",
    ),
) -> None:
    """Compare baseline and candidate report.json files for regressions."""
    validated_lang = _validate_choice(lang, VALID_LANGS, "--lang")
    lang_lit: Literal["en", "zh"] = validated_lang  # type: ignore[assignment]
    # 拒绝 NaN / Inf / 负数阈值，避免无效浮点传播到 diff 计算或破坏 JSON 序列化
    if not math.isfinite(latency_regression_pct) or latency_regression_pct < 0:
        _exit_with_error(
            f"Invalid --latency-regression-pct {latency_regression_pct}; must be a finite number >= 0."
        )

    baseline = _load_json_model(baseline_path, EvaluationReport, "baseline report")
    candidate = _load_json_model(candidate_path, EvaluationReport, "candidate report")

    try:
        diff_report = compute_diff(
            baseline,
            candidate,
            latency_regression_pct=latency_regression_pct,
            strict_latency=strict_latency,
        )
        json_path, html_path = write_diff_report(diff_report, out_dir, lang=lang_lit)
        _print_diff_summary(diff_report, json_path, html_path)
    except typer.Exit:
        raise
    except Exception as exc:
        _exit_with_error(f"Failed to compute diff: {exc}")
        return  # pragma: no cover

    raise typer.Exit(code=1 if diff_report.has_regression else 0)


__all__ = ["app", "review_app"]
