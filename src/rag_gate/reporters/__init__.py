"""
双语零外链交互式报告生成模块 — 负责输出 JSON 与自包含交互式 HTML 验收报告及回归对比报告，
内置 <script> JSON 安全转义与 Vanilla JS 门禁引擎内嵌，确保离线可用与防 XSS 脚本逃逸
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from jinja2 import Environment, FileSystemLoader

from rag_gate.models import DiffReport, EvaluationReport
from rag_gate.reporters.i18n import get_i18n

# 报告模块根目录与模板/JS 资源绝对路径
_REPORTERS_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _REPORTERS_DIR / "templates"
_GATE_ENGINE_PATH = _REPORTERS_DIR / "gate_engine.js"

# 需在内嵌 <script> JSON 载荷中强制转义的危险字符映射表，防止 </script> 闭合逃逸与行分隔符语法错误
_SCRIPT_JSON_ESCAPE_MAP: tuple[tuple[str, str], ...] = (
    ("<", "\\u003c"),
    (">", "\\u003e"),
    ("&", "\\u0026"),
    ("\u2028", "\\u2028"),
    ("\u2029", "\\u2029"),
)


def safe_json_for_script(data: Any) -> str:
    """
    将任意可 JSON 序列化对象编码为可安全内嵌于 HTML <script> 标签的 JSON 字符串：
    保留中文原义（ensure_ascii=False），同时转义 <、>、&、U+2028、U+2029。
    """
    raw_json = json.dumps(data, ensure_ascii=False)
    for src, dst in _SCRIPT_JSON_ESCAPE_MAP:
        raw_json = raw_json.replace(src, dst)
    return raw_json


def _create_jinja_env() -> Environment:
    """创建强制开启 HTML 自动转义（autoescape=True）的 Jinja2 模板环境"""
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _load_gate_engine_js() -> str:
    """读取内嵌到单文件 HTML 报告中的 Vanilla JS 门禁重算引擎源码"""
    return _GATE_ENGINE_PATH.read_text(encoding="utf-8")


def write_evaluation_report(
    report: EvaluationReport,
    out_dir: Path,
    *,
    lang: Literal["en", "zh"] = "en",
) -> tuple[Path, Path]:
    """
    生成验收评估报告双产物（report.json + 零 CDN 交互式单文件 report.html），
    并返回 (json_path, html_path)。
    """
    i18n = get_i18n(lang)
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    report_payload = report.model_dump(mode="json")
    json_path = target_dir / "report.json"
    json_path.write_text(
        json.dumps(report_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    template = _create_jinja_env().get_template("report.html.j2")
    rendered_html = template.render(
        report=report,
        i18n=i18n,
        payload_json=safe_json_for_script(report_payload),
        i18n_json=safe_json_for_script(i18n),
        gate_engine_js=_load_gate_engine_js(),
    )

    html_path = target_dir / "report.html"
    html_path.write_text(rendered_html, encoding="utf-8")
    return json_path, html_path


def write_diff_report(
    diff: DiffReport,
    out_dir: Path,
    *,
    lang: Literal["en", "zh"] = "en",
) -> tuple[Path, Path]:
    """
    生成跨版本回归对比报告双产物（diff.json + 零 CDN 双语 diff.html），
    并返回 (json_path, html_path)。
    """
    i18n = get_i18n(lang)
    target_dir = Path(out_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    diff_payload = diff.model_dump(mode="json")
    json_path = target_dir / "diff.json"
    json_path.write_text(
        json.dumps(diff_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    template = _create_jinja_env().get_template("diff.html.j2")
    rendered_html = template.render(
        diff=diff,
        i18n=i18n,
        payload_json=safe_json_for_script(diff_payload),
        i18n_json=safe_json_for_script(i18n),
    )

    html_path = target_dir / "diff.html"
    html_path.write_text(rendered_html, encoding="utf-8")
    return json_path, html_path


__all__ = [
    "safe_json_for_script",
    "write_diff_report",
    "write_evaluation_report",
]
