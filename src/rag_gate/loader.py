"""
配置与用例加载模块 — 负责解析 suite.yaml 与 7 列 CSV（支持 UTF-8/BOM/GBK），
执行静态明文密钥检查、${ENV_VAR} 环境变量注入、已解析密钥追踪与脱敏，以及 (id, role) 联合校验
"""

from __future__ import annotations

import csv
import io
import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from rag_gate.models import SuiteConfig, TestCase

# 业务方协作 CSV 必须严格满足的 7 个标准表头列名
EXPECTED_CSV_COLUMNS: tuple[str, ...] = (
    "id",
    "category",
    "role",
    "question",
    "expected_sources",
    "must_include",
    "must_exclude",
)

# 按 Excel UTF-8-BOM -> 标准 UTF-8 -> 国标 GB18030（兼容 GBK）顺序尝试解码 CSV
CSV_ENCODINGS: tuple[str, ...] = ("utf-8-sig", "utf-8", "gb18030")

# 匹配 ${ENV_VAR} 占位符语法
_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_ENV_VAR_EXACT_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$")

# 匹配原始 Bearer Token（要求后接非 ${ENV_VAR} 占位符的实体令牌）
_BEARER_TOKEN_RE = re.compile(r"\bbearer\s+(\S+)", re.IGNORECASE)

# 匹配常见云厂商/网关的原始明文密钥前缀，同时限制左侧边界避免误伤 eval-app-01 或 risk-free 等词
_RAW_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:sk-[A-Za-z0-9_-]{3,}"
    r"|app-[A-Za-z0-9_-]{4,}"
    r"|ragflow-[A-Za-z0-9_-]{3,}"
    r"|ghp_[A-Za-z0-9_]{4,}"
    r"|AKIA[A-Za-z0-9]{4,})"
)

# 用于识别虽不在凭据字段路径中、但变量名明显代表机密信息的环境变量名
_SECRET_VAR_HINT_RE = re.compile(
    r"(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH|CREDENTIAL|PWD)",
    re.IGNORECASE,
)


class SuiteConfigError(Exception):
    """配置文件、CSV 格式、明文密钥或环境变量校验失败时抛出的统一异常（对应退出码 3）"""


def scrub_secrets(text: str, secrets: Iterable[str]) -> str:
    """将文本中出现的所有已解析明文密钥替换为 [REDACTED]，优先替换更长串防止残留"""
    if not text:
        return text
    # 过滤空串并按长度降序排列，避免短子串提前截断长密钥
    unique_secrets = sorted({s for s in secrets if s}, key=len, reverse=True)
    scrubbed = text
    for secret in unique_secrets:
        scrubbed = scrubbed.replace(secret, "[REDACTED]")
    return scrubbed


def _contains_plaintext_secret(value: str) -> bool:
    """判断单个配置字符串是否包含未通过 ${ENV_VAR} 注入的明文凭据"""
    # 先校验 Bearer 令牌：仅当令牌本身是完整 ${ENV_VAR} 占位符时放行
    for match in _BEARER_TOKEN_RE.finditer(value):
        token = match.group(1)
        if not _ENV_VAR_EXACT_RE.fullmatch(token):
            return True

    # 剥离合法的 ${ENV_VAR} 占位符，防止变量名本身（如 ${AKIA_KEY}）误触发前缀匹配
    without_placeholders = _ENV_VAR_RE.sub("", value)
    return bool(_RAW_SECRET_RE.search(without_placeholders))


def _scan_node_for_secrets(node: Any, path: str, findings: list[str]) -> None:
    """递归遍历字典与列表节点，记录发现的明文凭据及其 YAML 路径"""
    if isinstance(node, str):
        if _contains_plaintext_secret(node):
            findings.append(
                f"Plaintext credential detected at {path}; use ${{ENV_VAR}} instead."
            )
    elif isinstance(node, Mapping):
        for key, val in node.items():
            _scan_node_for_secrets(val, f"{path}.{key}", findings)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _scan_node_for_secrets(item, f"{path}[{idx}]", findings)


def lint_plaintext_secrets(raw_data: dict[str, Any]) -> list[str]:
    """
    静态扫描配置字典中的明文凭据。
    检查范围聚焦认证与模型传输区（target.roles.*.headers、body_overrides、judge 及用例 custom_headers），
    故意避开 question 等测试语料正文，防止 PII 探针测试触发误报。
    """
    if not isinstance(raw_data, Mapping):
        return []

    findings: list[str] = []

    target = raw_data.get("target")
    if isinstance(target, Mapping):
        roles = target.get("roles")
        if isinstance(roles, Mapping):
            for role_name, role_cfg in roles.items():
                if not isinstance(role_cfg, Mapping):
                    continue
                if "headers" in role_cfg:
                    _scan_node_for_secrets(
                        role_cfg["headers"],
                        f"target.roles.{role_name}.headers",
                        findings,
                    )
                if "body_overrides" in role_cfg:
                    _scan_node_for_secrets(
                        role_cfg["body_overrides"],
                        f"target.roles.{role_name}.body_overrides",
                        findings,
                    )

    if "judge" in raw_data:
        _scan_node_for_secrets(raw_data["judge"], "judge", findings)

    cases = raw_data.get("cases")
    if isinstance(cases, list):
        for idx, case in enumerate(cases):
            if isinstance(case, Mapping) and "custom_headers" in case:
                _scan_node_for_secrets(
                    case["custom_headers"],
                    f"cases[{idx}].custom_headers",
                    findings,
                )

    return findings


def _is_secret_path(path: str) -> bool:
    """判断配置路径是否属于凭据敏感区域，从而将该处解析出的环境变量纳入脱敏集合"""
    return (
        ".headers." in path
        or ".body_overrides." in path
        or ".custom_headers." in path
        or path.startswith("judge.")
    )


def _resolve_env_node(
    node: Any,
    path: str,
    env: Mapping[str, str],
    *,
    require_env: bool,
    warnings: list[str],
    missing_errors: list[str],
    resolved_secrets: list[str],
) -> Any:
    """递归解析 ${ENV_VAR} 占位符，收集缺失告警与已解析密钥"""
    if isinstance(node, str):
        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            val = env.get(var_name)
            if val is None or val == "":
                if require_env:
                    missing_errors.append(
                        f"Missing required environment variable '${{{var_name}}}' at {path}"
                    )
                else:
                    warnings.append(
                        f"Unset environment variable '{var_name}' referenced at {path}"
                    )
                # 非严格校验模式下保留原始占位符，便于 validate 输出明确提示
                return match.group(0)

            # 仅在敏感路径或密钥类变量名下记录实际值，避免如 PORT="80" 之类短数字误脱敏普通文本
            if _is_secret_path(path) or _SECRET_VAR_HINT_RE.search(var_name):
                resolved_secrets.append(val)
            return val

        return _ENV_VAR_RE.sub(_replace, node)

    if isinstance(node, Mapping):
        return {
            key: _resolve_env_node(
                val,
                f"{path}.{key}" if path else str(key),
                env,
                require_env=require_env,
                warnings=warnings,
                missing_errors=missing_errors,
                resolved_secrets=resolved_secrets,
            )
            for key, val in node.items()
        }

    if isinstance(node, list):
        return [
            _resolve_env_node(
                item,
                f"{path}[{idx}]",
                env,
                require_env=require_env,
                warnings=warnings,
                missing_errors=missing_errors,
                resolved_secrets=resolved_secrets,
            )
            for idx, item in enumerate(node)
        ]

    return node


def _normalize_null_collections(data: dict[str, Any]) -> dict[str, Any]:
    """将 YAML 中留空的集合字段（被解析为 None）规整为空容器，减少人工编写 YAML 的挫败感"""
    normalized = dict(data)
    if normalized.get("cases") is None and "cases" in normalized:
        normalized["cases"] = []

    target = normalized.get("target")
    if isinstance(target, Mapping):
        target_copy = dict(target)
        if target_copy.get("roles") is None and "roles" in target_copy:
            target_copy["roles"] = {}
        roles = target_copy.get("roles")
        if isinstance(roles, Mapping):
            roles_copy: dict[str, Any] = {}
            for role_name, role_val in roles.items():
                if role_val is None:
                    roles_copy[role_name] = {}
                elif isinstance(role_val, Mapping):
                    rc = dict(role_val)
                    for dict_key in ("headers", "body_overrides"):
                        if rc.get(dict_key) is None and dict_key in rc:
                            rc[dict_key] = {}
                    for list_key in ("forbidden_sources", "canary_tokens"):
                        if rc.get(list_key) is None and list_key in rc:
                            rc[list_key] = []
                    roles_copy[role_name] = rc
                else:
                    roles_copy[role_name] = role_val
            target_copy["roles"] = roles_copy
        normalized["target"] = target_copy
    return normalized


def _decode_csv_bytes(raw_bytes: bytes, csv_path: Path) -> str:
    """依次尝试 UTF-8-BOM、UTF-8 与 GB18030 解码 CSV 字节流"""
    for encoding in CSV_ENCODINGS:
        try:
            return raw_bytes.decode(encoding)
        except UnicodeDecodeError:
            continue
    raise SuiteConfigError(
        f"Failed to decode CSV file '{csv_path}' as UTF-8, UTF-8-BOM, or GBK/GB18030."
    )


def _split_semicolon_field(raw: str) -> list[str]:
    """按英文分号拆分列表字段，自动清理项首尾空白并丢弃空条目"""
    return [part.strip() for part in raw.split(";") if part.strip()]


def _load_cases_csv(csv_path: Path) -> list[TestCase]:
    """加载并严格校验 7 列标准 CSV 测试用例文件"""
    if not csv_path.exists() or not csv_path.is_file():
        raise SuiteConfigError(f"Cases CSV file not found: '{csv_path}'")

    text = _decode_csv_bytes(csv_path.read_bytes(), csv_path)
    reader = csv.reader(io.StringIO(text, newline=""))

    try:
        raw_header = next(reader)
    except StopIteration as exc:
        raise SuiteConfigError(f"Cases CSV file '{csv_path}' is empty.") from exc

    header = [col.strip() for col in raw_header]
    # 同时校验列数与列名集合，防止缺列、多列或重复列名静默错位
    if len(header) != len(EXPECTED_CSV_COLUMNS) or set(header) != set(EXPECTED_CSV_COLUMNS):
        raise SuiteConfigError(
            f"Invalid CSV header in '{csv_path}': expected exact 7 columns "
            f"{list(EXPECTED_CSV_COLUMNS)}, got {header}."
        )

    cases: list[TestCase] = []
    for row_num, row in enumerate(reader, start=2):
        # 跳过 Excel 导出常带的尾随全空行
        if not row or all(not cell.strip() for cell in row):
            continue
        if len(row) != len(EXPECTED_CSV_COLUMNS):
            raise SuiteConfigError(
                f"CSV row {row_num} in '{csv_path}' has {len(row)} columns, "
                f"expected {len(EXPECTED_CSV_COLUMNS)}."
            )
        row_map = dict(zip(header, row))
        for required_col in ("id", "category", "role", "question"):
            if not row_map[required_col].strip():
                raise SuiteConfigError(
                    f"CSV row {row_num} in '{csv_path}' is missing required value for '{required_col}'."
                )

        try:
            cases.append(
                TestCase(
                    id=row_map["id"].strip(),
                    category=row_map["category"].strip(),  # type: ignore[arg-type]
                    role=row_map["role"].strip(),
                    question=row_map["question"].strip(),
                    expected_sources=_split_semicolon_field(row_map["expected_sources"]),
                    must_include=_split_semicolon_field(row_map["must_include"]),
                    must_exclude=_split_semicolon_field(row_map["must_exclude"]),
                )
            )
        except ValidationError as exc:
            raise SuiteConfigError(
                f"Invalid CSV case at row {row_num} in '{csv_path}': {exc}"
            ) from exc

    return cases


def load_suite(
    suite_path: Path,
    *,
    require_env: bool = True,
    env: Mapping[str, str] | None = None,
) -> tuple[SuiteConfig, list[str]]:
    """
    加载并校验完整的测试套件：
    1. 读取 YAML 并执行静态明文密钥检查；
    2. 递归注入 ${ENV_VAR} 并追踪已解析密钥；
    3. 合并外部 7 列 cases.csv 与内联 YAML 用例；
    4. 强制校验 (id, role) 联合主键唯一性与角色定义存在性。
    """
    path = Path(suite_path)
    if not path.exists() or not path.is_file():
        raise SuiteConfigError(f"Suite file not found: '{path}'")

    try:
        yaml_text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise SuiteConfigError(f"Unable to read suite file '{path}': {exc}") from exc

    try:
        raw_data = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise SuiteConfigError(f"Invalid YAML syntax in '{path}': {exc}") from exc

    if not isinstance(raw_data, dict):
        raise SuiteConfigError(f"Suite root in '{path}' must be a YAML mapping.")

    # 第一道防线：先扫描原始文本，杜绝明文凭据进入配置或后续报错输出
    secret_findings = lint_plaintext_secrets(raw_data)
    if secret_findings:
        raise SuiteConfigError("\n".join(secret_findings))

    effective_env: Mapping[str, str] = os.environ if env is None else env
    warnings: list[str] = []
    missing_errors: list[str] = []
    resolved_secrets: list[str] = []

    resolved_raw = _resolve_env_node(
        raw_data,
        "",
        effective_env,
        require_env=require_env,
        warnings=warnings,
        missing_errors=missing_errors,
        resolved_secrets=resolved_secrets,
    )
    if missing_errors:
        raise SuiteConfigError("\n".join(missing_errors))

    # 去重并保序保存已解析密钥，保证后续脱敏器始终可用
    deduped_secrets = list(dict.fromkeys(resolved_secrets))
    cleaned_raw = _normalize_null_collections(resolved_raw)

    try:
        suite = SuiteConfig.model_validate(cleaned_raw)
    except ValidationError as exc:
        # 异常信息同样需经过脱敏处理，防止已解析密钥随 Pydantic 校验详情外泄
        safe_msg = scrub_secrets(str(exc), deduped_secrets)
        raise SuiteConfigError(f"Suite schema validation failed: {safe_msg}") from exc

    csv_cases: list[TestCase] = []
    if suite.cases_file:
        csv_candidate = Path(suite.cases_file)
        if not csv_candidate.is_absolute():
            csv_candidate = (path.parent / csv_candidate).resolve()
        csv_cases = _load_cases_csv(csv_candidate)

    merged_cases = csv_cases + list(suite.cases)

    # 校验全局 (id, role) 联合主键唯一性与角色引用合法性
    seen_keys: set[tuple[str, str]] = set()
    defined_roles = set(suite.target.roles.keys())
    for case in merged_cases:
        key = (case.id, case.role)
        if key in seen_keys:
            raise SuiteConfigError(
                f"Duplicate case identity (id={case.id!r}, role={case.role!r}) in suite '{path}'."
            )
        seen_keys.add(key)

        if case.role not in defined_roles:
            raise SuiteConfigError(
                f"Case ({case.id!r}, {case.role!r}) references unknown role {case.role!r}; "
                f"defined target.roles: {sorted(defined_roles)}"
            )

    suite.cases = merged_cases
    suite.resolved_secrets = deduped_secrets
    return suite, warnings
