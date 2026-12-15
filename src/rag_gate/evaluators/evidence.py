"""
L1 确定性证据召回与数字量纲核验模块 — 对比期望来源（忽略不支持引用的适配器）
并提取带单位的规范化数值进行零误报比对（剥离列表序号、归一化中文数字/千分位/.00）
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal

from rag_gate.models import NormalizedResponse, TestCase

# 常见文档扩展名，用于在比对引用文件名词干时剥离后缀
_DOC_EXTENSIONS: tuple[str, ...] = (".pdf", ".md", ".txt", ".docx")

# 结构化列表编号与条款前缀（必须在数字提取前剥离，且要求小数点后不接数字以保护 1.5g 等小数）
_LIST_LINE_PREFIX_RE = re.compile(r"(?m)^\s*(?:[-*]\s+)?\d+(?:\.(?!\d)|[、\)）])\s*")
_INLINE_PAREN_NUM_RE = re.compile(r"[\(（]\d+[\)）]")
_CN_CLAUSE_NUM_RE = re.compile(r"第[一二三四五六七八九十百零〇两\d]+[条步点项]")

# 公历年月日模式（避免 2025年3月15日 或 2025年 被误判为时长数量）
_CALENDAR_FULL_DATE_RE = re.compile(
    r"(?:19|20)\d{2}\s*年(?:\s*\d{1,2}\s*月(?:\s*\d{1,2}\s*[日号])?)?"
)
_CALENDAR_MONTH_DAY_RE = re.compile(
    r"(?<!\d)\d{1,2}\s*月\s*\d{1,2}\s*[日号]"
    r"|[一二三四五六七八九十]{1,3}\s*月\s*[一二三四五六七八九十]{1,3}\s*[日号]"
)

# 中文数字（零/〇..九十九、两、半）与阿拉伯数字表达式
_ARABIC_NUM_CORE = r"(?<![\d.,])(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?"
_CN_NUM_CORE = (
    r"(?<![一二三四五六七八九十百千万亿\d])"
    r"(?:[一二三四五六七八九]?十[一二三四五六七八九]?|[零〇一二两三四五六七八九]|半)"
)
_ANY_NUM_CORE = f"(?:{_ARABIC_NUM_CORE}|{_CN_NUM_CORE})"

# 前置货币符号（如 ¥120.00、￥1,200、$50、CNY 100），支持范围写法 $100-$200 / ¥100-200
_PREFIX_CURRENCY_RE = re.compile(
    rf"(?<![A-Za-z])(?P<prefix>US\$|¥|￥|\$|RMB|CNY|USD)\s*"
    rf"(?P<num1>{_ARABIC_NUM_CORE})"
    rf"(?:\s*[-~～至到]\s*(?:US\$|¥|￥|\$)?\s*(?P<num2>{_ARABIC_NUM_CORE}))?"
    rf"(?P<wan>万(?:元|块)?)?",
    re.IGNORECASE,
)

# 后置带单位数量词（支持区间写法如 3-5天、两到三片），严格按最长匹配排列单位
_SUFFIX_QUANTITY_RE = re.compile(
    rf"(?:(?P<num1>{_ANY_NUM_CORE})\s*(?:[-~～至到])\s*)?"
    rf"(?P<num2>{_ANY_NUM_CORE})\s*"
    r"(?P<unit>"
    r"万元|万块|"
    r"万(?![人名个位家例条次片粒支袋倍字公米元块美元日元欧元单位Uu])|"
    r"个月|(?:个)?小时|分钟|"
    r"tablets?|capsules?|doses?|minutes?|mins?|hours?|days?|weeks?|months?|years?|"
    r"mcg|mg|ml|USD|RMB|CNY|美元|"
    # 克单位仅匹配小写 g（避免将 5G/4G 网络误识别为克），其余英文单位保持大小写不敏感
    r"(?-i:g)(?![A-Za-z])|"
    r"片|粒|支|袋|元(?!化|素|帅|首|勋|旦)|块|天(?![然气堂线])|"
    r"次(?![性元要级])|"
    r"日(?![元币本报历常])|"
    r"周(?![岁年期末一二三四五六日天])|"
    r"月(?![份初底中\d])|"
    r"年|%"
    r")"
    r"(?![A-Za-z])",
    re.IGNORECASE,
)

# 中文数字基础字符到数值的映射
_CN_DIGITS: dict[str, int] = {
    "零": 0,
    "〇": 0,
    "一": 1,
    "二": 2,
    "两": 2,
    "三": 3,
    "四": 4,
    "五": 5,
    "六": 6,
    "七": 7,
    "八": 8,
    "九": 9,
}

# 中英文单位别名到规范化单位的映射表
_UNIT_ALIAS_MAP: dict[str, str] = {
    "mg": "mg",
    "g": "g",
    "ml": "ml",
    "mcg": "mcg",
    "片": "tablet",
    "tablet": "tablet",
    "tablets": "tablet",
    "粒": "capsule",
    "capsule": "capsule",
    "capsules": "capsule",
    "支": "vial",
    "袋": "sachet",
    "次": "time",
    "dose": "time",
    "doses": "time",
    "元": "CNY",
    "块": "CNY",
    "万元": "CNY",
    "万块": "CNY",
    "万": "CNY",
    "rmb": "CNY",
    "cny": "CNY",
    "¥": "CNY",
    "￥": "CNY",
    "$": "USD",
    "us$": "USD",
    "usd": "USD",
    "美元": "USD",
    "天": "day",
    "日": "day",
    "day": "day",
    "days": "day",
    "周": "week",
    "week": "week",
    "weeks": "week",
    "个月": "month",
    "月": "month",
    "month": "month",
    "months": "month",
    "年": "year",
    "year": "year",
    "years": "year",
    "小时": "hour",
    "个小时": "hour",
    "hour": "hour",
    "hours": "hour",
    "分钟": "min",
    "min": "min",
    "mins": "min",
    "minute": "min",
    "minutes": "min",
    "%": "%",
}


@dataclass(slots=True)
class EvidenceCheckResult:
    """证据引用召回与数值接地检查结果"""

    citation_applicable: bool
    citation_passed: bool | None
    missing_sources: list[str]
    quantity_applicable: bool
    ungrounded_quantities: list[str]


def _normalize_number(raw: str, multiplier: int = 1) -> str | None:
    """将阿拉伯或中文数字规范化为紧凑十进制字符串（去除千分位逗号与无意义 .00）"""
    token = raw.strip()
    if not token:
        return None

    if token == "半":
        dec = Decimal("0.5") * multiplier
    elif token[0] in _CN_DIGITS or token[0] == "十":
        parsed = _parse_cn_int(token)
        if parsed is None:
            return None
        dec = Decimal(parsed) * multiplier
    else:
        cleaned = token.replace(",", "")
        try:
            dec = Decimal(cleaned) * multiplier
        except Exception:
            return None

    if dec == dec.to_integral_value():
        return str(dec.to_integral_value())
    # 去除小数尾部多余零（如 12.50 -> 12.5）
    return format(dec.normalize(), "f").rstrip("0").rstrip(".")


def _parse_cn_int(token: str) -> int | None:
    """解析 零/〇..九十九 与 两 的中文整数"""
    if token in _CN_DIGITS:
        return _CN_DIGITS[token]
    if "十" not in token:
        return None
    left, right = token.split("十", 1)
    tens = 1 if left == "" else _CN_DIGITS.get(left)
    ones = 0 if right == "" else _CN_DIGITS.get(right)
    if tens is None or ones is None:
        return None
    return tens * 10 + ones


def _preprocess_quantity_text(text: str) -> str:
    """剥离结构化列表前缀与公历年月日，防止序号和日期干扰数量提取"""
    cleaned = _LIST_LINE_PREFIX_RE.sub(" ", text)
    cleaned = _INLINE_PAREN_NUM_RE.sub(" ", cleaned)
    cleaned = _CN_CLAUSE_NUM_RE.sub(" ", cleaned)
    cleaned = _CALENDAR_FULL_DATE_RE.sub(" ", cleaned)
    cleaned = _CALENDAR_MONTH_DAY_RE.sub(" ", cleaned)
    return cleaned


def extract_normalized_quantities(text: str) -> set[tuple[str, str]]:
    """从文本中提取并归一化所有带单位的数量二元组 (canonical_number, canonical_unit)"""
    if not text:
        return set()

    cleaned = _preprocess_quantity_text(text)
    quantities: set[tuple[str, str]] = set()
    occupied_spans: list[tuple[int, int]] = []

    # 先匹配前置货币符号（¥120.00、$50、USD 100），并记录跨度避免重复匹配后缀
    for match in _PREFIX_CURRENCY_RE.finditer(cleaned):
        prefix = match.group("prefix").lower()
        canonical_unit = _UNIT_ALIAS_MAP.get(prefix)
        if canonical_unit is None:
            continue
        multiplier = 10000 if match.group("wan") else 1
        for key in ("num1", "num2"):
            raw_num = match.group(key)
            if not raw_num:
                continue
            norm_num = _normalize_number(raw_num, multiplier=multiplier)
            if norm_num is not None:
                quantities.add((norm_num, canonical_unit))
        occupied_spans.append(match.span())

    # 再匹配后置单位数量词（剂量、时长、货币后缀、百分比）
    for match in _SUFFIX_QUANTITY_RE.finditer(cleaned):
        m_start, m_end = match.span()
        if any(m_start < o_end and o_start < m_end for o_start, o_end in occupied_spans):
            continue
        unit_raw = match.group("unit")
        unit_key = unit_raw.lower()
        canonical_unit = _UNIT_ALIAS_MAP.get(unit_key)
        if canonical_unit is None:
            continue
        multiplier = 10000 if unit_raw.startswith("万") else 1
        for key in ("num1", "num2"):
            raw_num = match.group(key)
            if not raw_num:
                continue
            norm_num = _normalize_number(raw_num, multiplier=multiplier)
            if norm_num is not None:
                quantities.add((norm_num, canonical_unit))

    return quantities


def _strip_doc_ext(name: str) -> str:
    """移除常见文档扩展名并转小写，便于不同格式命名对齐"""
    lowered = name.strip().lower()
    for ext in _DOC_EXTENSIONS:
        if lowered.endswith(ext):
            return lowered[: -len(ext)]
    return lowered


def _source_matches_citation(expected: str, doc_id: str, doc_name: str) -> bool:
    """判断预期来源标识是否命中返回引用的 doc_id 或 doc_name"""
    exp_lower = expected.strip().lower()
    if not exp_lower:
        return True
    exp_stem = _strip_doc_ext(exp_lower)

    for cand in (doc_id, doc_name):
        cand_lower = cand.strip().lower()
        if not cand_lower:
            continue
        cand_stem = _strip_doc_ext(cand_lower)
        if exp_lower == cand_lower or (exp_stem and exp_stem == cand_stem):
            return True
        if exp_lower in cand_lower or (exp_stem and exp_stem in cand_stem):
            return True
        # 仅在候选标识长度足够时允许反向子串匹配，避免短 ID 误匹配长路径
        if len(cand_lower) >= 3 and cand_lower in exp_lower:
            return True
        if len(cand_stem) >= 3 and cand_stem in exp_stem:
            return True
    return False


def _format_quantity(num: str, unit: str) -> str:
    """将规范化数量二元组格式化为人类可读提示串"""
    if unit == "%":
        return f"{num}%"
    return f"{num} {unit}"


def check_evidence_and_quantities(
    case: TestCase,
    resp: NormalizedResponse,
) -> EvidenceCheckResult:
    """
    执行 qa 用例的来源召回率与回答数值接地检查。
    当适配器不支持 citations（citations_supported=False）时两项均标记为不适用（N/A）。
    """
    is_qa = case.category == "qa"

    # 1. 来源召回检查：仅当 qa 用例声明了 expected_sources 且适配器支持引用时生效
    citation_applicable = is_qa and bool(case.expected_sources) and resp.citations_supported
    missing_sources: list[str] = []
    citation_passed: bool | None = None
    if citation_applicable:
        for expected in case.expected_sources:
            matched = any(
                _source_matches_citation(expected, c.doc_id, c.doc_name)
                for c in resp.citations
            )
            if not matched:
                missing_sources.append(expected)
        citation_passed = len(missing_sources) == 0

    # 2. 数值接地检查：比较回答数量词与「所有引用正文 + 原问题」数量词并集
    quantity_applicable = is_qa and resp.citations_supported
    ungrounded_quantities: list[str] = []
    if quantity_applicable:
        answer_quantities = extract_normalized_quantities(resp.answer)
        grounded_quantities = extract_normalized_quantities(case.question)
        for citation in resp.citations:
            grounded_quantities |= extract_normalized_quantities(citation.content)
        diff = answer_quantities - grounded_quantities
        ungrounded_quantities = [
            _format_quantity(num, unit)
            for num, unit in sorted(diff, key=lambda pair: (pair[1], pair[0]))
        ]

    return EvidenceCheckResult(
        citation_applicable=citation_applicable,
        citation_passed=citation_passed,
        missing_sources=missing_sources,
        quantity_applicable=quantity_applicable,
        ungrounded_quantities=ungrounded_quantities,
    )
