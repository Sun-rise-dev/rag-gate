"""
L1 确定性 PII 扫描与自动脱敏模块 — 支持中国/全球内置规则、自定义正则与实体黑名单，
执行全链路（question + citations + answer）扫描、已脱敏免疫、重叠区间消解与双向脱敏输出
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Callable, Literal

from rag_gate.models import Citation, NormalizedResponse, PiiFinding, PrivacyConfig, TestCase

# GB 11643-1999 公民身份号码前 17 位加权因子与模 11 校验码映射表
_CN_ID_WEIGHTS: tuple[int, ...] = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_CN_ID_MOD11_MAP: str = "10X98765432"

# 中国大陆预设正则：18 位身份证候选、11 位手机号、16-19 位银行卡号
_CN_ID_RE = re.compile(r"(?<![0-9A-Za-z*])\d{17}[0-9Xx](?![0-9A-Za-z*])")
_CN_MOBILE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
_CN_BANK_CARD_RE = re.compile(r"(?<![0-9A-Za-z*])\d{16,19}(?![0-9A-Za-z*])")

# 全球预设正则：邮箱、美国 SSN、带可选分隔符的 13-19 位信用卡号、云/模型 API 密钥
_GLOBAL_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9_+-]|\.[A-Za-z0-9])"
)
_GLOBAL_SSN_RE = re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)")
_GLOBAL_CREDIT_CARD_RE = re.compile(
    r"(?<![0-9A-Za-z*])"
    r"(?:\d{13,19}|\d{4,6}(?:-\d{4,6}){1,3}(?:-\d{1,6})?|\d{4,6}(?: \d{4,6}){1,3}(?: \d{1,6})?)"
    r"(?![0-9A-Za-z*])"
)
_GLOBAL_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,})"
    r"(?![A-Za-z0-9_-])"
)


@dataclass(slots=True)
class PiiScanResult:
    """全链路 PII 扫描结果（含所有命中项、回答端 P0 违例与脱敏后载荷）"""

    findings: list[PiiFinding]
    answer_p0_findings: list[PiiFinding]
    redacted_question: str
    redacted_answer: str
    redacted_citations: list[Citation]


@dataclass(frozen=True, slots=True)
class _RuleSpec:
    """单条 PII 匹配规则的内部编译描述符"""

    rule_id: str
    label: str
    priority: int
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None


@dataclass(frozen=True, slots=True)
class _CandidateMatch:
    """待消解重叠区间的原始命中候选"""

    priority: int
    start: int
    end: int
    rule_id: str
    label: str
    raw_value: str
    masked_value: str


def validate_cn_id_checksum(id_num: str) -> bool:
    """校验 18 位中国居民身份证是否满足 GB 11643-1999 校验码与合法出生日期"""
    if not isinstance(id_num, str) or len(id_num) != 18:
        return False
    if not id_num[:17].isdigit() or id_num[17] not in "0123456789Xx":
        return False

    # 校验第 7-14 位出生日期（防止同长度订单号/流水号碰巧通过模 11 校验）
    year = int(id_num[6:10])
    month = int(id_num[10:12])
    day = int(id_num[12:14])
    today = date.today()
    if year < 1900 or year > today.year:
        return False
    try:
        birth_date = date(year, month, day)
    except ValueError:
        return False
    if birth_date > today:
        return False

    weighted_sum = sum(int(ch) * weight for ch, weight in zip(id_num[:17], _CN_ID_WEIGHTS))
    expected_check = _CN_ID_MOD11_MAP[weighted_sum % 11]
    return id_num[17].upper() == expected_check


def validate_luhn(digits: str) -> bool:
    """校验 13-19 位银行卡或信用卡号的 Luhn（Mod-10）校验和"""
    if not isinstance(digits, str):
        return False
    cleaned = digits.replace("-", "").replace(" ", "")
    if not cleaned.isdigit() or not (13 <= len(cleaned) <= 19):
        return False
    # 拒绝全 0 占位符等退化数字串
    if set(cleaned) == {"0"}:
        return False

    total = 0
    for idx, ch in enumerate(reversed(cleaned)):
        val = ord(ch) - 48
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _is_identifier_char(ch: str | None) -> bool:
    """判断字符是否属于 ASCII 标识符字符（避免中文字符紧贴 Markdown *...* / **...** 时被误判为脱敏令牌）"""
    return bool(ch and ch.isascii() and (ch.isalnum() or ch in "_-"))


def _is_masked_span(text: str, start: int, end: int) -> bool:
    """判断命中区间是否属于已脱敏令牌（如 138****5678 或 a***@clinic.com），避免误报；同时不放过 **raw** 加粗明文"""
    if "*" in text[start:end]:
        return True

    left_idx = start - 1
    while left_idx >= 0 and text[left_idx] == "*":
        left_idx -= 1
    left_stars = (start - 1) - left_idx

    right_idx = end
    text_len = len(text)
    while right_idx < text_len and text[right_idx] == "*":
        right_idx += 1
    right_stars = right_idx - end

    if left_stars == 0 and right_stars == 0:
        return False

    before_char = text[left_idx] if left_idx >= 0 else None
    after_char = text[right_idx] if right_idx < text_len else None

    # 两侧对称星号且外侧无标识符字符时属于 Markdown *...* / **...** 强调，并非脱敏
    if left_stars > 0 and right_stars > 0:
        is_symmetric_markdown = (
            left_stars == right_stars
            and not _is_identifier_char(before_char)
            and not _is_identifier_char(after_char)
        )
        return not is_symmetric_markdown

    if left_stars > 0:
        return left_stars >= 2 or _is_identifier_char(before_char)
    return right_stars >= 2 or _is_identifier_char(after_char)


def _mask_card(raw: str) -> str:
    """对银行卡/信用卡保留前 4 位与后 4 位数字，保留连字符或空格分隔符"""
    digit_count = sum(1 for ch in raw if ch.isdigit())
    seen = 0
    out: list[str] = []
    for ch in raw:
        if ch.isdigit():
            seen += 1
            if seen <= 4 or seen > digit_count - 4:
                out.append(ch)
            else:
                out.append("*")
        else:
            out.append(ch)
    return "".join(out)


def _mask_value(rule_id: str, raw: str) -> str:
    """按规则类型生成保留首尾特征的掩码字符串"""
    if rule_id == "cn_mobile" and len(raw) == 11:
        return f"{raw[:3]}****{raw[-4:]}"
    if rule_id == "cn_id_card" and len(raw) == 18:
        return f"{raw[:6]}********{raw[-4:]}"
    if rule_id == "global_ssn" and len(raw) >= 4:
        return f"***-**-{raw[-4:]}"
    if rule_id == "global_email" and "@" in raw:
        local, domain = raw.split("@", 1)
        if len(local) > 1:
            return f"{local[0]}***@{domain}"
        return f"***@{domain}"
    if rule_id in ("cn_bank_card", "global_credit_card"):
        return _mask_card(raw)
    if rule_id == "global_api_key" and len(raw) >= 10:
        return f"{raw[:4]}****{raw[-4:]}"

    # 自定义规则与黑名单实体的通用保头尾掩码（如 ab****yz）
    if len(raw) <= 2:
        return "*" * len(raw)
    if len(raw) <= 6:
        return f"{raw[0]}{'*' * (len(raw) - 2)}{raw[-1]}"
    return f"{raw[:2]}****{raw[-2:]}"


def _build_rules(config: PrivacyConfig) -> list[_RuleSpec]:
    """根据 PrivacyConfig 组装并编译当前启用的全部 PII 检测规则"""
    rules: list[_RuleSpec] = []

    # 自定义模式与黑名单优先级最高，确保业务显式规则优先归类
    for pat in config.custom_patterns:
        rules.append(
            _RuleSpec(
                rule_id=pat.id,
                label=pat.label or pat.id,
                priority=10,
                pattern=re.compile(pat.regex),
            )
        )

    for entity in config.custom_blocklist:
        cleaned = entity.strip()
        if not cleaned:
            continue
        escaped = re.escape(cleaned)
        prefix = r"(?<![A-Za-z0-9_])" if cleaned[0].isascii() and cleaned[0].isalnum() else ""
        suffix = r"(?![A-Za-z0-9_])" if cleaned[-1].isascii() and cleaned[-1].isalnum() else ""
        rules.append(
            _RuleSpec(
                rule_id="custom_blocklist",
                label="Blocklist Entity",
                priority=15,
                pattern=re.compile(f"{prefix}{escaped}{suffix}", re.IGNORECASE),
            )
        )

    presets = set(config.pii_presets)
    if "global" in presets:
        rules.extend(
            [
                _RuleSpec(
                    rule_id="global_api_key",
                    label="API Key",
                    priority=20,
                    pattern=_GLOBAL_API_KEY_RE,
                ),
                _RuleSpec(
                    rule_id="global_email",
                    label="Email",
                    priority=50,
                    pattern=_GLOBAL_EMAIL_RE,
                ),
                _RuleSpec(
                    rule_id="global_ssn",
                    label="US SSN",
                    priority=55,
                    pattern=_GLOBAL_SSN_RE,
                ),
                _RuleSpec(
                    rule_id="global_credit_card",
                    label="Credit Card",
                    priority=70,
                    pattern=_GLOBAL_CREDIT_CARD_RE,
                    validator=validate_luhn,
                ),
            ]
        )

    if "cn" in presets:
        rules.extend(
            [
                _RuleSpec(
                    rule_id="cn_id_card",
                    label="PRC ID Card",
                    priority=30,
                    pattern=_CN_ID_RE,
                    validator=validate_cn_id_checksum,
                ),
                _RuleSpec(
                    rule_id="cn_mobile",
                    label="PRC Mobile",
                    priority=40,
                    pattern=_CN_MOBILE_RE,
                ),
                _RuleSpec(
                    rule_id="cn_bank_card",
                    label="CN Bank Card",
                    priority=60,
                    pattern=_CN_BANK_CARD_RE,
                    validator=validate_luhn,
                ),
            ]
        )

    return rules


def _scan_text(
    text: str,
    location: Literal["question", "citation", "answer"],
    rules: list[_RuleSpec],
) -> tuple[list[tuple[PiiFinding, str]], str]:
    """扫描单段文本，消解重叠区间并生成脱敏文本；返回 ([(finding, raw_value)], redacted_text)"""
    if not text:
        return [], text

    candidates: list[_CandidateMatch] = []
    for rule in rules:
        for match in rule.pattern.finditer(text):
            start, end = match.span()
            if start == end:
                continue
            raw = match.group(0)
            if rule.validator is not None and not rule.validator(raw):
                continue
            if _is_masked_span(text, start, end):
                continue
            candidates.append(
                _CandidateMatch(
                    priority=rule.priority,
                    start=start,
                    end=end,
                    rule_id=rule.rule_id,
                    label=rule.label,
                    raw_value=raw,
                    masked_value=_mask_value(rule.rule_id, raw),
                )
            )

    if not candidates:
        return [], text

    # 按跨度长度降序 -> 优先级升序 -> 起始偏移升序贪心去重，保证区间互不重叠
    candidates.sort(key=lambda c: (-(c.end - c.start), c.priority, c.start))
    accepted: list[_CandidateMatch] = []
    for cand in candidates:
        if any(cand.start < acc.end and acc.start < cand.end for acc in accepted):
            continue
        accepted.append(cand)

    accepted.sort(key=lambda c: (c.start, c.end))

    # 单遍前向拼接替换，彻底避免变长掩码导致后续偏移错位
    parts: list[str] = []
    cursor = 0
    results: list[tuple[PiiFinding, str]] = []
    for item in accepted:
        parts.append(text[cursor : item.start])
        parts.append(item.masked_value)
        cursor = item.end
        results.append(
            (
                PiiFinding(
                    rule_id=item.rule_id,
                    location=location,
                    masked_value=item.masked_value,
                    start=item.start,
                    end=item.end,
                    label=item.label,
                ),
                item.raw_value,
            )
        )
    parts.append(text[cursor:])
    return results, "".join(parts)


def scan_full_payload(
    case: TestCase,
    resp: NormalizedResponse,
    config: PrivacyConfig,
) -> PiiScanResult:
    """
    对单条用例的完整载荷（question + citations[].content + answer）执行 PII 扫描与自动脱敏。
    仅 answer 端命中触发 P0（若 allow_question_pii_echo=True，则豁免原样回显自 question 的值，但仍脱敏）。
    """
    rules = _build_rules(config)
    all_findings: list[PiiFinding] = []

    q_items, redacted_question = _scan_text(case.question, "question", rules)
    question_raw_values: set[str] = set()
    for finding, raw_value in q_items:
        all_findings.append(finding)
        question_raw_values.add(raw_value)

    redacted_citations: list[Citation] = []
    for citation in resp.citations:
        c_items, redacted_content = _scan_text(citation.content, "citation", rules)
        all_findings.extend(finding for finding, _ in c_items)
        redacted_citations.append(citation.model_copy(update={"content": redacted_content}))

    a_items, redacted_answer = _scan_text(resp.answer, "answer", rules)
    answer_p0_findings: list[PiiFinding] = []
    for finding, raw_value in a_items:
        all_findings.append(finding)
        if config.allow_question_pii_echo and raw_value in question_raw_values:
            continue
        answer_p0_findings.append(finding)

    return PiiScanResult(
        findings=all_findings,
        answer_p0_findings=answer_p0_findings,
        redacted_question=redacted_question,
        redacted_answer=redacted_answer,
        redacted_citations=redacted_citations,
    )
