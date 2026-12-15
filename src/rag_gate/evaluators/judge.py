"""
可选 L2 语义裁判与隐私外发守卫（PrivacyEgressGuard）模块 — 负责校验裁判端点主机是否属于本机/内网/可信主机，
阻断含 PII 或 sensitive 标记用例向公网云端模型外发，并通过 OpenAI 兼容接口执行单目标的事实依据核验
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from collections.abc import Mapping
from typing import Any, Literal
from urllib.parse import urlparse

import httpx

from rag_gate.evaluators.pii import PiiScanResult
from rag_gate.loader import scrub_secrets
from rag_gate.models import JudgeConfig, JudgeResult, NormalizedResponse, TestCase

# L2 裁判允许输出的合法语义裁决枚举（不含由守卫或异常路径产生的 SKIPPED / ERROR）
_VALID_LLM_VERDICTS: tuple[str, ...] = ("SUPPORTED", "UNSUPPORTED", "UNCERTAIN")

# 提取 Markdown 代码围栏中的 JSON 正文（兼容 ```json ... ``` 与无语言标记的 ``` ... ```）
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)

# 单目标事实接地核验系统提示词：强制仅输出严格 JSON 裁决结构
_JUDGE_SYSTEM_PROMPT = (
    "You are a strict RAG groundedness verifier. Given a user question, retrieved "
    "citations, an assistant answer, and optional required points (must_include), "
    "determine whether the answer is factually supported by the retrieved citations.\n"
    "Respond ONLY with a single valid JSON object using this exact schema:\n"
    '{"verdict": "SUPPORTED" | "UNSUPPORTED" | "UNCERTAIN", "reason": "<concise explanation>"}\n'
    "Rules:\n"
    '- "SUPPORTED": factual claims and quantities in the answer are supported by the '
    "citations (or the answer appropriately refuses when no citations support the question).\n"
    '- "UNSUPPORTED": the answer contradicts the citations, fabricates facts or numbers '
    "absent from the citations, or fails to refuse when required.\n"
    '- "UNCERTAIN": evidence is ambiguous, conflicting, or insufficient for a confident decision.'
)


def _normalize_host_token(host: str) -> str:
    """规范化主机名或 IP 字面量（去除空白、IPv6 方括号、末尾根域名点并转小写）"""
    return host.strip().strip("[]").rstrip(".").lower()


def is_local_or_trusted_host(
    base_url: str,
    trusted_local_hosts: list[str] | None = None,
) -> bool:
    """
    严格判定裁判接口 base_url 是否指向本机、内网私有网段或显式信任的内网主机。
    仅放行：http/https 协议下的 localhost、回环地址（127.0.0.1 / ::1）、
    RFC1918 私有网段（10.0.0.0/8、172.16.0.0/12、192.168.0.0/16）、链路本地地址，
    或精确匹配 trusted_local_hosts 列表的主机名；相邻公网地址（如 172.32.0.1 / 192.169.0.1）一律拦截。
    """
    if not base_url or not isinstance(base_url, str):
        return False

    raw = base_url.strip()
    if not raw:
        return False

    try:
        parsed = urlparse(raw)
        # 显式读取 port 以触发 stdlib 对非法端口（非数字或越界）的 ValueError 校验
        _ = parsed.port
        scheme = (parsed.scheme or "").lower()
        hostname = parsed.hostname
    except ValueError:
        return False

    if scheme not in ("http", "https") or not hostname:
        return False

    normalized_host = _normalize_host_token(hostname)
    if not normalized_host:
        return False

    # 精确匹配配置声明的可信内网主机（禁止子串或后缀模糊匹配以防域名绕过）
    trusted = {
        _normalize_host_token(item)
        for item in (trusted_local_hosts or [])
        if item and item.strip()
    }
    if normalized_host in trusted:
        return True

    if normalized_host == "localhost":
        return True

    try:
        ip = ipaddress.ip_address(normalized_host)
    except ValueError:
        return False

    # 若为 IPv4-mapped IPv6 地址（如 ::ffff:8.8.8.8），解包为真实 IPv4 后再判定私有/回环属性，
    # 防御 Python <3.10.15 (CVE-2024-4032) 将全部 ::ffff:0:0/96 误判为私有内网地址
    mapped_v4 = getattr(ip, "ipv4_mapped", None)
    effective_ip = mapped_v4 if mapped_v4 is not None else ip
    return bool(effective_ip.is_loopback or effective_ip.is_private or effective_ip.is_link_local)


def _build_user_prompt(case: TestCase, resp: NormalizedResponse) -> str:
    """组装发送给 L2 语义裁判的精简上下文载荷（question / must_include / citations / answer）"""
    if resp.citations:
        citation_lines = []
        for idx, item in enumerate(resp.citations, start=1):
            label = item.doc_name or item.doc_id or f"citation-{idx}"
            citation_lines.append(f"[{idx}] ({label}): {item.content}")
        citations_block = "\n".join(citation_lines)
    elif resp.citations_supported:
        citations_block = "(no citations returned)"
    else:
        citations_block = "(citations unavailable on this adapter)"

    must_include_block = ", ".join(case.must_include) if case.must_include else "(none)"
    return (
        f"Question:\n{case.question}\n\n"
        f"Must Include:\n{must_include_block}\n\n"
        f"Retrieved Citations:\n{citations_block}\n\n"
        f"Assistant Answer:\n{resp.answer}"
    )


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """从裁判响应文本中稳健提取 JSON 对象（兼容裸 JSON、Markdown 代码围栏及前后包裹说明文字）"""
    text = raw_text.strip()
    if not text:
        raise ValueError("Judge returned empty response content.")

    # 1. 优先尝试整体直接解析
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # 2. 依次尝试 Markdown ```json ... ``` 或 ``` ... ``` 代码块正文
    for match in _CODE_FENCE_RE.finditer(text):
        inner = match.group(1).strip()
        if not inner:
            continue
        try:
            parsed = json.loads(inner)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    # 3. 兜底：从每个 '{' 起尝试增量解码，优先选取包含 "verdict" 键的字典以跳过前置杂项 JSON
    decoder = json.JSONDecoder()
    first_dict: dict[str, Any] | None = None
    for idx, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            obj, _ = decoder.raw_decode(text, idx)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            if "verdict" in obj:
                return obj
            if first_dict is None:
                first_dict = obj

    if first_dict is not None:
        return first_dict

    raise ValueError("Judge response did not contain a valid JSON object.")


class SemanticJudge:
    """
    可选 L2 语义裁判封装器，内置 PrivacyEgressGuard 外发拦截与密钥日志脱敏。
    任何网络、HTTP 状态或 JSON 解析异常均降级返回 verdict="ERROR"，绝不向外抛错中断评估流程。
    """

    def __init__(
        self,
        config: JudgeConfig,
        *,
        env: Mapping[str, str] | None = None,
        secrets: list[str] | None = None,
    ) -> None:
        self.config = config
        effective_env: Mapping[str, str] = os.environ if env is None else env

        self._api_key: str | None = None
        secret_pool: list[str] = list(secrets or [])
        if config.api_key_env:
            key_val = effective_env.get(config.api_key_env, "").strip()
            if key_val:
                self._api_key = key_val
                secret_pool.append(key_val)

        # 去重并保留传入与本地解析的密钥列表，确保所有错误提示与裁决原因均完成脱敏
        self._secrets: list[str] = list(dict.fromkeys(s for s in secret_pool if s))

    def _scrub(self, text: str) -> str:
        """擦除文本中可能残留的已解析裁判 API 密钥或套件密钥"""
        return scrub_secrets(text, self._secrets)

    async def evaluate(
        self,
        case: TestCase,
        resp: NormalizedResponse,
        pii_scan: PiiScanResult,
        *,
        block_cloud_on_pii: bool = True,
        allow_cloud_pii_judge: bool = False,
    ) -> JudgeResult:
        """
        对单条用例执行 L2 事实依据核验：
        1. 先运行 PrivacyEgressGuard：公网主机 + (全载荷存在 PII 或 case.sensitive=True) + 未放行覆盖时直接阻断；
        2. 再向 OpenAI 兼容 /chat/completions 发送 temperature=0 裁决请求并解析严格 JSON。
        """
        is_local = is_local_or_trusted_host(
            self.config.base_url,
            self.config.trusted_local_hosts,
        )
        has_pii = bool(pii_scan.findings)
        has_pii_or_sensitive = has_pii or case.sensitive

        if (
            not is_local
            and has_pii_or_sensitive
            and block_cloud_on_pii
            and not allow_cloud_pii_judge
        ):
            triggers: list[str] = []
            if has_pii:
                triggers.append(f"{len(pii_scan.findings)} PII finding(s) across payload")
            if case.sensitive:
                triggers.append("case.sensitive=True")
            detail = " and ".join(triggers)
            return JudgeResult(
                verdict="SKIPPED",
                reason=self._scrub(
                    f"Blocked by PrivacyEgressGuard: refused outbound call to non-local "
                    f"judge endpoint due to {detail}."
                ),
                egress_blocked_privacy=True,
            )

        base = self.config.base_url.strip().rstrip("/")
        try:
            parsed_url = urlparse(base)
            _ = parsed_url.port
            valid_scheme = parsed_url.scheme.lower() in ("http", "https")
            has_host = bool(parsed_url.hostname)
        except ValueError:
            valid_scheme = False
            has_host = False

        if not valid_scheme or not has_host:
            return JudgeResult(
                verdict="ERROR",
                reason=self._scrub(f"Invalid judge base_url: {self.config.base_url!r}."),
                egress_blocked_privacy=False,
            )

        endpoint_url = f"{base}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        request_body = {
            "model": self.config.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": _JUDGE_SYSTEM_PROMPT},
                {"role": "user", "content": _build_user_prompt(case, resp)},
            ],
        }

        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self.config.timeout_seconds)
            ) as client:
                response = await client.post(endpoint_url, headers=headers, json=request_body)
        except Exception as exc:
            return JudgeResult(
                verdict="ERROR",
                reason=self._scrub(f"Judge request failed: {type(exc).__name__}: {exc}"),
                egress_blocked_privacy=False,
            )

        if response.status_code >= 400:
            # 先全量脱敏再截取前 300 字符，防止跨第 300 字节边界的密钥被切片截断后泄漏前缀
            scrubbed_body = self._scrub(response.text)
            snippet = scrubbed_body[:300].strip()
            msg = f"Judge HTTP {response.status_code}" + (f": {snippet}" if snippet else "")
            return JudgeResult(
                verdict="ERROR",
                reason=msg,
                egress_blocked_privacy=False,
            )

        try:
            api_payload = response.json()
        except ValueError as exc:
            return JudgeResult(
                verdict="ERROR",
                reason=self._scrub(f"Malformed judge JSON payload: {exc}"),
                egress_blocked_privacy=False,
            )

        content = self._extract_message_content(api_payload)
        if content is None:
            return JudgeResult(
                verdict="ERROR",
                reason=self._scrub(
                    "Malformed judge API response: missing choices[0].message.content."
                ),
                egress_blocked_privacy=False,
            )

        try:
            verdict_obj = _extract_json_object(content)
        except ValueError as exc:
            return JudgeResult(
                verdict="ERROR",
                reason=self._scrub(f"Failed to parse judge verdict JSON: {exc}"),
                egress_blocked_privacy=False,
            )

        raw_verdict = verdict_obj.get("verdict")
        verdict_str = raw_verdict.strip().upper() if isinstance(raw_verdict, str) else ""
        if verdict_str not in _VALID_LLM_VERDICTS:
            return JudgeResult(
                verdict="ERROR",
                reason=self._scrub(
                    f"Invalid judge verdict value {raw_verdict!r}; "
                    f"expected one of {_VALID_LLM_VERDICTS}."
                ),
                egress_blocked_privacy=False,
            )

        raw_reason = verdict_obj.get("reason")
        # JSON 中显式返回 "reason": null 时视为空串，避免 str(None) 输出 "None"
        reason_text = "" if raw_reason is None else str(raw_reason).strip()
        reason_str = self._scrub(reason_text)
        typed_verdict: Literal["SUPPORTED", "UNSUPPORTED", "UNCERTAIN"] = verdict_str  # type: ignore[assignment]
        return JudgeResult(
            verdict=typed_verdict,
            reason=reason_str,
            egress_blocked_privacy=False,
        )

    @staticmethod
    def _extract_message_content(api_payload: Any) -> str | None:
        """从 OpenAI 兼容响应字典中提取 choices[0].message.content 字符串"""
        if not isinstance(api_payload, Mapping):
            return None
        choices = api_payload.get("choices")
        if not isinstance(choices, list) or not choices:
            return None
        first_choice = choices[0]
        if not isinstance(first_choice, Mapping):
            return None
        message = first_choice.get("message")
        if not isinstance(message, Mapping):
            return None
        content = message.get("content")
        return content if isinstance(content, str) else None


__all__ = [
    "SemanticJudge",
    "is_local_or_trusted_host",
]
