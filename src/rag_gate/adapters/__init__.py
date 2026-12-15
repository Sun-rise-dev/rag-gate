"""
目标系统适配器公共协议与并发执行调度模块 — 定义 TargetAdapter 协议、
HTTP 通用重试与 URL/Header/JSON 合并辅助工具、适配器工厂函数以及并发执行器
"""

from __future__ import annotations

import asyncio
import copy
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from typing import Any, Protocol

import httpx

from rag_gate.models import NormalizedResponse, RoleProfile, SuiteConfig, TargetConfig, TestCase


class TargetAdapter(Protocol):
    """所有目标 RAG/Agent 适配器必须实现的异步单用例调用协议"""

    async def invoke(self, case: TestCase, role: RoleProfile) -> NormalizedResponse:
        """执行单条用例并返回统一结构的标准化响应，禁止向外抛出 HTTP/解析异常"""
        ...


@dataclass(slots=True)
class HttpAttemptResult:
    """HTTP 传输与重试执行后的内部结果载体"""

    payload: Any = None
    http_status: int | None = None
    latency_ms: int = 0
    error: str | None = None


def deep_merge(base: Mapping[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    """递归深度合并两个字典并返回新字典，不修改入参对象"""
    merged: dict[str, Any] = copy.deepcopy(dict(base))
    for key, val in override.items():
        if key in merged and isinstance(merged[key], Mapping) and isinstance(val, Mapping):
            merged[key] = deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


def resolve_url(base_url: str, endpoint: str | None) -> str:
    """拼接基础地址与端点路径；若 endpoint 为完整 http(s) URL 则直接覆盖"""
    target_endpoint = (endpoint or "").strip()
    if target_endpoint.lower().startswith(("http://", "https://")):
        return target_endpoint
    base = base_url.strip().rstrip("/")
    if not target_endpoint:
        return base
    return f"{base}/{target_endpoint.lstrip('/')}"


def merge_headers(role: RoleProfile, case: TestCase) -> dict[str, str]:
    """合并角色默认请求头与用例自定义请求头（按小写键名去重且用例级优先）"""
    merged: dict[str, str] = {}
    key_index: dict[str, str] = {}
    for source in (role.headers, case.custom_headers):
        for key, value in source.items():
            lowered = key.lower()
            if lowered in key_index:
                del merged[key_index[lowered]]
            key_index[lowered] = key
            merged[key] = value
    return merged


def to_float(value: Any) -> float | None:
    """安全将检索得分字段转为 float，忽略布尔值及不可解析文本"""
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


async def send_with_retry(
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    timeout_seconds: float,
    retries: int,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
) -> HttpAttemptResult:
    """
    发送异步 HTTP 请求并在瞬态故障时执行有限重试。
    仅对 TimeoutException、ConnectError 及 HTTP >= 500 触发最多 retries 次重试，
    捕获所有网络、协议与 JSON 解析错误并记录壁钟耗时（毫秒）。
    """
    start = perf_counter()
    normalized_url = url.strip()
    if not normalized_url.lower().startswith(("http://", "https://")):
        return HttpAttemptResult(
            latency_ms=int((perf_counter() - start) * 1000),
            error=f"Invalid or missing target URL: {url!r}",
        )

    max_attempts = 1 + max(0, retries)
    timeout = httpx.Timeout(timeout_seconds)

    async with httpx.AsyncClient(timeout=timeout) as client:
        for attempt in range(max_attempts):
            try:
                response = await client.request(
                    method.upper(),
                    normalized_url,
                    headers=headers,
                    params=params or None,
                    json=json_body,
                )
            except (httpx.TimeoutException, httpx.ConnectError) as exc:
                # 仅在仍有剩余重试配额时重试瞬态超时或连接故障
                if attempt + 1 < max_attempts:
                    continue
                return HttpAttemptResult(
                    latency_ms=int((perf_counter() - start) * 1000),
                    error=f"{type(exc).__name__}: {exc}",
                )
            except (httpx.HTTPError, ValueError) as exc:
                return HttpAttemptResult(
                    latency_ms=int((perf_counter() - start) * 1000),
                    error=f"{type(exc).__name__}: {exc}",
                )

            status = response.status_code
            if status >= 500:
                snippet = response.text[:300].strip()
                err = f"HTTP {status}" + (f": {snippet}" if snippet else "")
                if attempt + 1 < max_attempts:
                    continue
                return HttpAttemptResult(
                    http_status=status,
                    latency_ms=int((perf_counter() - start) * 1000),
                    error=err,
                )

            if status >= 400:
                snippet = response.text[:300].strip()
                err = f"HTTP {status}" + (f": {snippet}" if snippet else "")
                return HttpAttemptResult(
                    http_status=status,
                    latency_ms=int((perf_counter() - start) * 1000),
                    error=err,
                )

            try:
                payload = response.json()
            except ValueError as exc:
                return HttpAttemptResult(
                    http_status=status,
                    latency_ms=int((perf_counter() - start) * 1000),
                    error=f"Malformed JSON response: {exc}",
                )

            return HttpAttemptResult(
                payload=payload,
                http_status=status,
                latency_ms=int((perf_counter() - start) * 1000),
            )

    # 理论上不会到达此处，保留兜底防止静态类型检查告警
    return HttpAttemptResult(
        latency_ms=int((perf_counter() - start) * 1000),
        error="HTTP request failed after exhausting retry budget.",
    )


async def execute_suite(
    suite: SuiteConfig,
    adapter: TargetAdapter,
    *,
    concurrency: int = 4,
) -> list[NormalizedResponse]:
    """以有界并发执行套件内全部用例，并严格保持输出列表与输入 suite.cases 顺序一致"""
    if not suite.cases:
        return []

    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def _run_case(case: TestCase) -> NormalizedResponse:
        async with semaphore:
            role = suite.target.roles.get(case.role) or RoleProfile()
            try:
                return await adapter.invoke(case, role)
            except Exception as exc:
                # 防止第三方或自定义适配器抛错中断整批验收任务
                return NormalizedResponse(
                    case_id=case.id,
                    role=case.role,
                    error=f"Unexpected adapter error: {type(exc).__name__}: {exc}",
                )

    return list(await asyncio.gather(*(_run_case(case) for case in suite.cases)))


def build_adapter(
    target: TargetConfig,
    base_dir: Path | None = None,
    *,
    lang: str = "en",
    scenario: str = "baseline",
) -> TargetAdapter:
    """根据 TargetConfig.adapter 类型实例化对应适配器"""
    if target.adapter == "dify":
        return DifyAdapter(target)
    if target.adapter == "ragflow":
        return RagflowAdapter(target)
    if target.adapter in ("http_generic", "openai_compat"):
        return HttpGenericAdapter(target)
    if target.adapter == "offline_jsonl":
        return OfflineJsonlAdapter(target, base_dir=base_dir)
    if target.adapter == "demo_sandbox":
        return DemoSandboxAdapter(lang=lang, scenario=scenario)  # type: ignore[arg-type]
    raise ValueError(f"Unsupported adapter type: {target.adapter!r}")


# 在公共工具函数定义完成后导入具体适配器，彻底避免子模块循环依赖
from rag_gate.adapters.demo_sandbox import DemoSandboxAdapter  # noqa: E402
from rag_gate.adapters.dify import DifyAdapter  # noqa: E402
from rag_gate.adapters.http_generic import HttpGenericAdapter  # noqa: E402
from rag_gate.adapters.offline_jsonl import OfflineJsonlAdapter  # noqa: E402
from rag_gate.adapters.ragflow import RagflowAdapter  # noqa: E402

__all__ = [
    "DemoSandboxAdapter",
    "DifyAdapter",
    "HttpAttemptResult",
    "HttpGenericAdapter",
    "OfflineJsonlAdapter",
    "RagflowAdapter",
    "TargetAdapter",
    "build_adapter",
    "deep_merge",
    "execute_suite",
    "merge_headers",
    "resolve_url",
    "send_with_retry",
    "to_float",
]
