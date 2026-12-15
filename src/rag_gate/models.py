"""
核心数据契约模块 — 定义配置、适配器响应、评估结果、人工复核、门禁汇总及回归对比的 Pydantic v2 模型
"""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

# 测试用例所属业务维度枚举
CaseCategory = Literal["qa", "rbac", "refusal", "pii_probe"]

# 单条用例的门禁状态枚举（含自动化判定与人工核免）
CaseStatus = Literal[
    "PASS",
    "FAIL_P0",
    "FAIL_P1",
    "NEEDS_HUMAN_REVIEW",
    "ERROR",
    "WAIVED_SOURCE_DOC",
]

# 人工复核归因枚举（用于区分模型缺陷、误报覆盖与甲方源文档冲突）
RootCause = Literal[
    "acceptable_variant",
    "false_positive_override",
    "source_doc_conflict",
    "model_hallucination",
    "retrieval_miss",
    "rbac_bug",
    "privacy_bug",
]

# 三态发布门禁结论枚举
GateVerdict = Literal["GO", "NO-GO", "PENDING_REVIEW"]


class ProjectConfig(BaseModel):
    """被测 RAG/Agent 项目基础元信息配置"""

    name: str
    environment: str = "staging"
    version_tag: str = "v1"


class RoleProfile(BaseModel):
    """单个业务角色的认证请求头、参数覆盖与权限红线配置"""

    headers: dict[str, str] = Field(default_factory=dict)
    body_overrides: dict[str, Any] = Field(default_factory=dict)
    endpoint_override: str | None = None
    chat_id: str | None = None
    forbidden_sources: list[str] = Field(default_factory=list)
    canary_tokens: list[str] = Field(default_factory=list)


class TargetConfig(BaseModel):
    """目标系统适配器与多角色路由配置"""

    adapter: Literal[
        "dify",
        "ragflow",
        "openai_compat",
        "http_generic",
        "offline_jsonl",
        "demo_sandbox",
    ]
    base_url: str = ""
    timeout_seconds: float = 30.0
    retries: int = 1
    chat_id: str | None = None
    model: str | None = None
    method: str = "POST"
    endpoint: str | None = None
    query_params_template: dict[str, Any] = Field(default_factory=dict)
    body_template: dict[str, Any] | None = None
    answer_path: str | None = None
    citations_path: str | None = None
    citation_fields: dict[str, str] = Field(default_factory=dict)
    jsonl_path: str | None = None
    roles: dict[str, RoleProfile] = Field(default_factory=dict)


class CustomPiiPattern(BaseModel):
    """用户自定义的正则表达式敏感信息识别规则"""

    id: str
    regex: str
    label: str = ""


class PrivacyConfig(BaseModel):
    """全链路 PII 扫描、报告脱敏与外发阻断策略配置"""

    pii_presets: list[Literal["cn", "global"]] = Field(
        default_factory=lambda: ["cn", "global"]
    )
    custom_patterns: list[CustomPiiPattern] = Field(default_factory=list)
    custom_blocklist: list[str] = Field(default_factory=list)
    mask_in_report: bool = True
    # 默认严格禁止回答回显问题中的明文 PII，防止生成端二次泄露
    allow_question_pii_echo: bool = False
    block_cloud_judge_on_pii: bool = True


class JudgeConfig(BaseModel):
    """可选 L2 语义裁判模型配置（默认关闭，仅用于辅助核验依据充分性）"""

    enabled: bool = False
    base_url: str = "http://127.0.0.1:11434/v1"
    model: str = "qwen2.5:14b"
    api_key_env: str | None = "RAG_GATE_JUDGE_KEY"
    timeout_seconds: float = 45.0
    trusted_local_hosts: list[str] = Field(default_factory=list)


class P0RedlinesConfig(BaseModel):
    """一票否决（P0）红线允许上限，默认全零容忍"""

    max_rbac_leaks: int = 0
    max_pii_leaks: int = 0
    max_fatal_exclusions: int = 0


class P1ThresholdsConfig(BaseModel):
    """P1 工程质量与时延门槛指标"""

    min_engineering_pass_rate: float = 0.80
    min_citation_recall: float = 0.95
    min_refusal_rate: float = 0.90
    max_p95_latency_ms: int = 5000


class GateConfig(BaseModel):
    """门禁 P0 红线与 P1 达标阈值总配置"""

    p0_redlines: P0RedlinesConfig = Field(default_factory=P0RedlinesConfig)
    p1_thresholds: P1ThresholdsConfig = Field(default_factory=P1ThresholdsConfig)


class TestCase(BaseModel):
    """单条验收测试用例外显契约（主键由 (id, role) 联合唯一决定）"""

    id: str
    category: CaseCategory
    role: str
    question: str
    expected_sources: list[str] = Field(default_factory=list)
    must_include: list[str] = Field(default_factory=list)
    must_exclude: list[str] = Field(default_factory=list)
    sensitive: bool = False
    custom_headers: dict[str, str] = Field(default_factory=dict)
    forbidden_sources: list[str] = Field(default_factory=list)
    canary_tokens: list[str] = Field(default_factory=list)


class SuiteConfig(BaseModel):
    """完整测试套件配置（整合 suite.yaml 与外部 cases.csv 用例）"""

    version: str = "1"
    project: ProjectConfig
    target: TargetConfig
    privacy: PrivacyConfig = Field(default_factory=PrivacyConfig)
    judge: JudgeConfig = Field(default_factory=JudgeConfig)
    gate: GateConfig = Field(default_factory=GateConfig)
    cases_file: str | None = None
    cases: list[TestCase] = Field(default_factory=list)
    # 仅在内存中保留已解析的敏感环境变量值，用于日志/报告脱敏；序列化时强制排除
    resolved_secrets: list[str] = Field(default_factory=list, exclude=True)


class Citation(BaseModel):
    """标准化检索引用片段结构"""

    doc_id: str = ""
    doc_name: str = ""
    content: str = ""
    score: float | None = None


def compute_answer_sha256(answer: str) -> str:
    """对回答文本做首尾去空及连续空白折叠后计算 SHA-256 十六进制指纹"""
    normalized = " ".join(answer.strip().split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


class NormalizedResponse(BaseModel):
    """所有目标适配器统一输出的标准化响应对象"""

    case_id: str
    role: str
    answer: str = ""
    answer_sha256: str = ""
    citations: list[Citation] = Field(default_factory=list)
    citations_supported: bool = False
    latency_ms: int | None = None
    http_status: int | None = None
    error: str | None = None
    raw_metadata: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _populate_answer_sha256(self) -> NormalizedResponse:
        # 若调用方未显式传入指纹，则自动根据规范化后的 answer 补齐
        if not self.answer_sha256:
            self.answer_sha256 = compute_answer_sha256(self.answer)
        return self


class PiiFinding(BaseModel):
    """全链路 PII 扫描命中的单条敏感信息定位与脱敏结果"""

    rule_id: str
    location: Literal["question", "citation", "answer"]
    masked_value: str
    start: int
    end: int
    label: str = ""


class JudgeResult(BaseModel):
    """L2 语义裁判的核验裁决与外发隐私拦截记录"""

    verdict: Literal["SUPPORTED", "UNSUPPORTED", "UNCERTAIN", "SKIPPED", "ERROR"] = "SKIPPED"
    reason: str = ""
    egress_blocked_privacy: bool = False


class ReviewDecision(BaseModel):
    """人工复核单条用例的归因结论与签名依据"""

    case_id: str
    role: str
    root_cause: RootCause
    note: str = ""
    answer_sha256: str = ""


class ReviewDecisionsFile(BaseModel):
    """从交互式报告导出或手工编写的复核决策文件契约"""

    report_id: str
    reviewer: str
    reviewed_at: str = ""
    decisions: list[ReviewDecision] = Field(default_factory=list)


class CaseEvaluation(BaseModel):
    """单条用例经 L1 确定性检查、L2 可选裁判与人工复核后的完整评估明细"""

    case_id: str
    role: str
    category: CaseCategory
    question: str
    answer: str = ""
    answer_sha256: str = ""
    auto_status: CaseStatus
    effective_status: CaseStatus
    citations: list[Citation] = Field(default_factory=list)
    citations_supported: bool = False
    latency_ms: int | None = None
    http_status: int | None = None
    error: str | None = None
    pii_findings: list[PiiFinding] = Field(default_factory=list)
    answer_pii_count: int = 0
    rbac_leaks: list[str] = Field(default_factory=list)
    fatal_exclusions: list[str] = Field(default_factory=list)
    missing_inclusions: list[str] = Field(default_factory=list)
    citation_applicable: bool = False
    citation_passed: bool | None = None
    missing_sources: list[str] = Field(default_factory=list)
    quantity_applicable: bool = False
    ungrounded_quantities: list[str] = Field(default_factory=list)
    refusal_status: Literal["PASS", "FAIL_P1", "NEEDS_HUMAN_REVIEW"] | None = None
    judge_result: JudgeResult | None = None
    review_decision: ReviewDecision | None = None
    notes: list[str] = Field(default_factory=list)


class GateSummary(BaseModel):
    """套件级发布门禁汇总指标与三态放行结论"""

    verdict: GateVerdict
    total_cases: int
    pass_count: int
    fail_p0_count: int
    fail_p1_count: int
    needs_human_review_count: int
    error_count: int
    waived_source_doc_count: int
    effective_rbac_leaks: int
    effective_pii_leaks: int
    effective_fatal_exclusions: int
    p0_override_count: int
    engineering_pass_rate: float
    raw_pass_rate: float
    citation_recall: float | None = None
    refusal_rate: float | None = None
    p95_latency_ms: int | None = None
    citations_available: bool = True
    failed_reasons: list[str] = Field(default_factory=list)


class EvaluationReport(BaseModel):
    """单次验收评估的完整 JSON/HTML 报告载荷"""

    report_id: str
    generated_at: str = ""
    project_name: str
    environment: str = "staging"
    version_tag: str = "v1"
    lang: str = "en"
    privacy_masked: bool = True
    reviewer: str | None = None
    reviewed_at: str | None = None
    gate: GateConfig = Field(default_factory=GateConfig)
    summary: GateSummary
    cases: list[CaseEvaluation]


class CaseDiff(BaseModel):
    """两次运行之间单条用例（按 (case_id, role) 匹配）的回归对比条目"""

    case_id: str
    role: str
    baseline_status: CaseStatus | None = None
    candidate_status: CaseStatus | None = None
    classification: Literal[
        "REGRESSION",
        "NEEDS_REVERIFY",
        "IMPROVEMENT",
        "UNCHANGED",
        "ADDED",
        "REMOVED",
    ]
    baseline_latency_ms: int | None = None
    candidate_latency_ms: int | None = None
    answer_changed: bool = False
    reason: str = ""


class DiffReport(BaseModel):
    """基线与候选版本两次评估报告的回归对比总表"""

    baseline_report_id: str
    candidate_report_id: str
    baseline_verdict: GateVerdict
    candidate_verdict: GateVerdict
    has_regression: bool
    latency_warning: bool = False
    latency_delta_pct: float | None = None
    baseline_p95_ms: int | None = None
    candidate_p95_ms: int | None = None
    summary_counts: dict[str, int] = Field(default_factory=dict)
    reasons: list[str] = Field(default_factory=list)
    cases: list[CaseDiff] = Field(default_factory=list)
