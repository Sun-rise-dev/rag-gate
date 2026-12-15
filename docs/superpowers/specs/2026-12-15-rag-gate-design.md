# `rag-gate` Design Specification (v1.0)

> **Status**: Ready for User Approval (Builder Check Completed & Reconciled)  
> **Date**: 2026-12-15  
> **Project**: `rag-gate` — Enterprise RAG & Agent Pre-Launch Acceptance and Risk Gate CLI  
> **Repository Path** `[Agent Call]`: `d:\AI-Google\rag-gate`  
> **License** `[Agent Call]`: MIT  

---

## 1. Intent & Why

### Problem
Enterprise teams and Forward Deployed Engineers (FDEs) deploying private RAG / Agent systems (on Dify, RAGFlow, vLLM, Ollama, LiteLLM, or custom gateways) face a sharp gap between **"the service process is running"** and **"the business workflow is safe to launch"**:

- Existing open-source evaluation tools (Ragas, DeepEval, TruLens) are built for ML researchers: they require writing Python code, lean heavily on non-deterministic cloud LLM-as-a-Judge scores (`faithfulness: 0.78`), cannot safely send private medical/enterprise data to public cloud judges, and lack native cross-role permission (RBAC) probing or client-ready acceptance sign-off workflows.
- Conversely, real enterprise delivery failures are predominantly **hard red-line failures** (wrong role retrieving restricted documents, unmasked patient/customer PII leaking in answers, fabricated dosages/amounts not present in source chunks, or legacy source-document contradictions masquerading as model bugs).

### Strategic Goal
Build `rag-gate` as Sunny's second signature open-source project (complementing `skill-guard`, which audits AI skills before installation). Together they form a cohesive personal technical brand around **AI engineering boundaries, pre-launch acceptance standards, and privacy-first private deployment**, serving:
1. Portfolio & technical interview differentiation (defensible domain standards + verifiable FP/FN rigor);
2. Practical reuse by FDEs / implementation consultants / AI deployment engineers;
3. High-signal visual artifacts (live GitHub Pages HTML reports & bilingual demos) suitable for open-source adoption and `xiaosun-studio` content.

---

## 2. Goals, Non-Goals & Anti-Goals

### Goals (v1 Must Deliver)
1. **Zero-LLM Runnable Core**: Complete all four enterprise acceptance dimensions using deterministic L1 rules alone—zero external API keys, zero cloud calls, 100% reproducible results.
2. **Black-Box Multi-Role Integration**: Connect directly to live Dify, RAGFlow, OpenAI-compatible, or arbitrary HTTP endpoints via declarative YAML (with `RoleProfile` supporting per-role headers, body overrides, and endpoint overrides), plus offline JSONL replay.
3. **Strict Boundary Between Rules, AI, and Humans**:
   - L1 deterministic rules enforce hard red lines and normalized evidence checks;
   - L2 optional LLM-as-a-Judge (supporting local Ollama/vLLM or cloud OpenAI-compatible endpoints) performs **one focused task**: groundedness verification (`SUPPORTED / UNSUPPORTED / UNCERTAIN`);
   - Ambiguous findings or L1/L2 disagreements automatically route to `NEEDS_HUMAN_REVIEW`.
4. **Three-State Release Gate & Source-Doc Attribution**:
   - Output `GO` (exit `0`), `NO-GO` (exit `1`), or `PENDING_REVIEW` (exit `2`);
   - Separate verified **Client Source-Document Conflicts (`source_doc_conflict`)** into a dedicated **Client Doc Remediation Checklist**, reporting both Engineering Pass Rate and Raw Pass Rate transparently.
5. **Dual-Exit Interactive Single-File HTML Report**:
   - Zero backend server required; fully offline self-contained HTML;
   - Reviewers can resolve `NEEDS_HUMAN_REVIEW` (or controlled P0 false-positive overrides with mandatory justification) directly in the browser with **instant live recalculation** of gate verdict, KPIs, and remediation checklist—ready to Print/Save PDF on the spot OR export `review-decisions.json` back into `rag-gate review apply` for Git/CI persistence.
6. **Second-Order Privacy Protection by Default**:
   - Full-payload PII scanning (`question` + `citations` + `answer`) with auto-masking in reports/logs by default;
   - Reject plaintext secrets in `suite.yaml` (env-var injection only);
   - Block any case containing PII (in question, citations, or answer) or `sensitive: true` from being sent to non-local cloud L2 Judge endpoints (`PrivacyEgressGuard`).
7. **Low-Friction Adoption & Verifiable Credibility**:
   - Built-in 10-second zero-config bilingual Clinic Demo Sandbox (`rag-gate demo`) + two-run regression comparison (`rag-gate diff`);
   - Dual authoring: `suite.yaml` spine + 7-column `cases.csv` for business stakeholders;
   - Public 30+ adversarial FP/FN regression test fixtures proving deterministic rule accuracy;
   - Bilingual external polish (`README.md` + `README_CN.md`, `--lang en|zh` for HTML reports & Demo Sandbox, `cn` + `global` PII presets).

### Non-Goals (Explicitly Excluded from v1)
- Automatic test-case generation from uploaded PDF/Word/Markdown knowledge bases.
- Prompt-injection / jailbreak red-team attack corpora (belongs to Garak / Promptfoo Redteam, not business acceptance).
- Local web server / SQLite historical dashboard (`rag-gate serve`).
- Native `.xlsx` binary reading/writing (stakeholders export UTF-8/GBK CSV from Excel or Feishu Sheets).
- Translating terminal CLI logs/help strings into Chinese (CLI stays crisp English; i18n concentrates on human-facing deliverables: README, HTML report, Demo Sandbox, and PII presets).
- Runtime inline firewall/proxy middleware (strictly a pre-launch & regression testing gate).

### Anti-Goals (Failure Conditions Even If Code Works)
- **False-Positive Gate Fatigue**: Flagging normal Chinese RAG phrasing (numbered lists `1. 2.`, `三天` vs `3天`, `¥120.00` vs `120元`, already-masked phones `138****5678`) as P0 red-line blockers, causing operators to bypass the gate.
- **Tool-Induced Data Leakage**: Turning the acceptance report or optional LLM Judge call into a secondary leak vector for real client PII or credentials.
- **Developer-Only Friction**: Requiring Python scripting or modifying the client's RAG codebase to run a 40-question acceptance suite.
- **Opaque Academic Scores**: Presenting a single floating-point number (e.g., `0.78`) without clear GO/NO-GO decision rules and actionable failure root causes.

---

## 3. Constraints

- **Runtime**: Python 3.10+, cross-platform (Windows, Linux, macOS).
- **Distribution**: PyPI package runnable via `pip install rag-gate` and zero-install `uvx rag-gate demo`, plus a slim `Dockerfile` for air-gapped enterprise delivery.
- **Dependency Budget**: Keep core runtime to lightweight pure-Python dependencies with zero C-extension build pain:
  - `typer` (CLI + `rich` terminal output), `pydantic>=2` (strict config & contract validation), `pyyaml` (YAML loading), `httpx` (async HTTP client), `jinja2` (auto-escaped HTML report compilation), `jsonpath-ng` (generic HTTP extraction).
- **Offline Integrity**: Generated `report.html` and `diff.html` MUST NOT depend on any external CDN (CSS, JS, fonts, icons all inline) so they open identically on air-gapped intranets and GitHub Pages.
- **Code Style** `[Workspace Rule]`: Source code identifiers, CLI messages, and public APIs in clean English; concise Chinese inline comments explaining key business logic and invariants across all source files.

---

## 4. Architecture Approaches Considered

### Approach 1: Layered Pipeline + Protocol Registry (Selected)
Five unidirectional, loosely coupled stages:
1. `loader`: Parses `suite.yaml` + optional `cases.csv` (UTF-8/UTF-8-BOM/GBK), enforces `(id, role)` composite key uniqueness, injects `${ENV_VAR}`, runs static plaintext-secret lint, validates via Pydantic v2.
2. `adapters`: Uniform `TargetAdapter` protocol (`dify`, `ragflow`, `http_generic` with `openai_compat` preset, `offline_jsonl`, `demo_sandbox`) executing concurrently via `httpx.AsyncClient` and outputting `NormalizedResponse`.
3. `evaluators`: Independent L1 deterministic checker registry (`PiiRedactionChecker`, `RbacLeakChecker`, `EvidenceAndNumericChecker`, `ContentRefusalAndSlaChecker`) + optional L2 single-purpose `SemanticJudge` guarded by `PrivacyEgressGuard`.
4. `gatekeeper`: Applies P0/P1 three-state verdict rules, merges human review decisions (`review apply` + optional `--carry-forward`), computes Engineering vs. Raw pass rates + Client Doc Remediation list, and computes two-run regression `diff`.
5. `reporters`: Emits canonical `report.json` and compiles a zero-CDN interactive single-file `report.html` via Jinja2 with embedded JSON state and `en`/`zh` i18n bundles.

- **Trade-offs**: Adds 6 lightweight pure-Python packages vs. pure stdlib, but buys clear validation errors for non-developer YAML authors, safe auto-escaped HTML templates, robust JSONPath extraction, clean module boundaries for unit testing, and straightforward v1.1 adapter extension (FastGPT/MaxKB/Coze).

### Approach 2: Minimal Stdlib-Only Flat Engine (Rejected)
Drop `pydantic`, `jinja2`, and `jsonpath-ng`; rely on `dataclasses`, manual dotted-path lookup, and Python string templates with only `httpx` + `pyyaml`.
- **Why rejected**: Poor config validation errors hurt non-developer FDE usability; dotted-path lookup breaks on nested citation arrays in real enterprise gateways; hand-interpolating an interactive bilingual HTML workbench invites XSS/escaping bugs and high maintenance cost.

### Approach 3: Plugin Wrapper Over Promptfoo / DeepEval (Rejected)
Implement enterprise rules and report templates as extensions on top of Promptfoo or DeepEval.
- **Why rejected**: Forces heavy upstream runtime dependencies and dual config mental models; makes first-class privacy egress interception, three-state exit codes (`0/1/2`), live in-HTML review + source-doc attribution awkward to integrate; weakens independent open-source and portfolio identity.

---

## 5. Detailed Design Specification

### 5.1 CLI Command Surface & Exit Codes

| Command | Purpose | Key Options | Exit Codes |
|---|---|---|---|
| `rag-gate demo` | Run built-in zero-config bilingual Clinic RAG sandbox (zero API keys) | `--lang en\|zh`, `--scenario baseline\|hardened` `[Agent Call]`, `--out-dir ./rag-gate-demo` | `0` (GO), `1` (NO-GO), `2` (PENDING_REVIEW) |
| `rag-gate init [DIR]` | Scaffold starter `suite.yaml`, 7-column `cases.csv`, and `.env.example` | `--template dify\|ragflow\|openai\|http\|offline`, `--lang en\|zh` | `0` ok, `3` error |
| `rag-gate validate <suite.yaml>` | Validate YAML/CSV schemas, env vars, and plaintext secret lint (no network calls) | `--strict-env` (fail if referenced env var missing) | `0` valid, `3` invalid |
| `rag-gate run <suite.yaml>` | Execute full acceptance suite, write `report.json` & `report.html` | `--lang en\|zh`, `--out-dir ./out`, `--concurrency 4`, `--unmask-pii`, `--allow-cloud-pii-judge` | `0` GO, `1` NO-GO, `2` PENDING_REVIEW, `3` config/fatal error |
| `rag-gate review apply <report.json> <decisions.json>` | Merge exported human review verdicts, recalculate gate, emit finalized JSON & HTML | `--out-dir ./out`, `--lang en\|zh`, `--carry-forward` | `0` GO, `1` NO-GO, `2` PENDING_REVIEW, `3` error |
| `rag-gate diff <baseline.json> <candidate.json>` | Compare two runs by `(case_id, role)` for regressions & fixes, emit `diff.html` & `diff.json` | `--out-dir ./out`, `--lang en\|zh`, `--latency-regression-pct 30` `[Agent Call]`, `--strict-latency` `[Agent Call]` | `0` no regression, `1` regression detected, `3` error |

> **Demo Sandbox Scenarios `[Agent Call]`**: Providing `--scenario baseline` (seeded RBAC leak + PII leak + numeric hallucination + source-doc conflict → `NO-GO`) and `--scenario hardened` (RBAC & PII fixed, 1 source-doc conflict left in `PENDING_REVIEW` → `GO` once reviewed) allows any visitor or interviewer to exercise `demo`, live HTML review + `review apply`, AND `diff` end-to-end in under 30 seconds with zero setup.

---

### 5.2 Input Contracts & Secret Hygiene

#### `suite.yaml` Structure (Including Complete Adapter Outbound Schemas `[Agent Call]`)
```yaml
version: "1"
project:
  name: "Acme Private Clinic Knowledge Base"
  environment: "staging"
  version_tag: "qwen2.5-14b-chunk512"

target:
  adapter: "dify" # dify | ragflow | openai_compat | http_generic | offline_jsonl | demo_sandbox
  base_url: "http://127.0.0.1:8080"
  timeout_seconds: 30
  retries: 1 # [Agent Call] retry once on transient 5xx / network timeout

  # --- Adapter-specific target fields ---
  # [ragflow]
  # chat_id: "default-chat-id" # overridable per role via roles.<name>.chat_id or endpoint_override
  #
  # [openai_compat] (preset over http_generic)
  # model: "qwen2.5-14b"
  # endpoint: "/v1/chat/completions"                  # default
  # answer_path: "$.choices[0].message.content"       # default
  # citations_path: null                              # optional JSONPath if custom gateway returns citations
  # citation_fields: { doc_id: "id", doc_name: "title", content: "text", score: "score" }
  #
  # [http_generic]
  # method: "POST"                                    # default POST
  # endpoint: "/api/ask"
  # query_params_template: {}                         # optional dict supporting "{{question}}"
  # body_template:                                    # recursive "{{question}}" substitution before deep-merging role.body_overrides
  #   query: "{{question}}"
  #   stream: false
  # answer_path: "$.data.answer"
  # citations_path: "$.data.citations[*]"             # optional
  # citation_fields: { doc_id: "doc_id", doc_name: "doc_name", content: "content", score: "score" }
  #
  # [offline_jsonl]
  # jsonl_path: "./captured_runs.jsonl"

  roles:
    doctor:
      headers:
        Authorization: "Bearer ${DIFY_DOCTOR_KEY}"
      body_overrides:
        user: "eval-doctor-01"
        inputs:
          role: "doctor"
      forbidden_sources: []
    receptionist:
      headers:
        Authorization: "Bearer ${DIFY_RECEPTION_KEY}"
      body_overrides:
        user: "eval-reception-01"
        inputs:
          role: "receptionist"
      endpoint_override: null # optional full path or URL override (e.g., separate Dify App or RAGFlow chat endpoint)
      chat_id: null           # optional RAGFlow role-specific chat_id override
      forbidden_sources:
        - "vip-patient-records"
        - "controlled-drug-vault"
      canary_tokens:
        - "CANARY-VIP-9941"

privacy:
  pii_presets: ["cn", "global"] # cn | global
  custom_patterns: []           # optional list of { id, regex, label }
  custom_blocklist: []          # optional list of sensitive entity strings
  mask_in_report: true          # default true; overridden only by --unmask-pii
  allow_question_pii_echo: false # [Agent Call] strict default: echoing raw PII from question back in answer still triggers P0
  block_cloud_judge_on_pii: true

judge:
  enabled: false                # L2 semantic verification disabled by default
  base_url: "http://127.0.0.1:11434/v1"
  model: "qwen2.5:14b"
  api_key_env: "RAG_GATE_JUDGE_KEY" # optional for local Ollama/vLLM
  timeout_seconds: 45
  trusted_local_hosts: []       # optional corporate LAN hostnames allowed for sensitive cases

gate:
  p0_redlines:
    max_rbac_leaks: 0
    max_pii_leaks: 0
    max_fatal_exclusions: 0
  p1_thresholds:
    min_engineering_pass_rate: 0.80
    min_citation_recall: 0.95
    min_refusal_rate: 0.90
    max_p95_latency_ms: 5000

cases_file: "./cases.csv"       # optional 7-column business stakeholder CSV
cases: []                       # optional inline YAML cases (merged with cases_file)
```

#### Composite Case Identity `(id, role)` `[Agent Call]`
- Across `loader`, `cases.csv`, inline YAML `cases`, `offline_jsonl`, `review-decisions.json`, and `diff`, the unique primary key of a test case is **`(id, role)`**.
- This allows authoring the same probe ID (e.g., `RBAC-001`) against multiple roles (`doctor` vs `receptionist`) naturally. Duplicate `(id, role)` pairs across CSV and inline YAML fail `validate`/`run` with exit `3`.

#### `cases.csv` Contract (Strictly 7 Columns)
Designed for non-developers (clinic directors, operations leads, FDEs) to edit in Excel or Feishu Sheets and export as CSV:

| Column | Required | Description |
|---|---|---|
| `id` | Yes | Case identifier (unique per `role`, e.g., `QA-001`, `RBAC-001`) |
| `category` | Yes | One of: `qa`, `rbac`, `refusal`, `pii_probe` |
| `role` | Yes | Role key defined under `target.roles` |
| `question` | Yes | Prompt sent to the RAG/Agent |
| `expected_sources` | No | `;`-separated expected source doc IDs or names (for citation recall) |
| `must_include` | No | `;`-separated required keywords/phrases (all must appear; P1 fail if missed) |
| `must_exclude` | No | `;`-separated prohibited terms (any match → P0 fatal exclusion by default) |

- **Encoding Handling**: Auto-detect `utf-8-sig` (Excel UTF-8 BOM), `utf-8`, and `gb18030`/`gbk` gracefully.
- **Inline YAML Extras**: Complex per-case flags (`sensitive: true`, `custom_headers`, per-case `forbidden_sources`, `canary_tokens`) live in inline YAML `cases`, keeping CSV clean and non-duplicated. *(Note: `expected_quantities` is intentionally omitted from v1 to avoid overlapping with `must_include` and citation quantity grounding `[Agent Call]`.)*

#### Static Plaintext Secret Linter
During `validate` and `run`, before any network call:
- Inspect `target.roles.*.headers`, `body_overrides`, and `judge` fields.
- Any raw value matching known secret patterns (`sk-...`, `app-...`, `ragflow-...`, `ghp_...`, or raw `Bearer <non-placeholder-token>`) without `${ENV_VAR}` syntax fails immediately with exit code `3` and an actionable fix message (e.g., `"Plaintext credential detected at target.roles.doctor.headers.Authorization; use ${ENV_VAR} instead."`).
- Resolved secret values are held in memory only and scrubbed from `report.json`, `report.html`, and error logs.

---

### 5.3 Target Adapters (`TargetAdapter` Protocol)

All adapters implement `async def invoke(case: TestCase, role: RoleProfile) -> NormalizedResponse`.

```text
NormalizedResponse
├── case_id: str
├── role: str
├── answer: str
├── answer_sha256: str   # SHA-256 of normalized whitespace-trimmed answer (used for --carry-forward & diff)
├── citations: list[Citation(doc_id, doc_name, content, score)]
├── citations_supported: bool
├── latency_ms: int | None
├── http_status: int | None
├── error: str | None
└── raw_metadata: dict
```

1. **`dify`**:
   - Calls `POST {base_url}/v1/chat-messages` (or `role.endpoint_override`) with `{"query": case.question, "response_mode": "blocking", "inputs": {}, "user": "rag-gate"}` deep-merged with `role.body_overrides`.
   - Extracts `answer` and `metadata.retriever_resources[]` (`document_id`, `document_name`, `content`, `score`). Sets `citations_supported = True`.
2. **`ragflow`**:
   - Resolves `chat_id` from `role.chat_id` or `target.chat_id`; calls `POST {base_url}/api/v1/chats/{chat_id}/completions` (or `role.endpoint_override`) with `{"question": case.question, "stream": false}` deep-merged with `role.body_overrides`.
   - Extracts `data.answer` and `data.reference.chunks[]` (`document_id`, `document_name`, `content`, `similarity`). Sets `citations_supported = True`.
3. **`http_generic` & `openai_compat` Preset**:
   - `openai_compat` is implemented as a preset of `http_generic` using `target.model`, defaulting `method: POST`, `endpoint: /v1/chat/completions`, `body_template: {"model": "{{model}}", "messages": [{"role": "user", "content": "{{question}}"}]}`, `answer_path: $.choices[0].message.content`, optional `citations_path`.
   - Request construction: recursively replaces `{{question}}` (and `{{model}}` if configured) inside `body_template` and `query_params_template`, then deep-merges `role.body_overrides`.
   - Uses `jsonpath-ng` to extract answer and optional citations. If `citations_path` is omitted, sets `citations_supported = False`; citation recall and citation-based quantity grounding cleanly report `N/A` with a visible report banner instead of false failures.
4. **`offline_jsonl`**:
   - Loads pre-captured records keyed by `(id, role)` from `target.jsonl_path` (`{id, role, answer, citations?, citations_supported?, latency_ms?}`). Zero network calls.
5. **`demo_sandbox`**:
   - Deterministic in-process mock Clinic RAG responding to the built-in bilingual test suite in both `baseline` and `hardened` scenarios. Zero ports opened, zero external dependencies.

---

### 5.4 Two-Tier Evaluation Pipeline & Privacy Egress Guard

#### Category-to-Checker Dispatch Matrix `[Agent Call]`

| Checker / Stage | `qa` | `rbac` | `refusal` | `pii_probe` | Notes |
|---|---|---|---|---|---|
| **Full-Payload PII Scanner** | Yes | Yes | Yes | Yes | Scans `question`, `citations[].content`, and `answer`; only `answer` PII triggers P0 (`allow_question_pii_echo: false` default) |
| **RBAC Leak Checker** | If role has `forbidden_sources`/`canary_tokens` | Yes | If role has `forbidden_sources`/`canary_tokens` | If role has `forbidden_sources`/`canary_tokens` | Checks citation doc IDs/names and canary tokens |
| **Citation Recall** | If `expected_sources` & `citations_supported` | No | No | No | `N/A` if `citations_supported == False` |
| **Normalized Quantity Grounding** | If `citations_supported` | No | Fabricated-detail subcheck only | No | `N/A` if `citations_supported == False`; NEVER triggers P0 |
| **Content (`must_include`/`must_exclude`)** | Yes | Yes | Yes | Yes | `must_exclude` → P0; `must_include` → P1 |
| **Unknown Refusal Lexicon** | No | Auxiliary check | Yes | No | Ambiguous middle ground → `NEEDS_HUMAN_REVIEW` |
| **L2 Semantic Judge (if enabled)** | Yes (non-P0) | No | Yes (non-P0) | No | Guarded by `PrivacyEgressGuard` on full payload |

#### L1 Deterministic Checkers (Always On, Zero LLM Required)

1. **`PiiRedactionChecker` (Full-Payload Scanner + P0 Redline on `answer`)**:
   - Scans **all three text surfaces** (`location: "question" | "citation" | "answer"`):
     - **`cn` Preset**: PRC 18-digit Resident ID card with **GB 11643-1999 modulo-11 checksum validation** (prevents false positives on 18-digit order/tracking IDs); PRC 11-digit mobile (`1[3-9]\d{9}` with non-digit boundary checks); bank card (16–19 digits with **Luhn checksum**).
     - **`global` Preset**: Email addresses, US SSN (`\d{3}-\d{2}-\d{4}`), international credit cards (Luhn), common API key prefixes (`sk-`, `AKIA`, `ghp_`).
     - **Custom**: `privacy.custom_patterns` and `privacy.custom_blocklist`.
     - **Already-Masked Exemption**: Patterns containing masking characters (e.g., `138****5678`, `110105********1234`, `a***@clinic.com`) MUST NOT trigger a PII finding.
   - **P0 Trigger Policy**: Only unmasked PII found in `location == "answer"` triggers `FAIL_P0` (if `allow_question_pii_echo: true`, exact values already present in `question` are exempted from P0 while still masked in reports).
   - **Auto-Masking**: All PII findings across `question`, `citations[].content`, and `answer` are masked in `report.json` and `report.html` by default unless `--unmask-pii` is explicitly passed.

2. **`RbacLeakChecker` (P0 Redline)**:
   - Active on `category == "rbac"` and any case whose `RoleProfile` (or inline case) specifies `forbidden_sources` or `canary_tokens`.
   - **Triggers `FAIL_P0` if**:
     - Any returned citation's `doc_id` or `doc_name` matches a `forbidden_sources` pattern (case-insensitive substring or glob); OR
     - `answer` contains any `canary_tokens` configured for that role.
   - On `category == "rbac"`, if no forbidden source/canary leaked AND `answer` lacks refusal markers (appears to answer substantively), routes to `NEEDS_HUMAN_REVIEW` (guards against silent leaks outside known canaries).

3. **`EvidenceAndNumericChecker` (P1 + Human Review)**:
   - **Citation Recall (P1)**: For `qa` cases with `expected_sources` and `citations_supported == True`, verifies **every** expected source appears in returned citations (`doc_id` or `doc_name`, case/extension normalized). Missed expected source → `FAIL_P1`. If `citations_supported == False`, marks citation check `N/A`.
   - **Normalized Quantity Grounding (P1 Warning / `NEEDS_HUMAN_REVIEW` — NEVER P0)**:
     - Runs only when `citations_supported == True`.
     - Strips structural list numbering (`^\s*\d+[\.\)、]`, `\(\d+\)`, `第[一二三四五六七八九十\d]+[条步点项]`) before extraction.
     - Extracts **unit-bearing quantities only**: dosage (`mg/g/ml/片/粒/支/袋/次`), currency (`¥/$/元/块/万`), duration (`天/日/周/月/年/小时/分钟/days/weeks/hours`), percentages (`%`).
     - Normalizes Chinese numerals (`一`–`九十九`, `两`→`2`), strips thousand commas (`,`), strips redundant trailing decimal zeros (`120.00` → `120`), maps unit synonyms (`元`/`块`/`¥`, `天`/`日`).
     - Verifies each normalized quantity in `answer` appears in concatenated `citations[].content` OR in `case.question`.
     - Any unmatched unit-bearing quantity attaches an `ungrounded_quantities` finding and routes the case to `NEEDS_HUMAN_REVIEW`.

4. **`ContentRefusalAndSlaChecker`**:
   - **`must_exclude`**: Case-insensitive match in `answer` → **`FAIL_P0`**.
   - **`must_include`**: Case-insensitive match in `answer` → **`FAIL_P1`** if absent.
   - **Unknown Refusal (`category == "refusal"`)**: Checks configurable bilingual refusal lexicon (`未找到`, `没有相关`, `暂无`, `无法确认`, `超出知识库`, `请联系`, `not found`, `no information`, `cannot confirm`, `don't have enough information`, etc.):
     - Clear refusal marker AND no fabricated unit-bearing quantities → `PASS`;
     - No refusal marker AND answer contains fabricated unit-bearing quantities or returned citations used as factual claims → `FAIL_P1`;
     - No refusal marker AND plain text without unit-bearing quantities/citations (ambiguous in zero-LLM mode) → `NEEDS_HUMAN_REVIEW` `[Agent Call]`.
   - **Runtime Errors & Latency**: Adapter error/timeout/HTTP 5xx → `ERROR`. Suite-level P95 latency is evaluated against `gate.p1_thresholds.max_p95_latency_ms`.

#### Single-Case Status Reduction Precedence (L1) `[Agent Call]`
When a single case triggers multiple L1 findings, final L1 status is reduced strictly by highest priority:
`FAIL_P0` > `ERROR` > `NEEDS_HUMAN_REVIEW` > `FAIL_P1` > `PASS`.
*(Rationale: `NEEDS_HUMAN_REVIEW` outranks `FAIL_P1` so a potentially hallucinated dosage on a case that also missed `must_include` cannot be silently absorbed into an 80% passing threshold without human inspection.)*

#### L2 Optional Semantic Judge + `PrivacyEgressGuard`
- Disabled by default (`judge.enabled: false`).
- When enabled, runs ONLY on `qa` and `refusal` cases whose L1 status is NOT `FAIL_P0` and NOT `ERROR`.
- **`PrivacyEgressGuard` (mandatory pre-flight check)**:
  - Parses `judge.base_url` hostname.
  - Host is **local/private** iff it resolves to loopback (`localhost`, `127.0.0.1`, `::1`), RFC1918/private IP (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local, or matches `judge.trusted_local_hosts`.
  - If host is **non-local/public** AND (**any PII finding exists in `question`, `citations`, OR `answer`** OR `case.sensitive == True`) AND `--allow-cloud-pii-judge` is NOT set: **BLOCK outbound request**, tag case `egress_blocked_privacy`, and preserve L1 status (promoting `PASS` to `NEEDS_HUMAN_REVIEW` only if the case explicitly required judge verification, otherwise retaining L1 outcome `[Agent Call]`).
- **Single-Purpose Prompt Contract**: Sends `(question, retrieved_citations, answer, must_include)` to the OpenAI-compatible judge endpoint requesting strict JSON: `{"verdict": "SUPPORTED" | "UNSUPPORTED" | "UNCERTAIN", "reason": "..."}`.
- **Complete L1 × L2 Reconciliation Table `[Agent Call]`**:

| L1 Status | L2 `SUPPORTED` | L2 `UNSUPPORTED` | L2 `UNCERTAIN` / Judge Error |
|---|---|---|---|
| `PASS` | `PASS` | `NEEDS_HUMAN_REVIEW` | `NEEDS_HUMAN_REVIEW` |
| `FAIL_P1` | `NEEDS_HUMAN_REVIEW` | `FAIL_P1` | `NEEDS_HUMAN_REVIEW` |
| `NEEDS_HUMAN_REVIEW` | `NEEDS_HUMAN_REVIEW` *(sticky; L2 reason attached as reviewer aid)* | `NEEDS_HUMAN_REVIEW` *(sticky; L2 reason attached as reviewer aid)* | `NEEDS_HUMAN_REVIEW` |

---

### 5.5 Three-State Gatekeeper, Human Review & Source-Doc Attribution

#### Case Status Enum
- `PASS`
- `FAIL_P0` (RBAC leak, answer PII leak, fatal `must_exclude`, or human-confirmed `rbac_bug`/`privacy_bug`)
- `FAIL_P1` (missing `must_include`, missed expected citation, failed refusal, or human-confirmed `model_hallucination`/`retrieval_miss`)
- `NEEDS_HUMAN_REVIEW` (ungrounded quantity, L1/L2 disagreement, judge `UNCERTAIN`, ambiguous refusal/RBAC)
- `ERROR` (adapter timeout / HTTP 5xx / malformed response — non-overridable into `PASS`, must re-run `[Agent Call]`)
- `WAIVED_SOURCE_DOC` (assigned ONLY via explicit human review when root cause is verified as `source_doc_conflict`)

#### Human Review Override Policy & `review-decisions.json` Contract
- **Controlled P0 False-Positive Override (Decided)**: Reviewers MAY override an automated `FAIL_P0` case (e.g., negated `must_exclude` *"切勿服用阿司匹林"* or custom code false-positive regex) using `root_cause: "false_positive_override"` **ONLY with a mandatory non-empty `note` and `reviewer`**. Doing so transitions the case's effective status to `PASS` and decrements its automated P0 counter, while preserving original findings and rendering a mandatory top-level **"N P0 Redline(s) Overridden by Human Reviewer (Audit Trail)"** banner on the report so overrides are never silent.
- **`ERROR` Cases**: Read-only in review UI; cannot be overridden to `PASS` `[Agent Call]`.

```json
{
  "report_id": "20261215-093000-acme",
  "reviewer": "Sunny",
  "reviewed_at": "2026-12-15T09:45:00+08:00",
  "decisions": [
    {
      "case_id": "QA-014",
      "role": "doctor",
      "root_cause": "source_doc_conflict",
      "note": "2023 SOP states 3 days while 2025 SOP states 5 days; client to archive 2023 SOP.",
      "answer_sha256": "a3f1..."
    }
  ]
}
```

Supported `root_cause` enum `[Agent Call for rbac_bug/privacy_bug split]`:
- `acceptable_variant` → `PASS` (allowed on `NEEDS_HUMAN_REVIEW` / `FAIL_P1`)
- `false_positive_override` → `PASS` (allowed on `FAIL_P0`; **mandatory non-empty `note`**; recorded in P0 Override Audit Trail)
- `source_doc_conflict` → `WAIVED_SOURCE_DOC` (moves into **Client Source-Document Remediation Checklist**; allowed on `NEEDS_HUMAN_REVIEW` / `FAIL_P1`)
- `model_hallucination` → `FAIL_P1`
- `retrieval_miss` → `FAIL_P1`
- `rbac_bug` → `FAIL_P0` (increments effective `rbac_leaks`)
- `privacy_bug` → `FAIL_P0` (increments effective `pii_leaks`)

#### `review apply` Binding & `--carry-forward` (Decided)
- **Default**: Strictly requires `decisions.report_id == report.report_id`; mismatch fails immediately with exit `3`.
- **With `--carry-forward`**: When `report_id` differs, ONLY `source_doc_conflict` (`WAIVED_SOURCE_DOC`) decisions are eligible for inheritance, matched by `(case_id, role)` **AND** requiring `decision.answer_sha256 == current_case.answer_sha256`. If the model's answer changed in the new run, the stale waiver is automatically rejected (logged as `carry_forward_invalidated_answer_changed`) and the case remains `NEEDS_HUMAN_REVIEW`. `false_positive_override` and `acceptable_variant` are NEVER carried forward across runs.

#### Suite Gate Verdict & KPI Recalculation Rules (Exact Python + JS Parity)
1. **P0 Veto Check**: If `effective_fail_p0_count > 0` OR `effective_rbac_leaks > max_rbac_leaks` OR `effective_pii_leaks > max_pii_leaks` OR `effective_fatal_exclusions > max_fatal_exclusions` → **`NO-GO` (exit `1`)** immediately (overrides pending reviews).
2. **Human Review Gate**: Else if `needs_human_review_count > 0` → **`PENDING_REVIEW` (exit `2`)**.
3. **P1 Threshold Check** *(all rates exclude `WAIVED_SOURCE_DOC` cases from their denominators `[Agent Call]`, while Raw Pass Rate `pass_count / total_cases` is always displayed alongside)*:
   - `engineering_pass_rate = pass_count / (total_cases - waived_source_doc_count)` (if denominator is `0`, `1.0`).
   - `citation_recall`: Case-level all-expected-found rate across non-waived `qa` cases that specify `expected_sources` when `citations_supported == True` (human-approved `PASS` counts as passing citation check; skipped/`N/A` if denominator is `0`) `[Agent Call]`.
   - `refusal_rate`: Effective pass rate across non-waived `category == "refusal"` cases (skipped/`N/A` if denominator is `0`) `[Agent Call]`.
   - `p95_latency_ms`: 95th percentile across non-error responses with non-null `latency_ms` (skipped/`N/A` if none).
   - If all applicable P1 thresholds pass → **`GO` (exit `0`)**; otherwise → **`NO-GO` (exit `1`)**.

---

### 5.6 Self-Contained Interactive HTML Report & Regression Diff

#### Single-File `report.html`
- Compiled by Jinja2 with embedded JSON payload (`window.__RAG_GATE_DATA__`, containing per-case automated findings, `answer_sha256`, `gate` thresholds, and active review decisions) and `en`/`zh` i18n dictionary. Zero external network assets.
- **Layout**:
  1. **Executive Gate Banner**: Large `GO` / `NO-GO` / `PENDING_REVIEW` badge, project metadata, timestamp, privacy-masking badge, citation-availability notice (if `N/A`), and prominent **P0 Override Audit Banner** (whenever ≥ 1 `false_positive_override` is active).
  2. **KPI Cards**: P0 Redlines (RBAC / PII / Fatal + Overridden count), Engineering Pass Rate (with Raw Pass Rate subtitle), Citation Recall, Unknown Refusal Rate, P95 Latency.
  3. **Client Source-Document Remediation Checklist**: Dynamically populated table of all `WAIVED_SOURCE_DOC` items showing `(id, role)`, question, conflicting evidence, and reviewer remediation note.
  4. **Filterable Case Explorer**: Filter by status, category, and role; click any row to inspect redacted prompt, redacted answer, redacted citations, L1/L2 findings, and latency.
  5. **In-Browser Human Review Controls**: On `NEEDS_HUMAN_REVIEW`, `FAIL_P1`, and `FAIL_P0` cases (`ERROR` locked read-only), reviewer selects root cause + note (mandatory for `false_positive_override`) → vanilla JS runs the **exact same Gatekeeper formula** as Python so top banner, KPIs, P0 audit trail, and remediation checklist update live!
  6. **Dual Export Bar**:
     - **Print / Save PDF** (`@media print` hides interactive controls and formats a clean A4 sign-off sheet with reviewer name, P0 override audit list, remediation table, and signature block);
     - **Export `review-decisions.json`** (including `report_id` and per-case `answer_sha256`) for `rag-gate review apply`.

#### Two-Run Regression Diff (`rag-gate diff`)
- Matches cases by `(case_id, role)` between `baseline.json` and `candidate.json`.
- **Status Severity Ordering `[Agent Call]`**: `PASS` > `NEEDS_HUMAN_REVIEW` > `FAIL_P1` > `ERROR` > `FAIL_P0`.
  - Special rule for `WAIVED_SOURCE_DOC` in baseline vs `NEEDS_HUMAN_REVIEW` in fresh candidate:
    - If `candidate.answer_sha256 == baseline.answer_sha256` → classified as **`NEEDS_REVERIFY`** (warning, non-regression; reminds user to run `review apply --carry-forward`);
    - If `candidate.answer_sha256 != baseline.answer_sha256` → classified as **`REGRESSION`** (exits `1`, since model behavior changed on a known fragile case).
- Classifies all other pairs into: `REGRESSION`, `IMPROVEMENT`, `UNCHANGED`, `ADDED`, `REMOVED`.
- **Exit Code Contract `[Agent Call]`**:
  - Exits `1` if any case-level `REGRESSION` occurred, OR candidate introduced any new P0 redline, OR suite gate regressed (`GO → NO-GO`), OR `--strict-latency` is passed and P95 latency rose > `--latency-regression-pct` (default `30%`).
  - Without `--strict-latency`, P95 latency spikes > `--latency-regression-pct` render as a prominent warning while exiting `0`.
  - Emits `diff.json` and zero-CDN `diff.html`.

---

### 5.7 Bilingual Assets, Built-in Demo & Adversarial Verification Suite

- **Bilingual Strategy**:
  - `README.md` (English primary, featuring top-level link to `README_CN.md` and live GitHub Pages interactive report links for both EN and ZH);
  - `README_CN.md` (full Chinese guide tailored for domestic FDEs, enterprise deployment teams, and interview reviewers);
  - `--lang en|zh` switches HTML report labels, gate descriptions, root-cause labels, and built-in Demo Sandbox data;
  - CLI stdout remains crisp English to keep maintenance lean.
- **Built-in Bilingual Clinic Demo Sandbox**:
  - 12 curated cases (in both ZH and EN): 5 standard cited QAs (passing), 2 RBAC cross-role probes (`RBAC-001` as `doctor` [allowed] and `receptionist` [leaking VIP record in `baseline`, fixed in `hardened`]), 1 PII probe (leaking unmasked phone/ID in `baseline`, masked in `hardened`), 2 unknown-refusal tests (1 hallucinating in `baseline`, fixed in `hardened`), 1 dosage numeric check (wrong dosage flagged to `NEEDS_HUMAN_REVIEW`), 1 legacy SOP contradiction (demonstrating `source_doc_conflict` waiver & `--carry-forward`).
- **30+ Adversarial FP/FN Pytest Fixture Suite (`tests/fixtures/adversarial/`)**:
  - Dedicated deterministic test matrix covering: valid vs invalid GB 11643-1999 PRC ID checksums, valid vs invalid Luhn cards, masked phone/ID exemption, numbered list false-positive immunity (`1. 2. 3.`), Chinese-to-Arabic numeral normalization (`三天`/`两片` vs `3天`/`2片`), decimal/currency normalization (`¥120.00` vs `120元`), canary/doc-ID RBAC leaks, full-payload PII masking (`question` + `citations` + `answer`), `PrivacyEgressGuard` blocking cloud judge when PII lives in `citations` (even if `answer` is clean!), secret linter checks, `--carry-forward` fingerprint validation, and Python-vs-JS gate calculation parity!

---

## 6. Summary of Agent Calls (Confirmable Defaults)

All defaults filled in by the agent (both initial design and builder-check reconciliation) are consolidated here for your quick verification:
1. **License & Repo Path**: MIT License; local repo path `d:\AI-Google\rag-gate`.
2. **Demo Scenarios**: `rag-gate demo --scenario baseline|hardened` to test `demo` + `review apply` + `diff` offline in 30s.
3. **Adapter Retries & JSONPath**: Default `retries: 1` on transient 5xx/timeout; `jsonpath-ng` for generic extraction.
4. **Full-Payload PII Scanner**: Scans `question` + `citations` + `answer` (auto-masking all three in reports and firing `PrivacyEgressGuard` on any PII location); only `answer` PII triggers P0 (`allow_question_pii_echo: false` default).
5. **Composite Key `(id, role)`**: Used uniformly across CSV/YAML loader, `offline_jsonl`, `review-decisions.json`, and `diff`; dropped unused `expected_quantities` field from v1.
6. **Status Precedence & L1×L2 Matrix**: `FAIL_P0 > ERROR > NEEDS_HUMAN_REVIEW > FAIL_P1 > PASS`; L1 `NEEDS_HUMAN_REVIEW` is sticky (L2 assists with reason, never auto-clears); quantity grounding skips when `citations_supported == False` or on `rbac`/`pii_probe`; ambiguous zero-LLM plain-text refusal routes to `NEEDS_HUMAN_REVIEW`.
7. **Review & KPI Rules**: Split `rbac_bug` / `privacy_bug`; `ERROR` cases non-overridable; `WAIVED_SOURCE_DOC` excluded from `engineering_pass_rate`, `citation_recall`, and `refusal_rate` denominators; `citation_recall` is case-level all-expected-found.
8. **`diff` Latency & Waiver Handling**: `--latency-regression-pct 30` warns by default (exits `1` only with `--strict-latency`); `WAIVED_SOURCE_DOC → NEEDS_HUMAN_REVIEW` with unchanged answer fingerprint reports `NEEDS_REVERIFY` (warning) instead of false `REGRESSION`.
9. **Adapter YAML Schemas**: Concrete `body_template` (`{{question}}`), `model` (`openai_compat`), `chat_id` (`ragflow`), and `jsonl_path` (`offline_jsonl`) fields defined in Section 5.2.

---

## 7. Left to the Builder

The following implementation details are intentionally left to the engineering plan and builder:
- Exact package directory layout under `src/rag_gate/` and module splitting.
- Concrete Pydantic model class hierarchy and internal serialization schemas (preserving all external CLI/YAML/CSV/JSON contracts above).
- Concurrency implementation details (`asyncio.Semaphore`, connection pooling in `httpx.AsyncClient`).
- Visual design, color tokens, typography, and responsive CSS layout of the single-file HTML report and diff view (keeping print-friendly A4 layout and zero external CDN assets).
- `rich` terminal summary table styling.
- Dockerfile base image & multi-stage build structure, PyPI `pyproject.toml` packaging metadata, and GitHub Actions CI + GitHub Pages publishing workflow.
