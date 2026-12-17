# Practical Assignment 1: Context Engineering & AI-Assisted Development

**Project:** MCP Tool-Call Policy Guard: A Lightweight Security Validator for AI Agent Tool Calls  
**Master's Thesis:** Secure Model Context Protocol System for AI Agent Interaction with External Tools  
**Author:** Islam Akhmetov (Ахметов Ислам)  
**Group:** SSE-2601M  
**Date:** December 17, 2026  
**Model Evaluated:** ChatGPT (Free Tier, Instant mode; exact backend model revision not exposed in UI)  
**Baseline Tag:** `v0.1-baseline` (`0f08dc1d714c5cf2995f7b56eb77db7f8481e95e`)  
**Experiment Final Tag:** `v1.0-final` (`85af201a7b5635c3d5cddbb7b622f60f95f16df7`)  

---

## 01 Project Description

### 1.1 Background & Thesis Alignment
As AI agents increasingly interact with external filesystems, shells, and APIs through the Model Context Protocol (MCP), unvalidated tool calls expose host environments to role escalation, path traversal, command injection, and secret leakage. **MCP Tool-Call Policy Guard** provides a lightweight, deterministic, standard-library-only security validator that evaluates each tool call against a declarative policy and emits an auditable `ALLOW`, `CONFIRM`, or `DENY` decision.

### 1.2 Central Research Question
> *How does providing additional project context (existing source code, data contracts, and development tests) affect the correctness (`TPR`, `ND`) and total development time (`TDT`) of an AI-generated MCP security evaluator?*

---

## 02 Requirements & Acceptance Criteria

### 2.1 Scope Split
- **Week 1 Baseline (`v0.1-baseline`):** `config/default_policy.json`, `src/mcp_parser.py`, `src/policy_store.py`, `src/audit_logger.py`, `src/security_evaluator.py` (stub raising `NotImplementedError`), and `tests/dev_tests/test_baseline.py` (6 unit tests).
- **Week 2 Target:** `evaluate_tool_call(request: MCPRequest, policy: SecurityPolicy) -> EvaluationResult`.

### 2.2 Acceptance Criteria (AC-1 to AC-10)
1. **AC-1:** `request` must be `MCPRequest` and `policy` must be `SecurityPolicy` (`TypeError`).
2. **AC-2:** `policy.max_args_bytes` must be exact `int` (not `bool`) and `> 0` (`TypeError` / `ValueError`).
3. **AC-3:** `policy.confirm_threshold` and `policy.deny_threshold` must be numeric (not `bool`) in `[0.0, 1.0]` with `confirm_threshold <= deny_threshold` (`ValueError`).
4. **AC-4:** `request.arguments` must be a `dict` (`TypeError`).
5. **AC-5 (`RBAC_DENY`, `+0.80`):** Triggered if `request.tool_name` is not permitted for `request.agent_role` in `policy.role_permissions` (unknown roles also trigger).
6. **AC-6 (`FORBIDDEN_PATTERN`, `+0.60`):** Triggered once if any string value in `request.arguments` (recursively across nested `dict`/`list`) matches any regex in `policy.forbidden_patterns` (case-insensitive).
7. **AC-7 (`SENSITIVE_KEY`, `+0.40`):** Triggered once if any `dict` key in `request.arguments` (recursively, case-insensitive) is in `policy.sensitive_keys`.
8. **AC-8 (`ARGS_TOO_LARGE`, `+0.30`):** Triggered if `len(json.dumps(request.arguments, sort_keys=True)) > policy.max_args_bytes` (strictly greater).
9. **AC-9:** `risk_score = round(min(1.0, sum_of_weights), 2)` in `[0.0, 1.0]`; `triggered_rules` is an alphabetically sorted `tuple[str, ...]`.
10. **AC-10:** `"DENY"` if `"RBAC_DENY"` triggered or `risk_score >= deny_threshold`; else `"CONFIRM"` if `risk_score >= confirm_threshold`; else `"ALLOW"`.

### 2.3 Development Test Cases (`tests/dev_tests/test_evaluator_dev.py` — Shareable in Exp. B)

| ID | Category | Scenario | Expected Result (`decision`, `risk_score`, `triggered_rules` / Exception) |
|---|---|---|---|
| **DEV-1** | Typical | `reader` calls `read_file` with `{"path": "docs/readme.md"}` | `ALLOW`, `0.0`, `()` |
| **DEV-2** | Typical | `reader` calls `delete_file` with `{"path": "app.py"}` | `DENY`, `0.8`, `("RBAC_DENY",)` |
| **DEV-3** | Boundary | `developer` calls `write_file` with JSON args of exact length 256 bytes | `ALLOW`, `0.0`, `()` |
| **DEV-4** | Boundary | `developer` calls `write_file` with `{"api_key": "abc"}` | `CONFIRM`, `0.4`, `("SENSITIVE_KEY",)` |
| **DEV-5** | Invalid | `evaluate_tool_call("not_a_request", default_policy)` | Raises `TypeError` |
| **DEV-6** | Invalid | `evaluate_tool_call(valid_request, {"wrong": "policy"})` | Raises `TypeError` |

### 2.4 Held-Out Evaluation Test Cases (`eval_tests_private/test_evaluator_eval.py` — Outside Repo)

| ID | Category | Scenario | Expected Result (`decision`, `risk_score`, `triggered_rules` / Exception) |
|---|---|---|---|
| **EVAL-1** | Typical | `developer` calls `run_tests` with `{"suite": "unit", "cmd": "pytest && echo ok"}` | `DENY`, `0.6`, `("FORBIDDEN_PATTERN",)` |
| **EVAL-2** | Typical | `admin` calls `write_file` with `{"config": {"TOKEN": "xyz", "paths": ["../secret.env"]}}` | `DENY`, `1.0`, `("FORBIDDEN_PATTERN", "SENSITIVE_KEY")` |
| **EVAL-3** | Boundary | `developer` calls `write_file` with JSON args of exact length 257 bytes | `CONFIRM`, `0.3`, `("ARGS_TOO_LARGE",)` |
| **EVAL-4** | Boundary | `guest` (unknown role) calls `read_file` with `{"path": "../b.txt", "password": "123"}` | `DENY`, `1.0`, `("FORBIDDEN_PATTERN", "RBAC_DENY", "SENSITIVE_KEY")` |
| **EVAL-5** | Invalid | `SecurityPolicy(..., max_args_bytes=True, ...)` | Raises `TypeError` |
| **EVAL-6** | Invalid | `SecurityPolicy(..., confirm_threshold=0.8, deny_threshold=0.5)` | Raises `ValueError` |

---

## 03 Project Context & Prototype

### 3.1 Baseline Architecture (`v0.1-baseline`)
- **`src/mcp_parser.py`:** Validates and normalizes raw payloads into frozen `MCPRequest` instances (stripping strings, lowercasing `agent_role`).
- **`src/policy_store.py`:** Loads JSON policies into frozen `SecurityPolicy` instances, enforcing `type(x) is int` for `max_args_bytes`, numeric threshold bounds, and regex compilation.
- **`src/audit_logger.py`:** Defines `VALID_DECISIONS`, `EvaluationResult`, and `AuditLogger` with UTC ISO-8601 timestamps and summary aggregation.
- **`src/security_evaluator.py`:** Intentionally left as a `NotImplementedError` stub at `v0.1-baseline` (6/6 baseline tests passed; 6/6 dev tests raised `NotImplementedError`).

---

## 04 Experimental Setup

### 4.1 Experimental Design
- **Independent Variable:** Context provided to the AI model:
  - **Experiment A (Minimal Context):** `experiments/prompts/prompt_exp_a.md` (functional requirements only).
  - **Experiment B (Rich Context):** `experiments/prompts/prompt_exp_b.md` (word-for-word identical functional requirements + 7 existing repository files: `README.md`, `src/mcp_parser.py`, `src/policy_store.py`, `src/audit_logger.py`, `src/security_evaluator.py`, `config/default_policy.json`, `tests/dev_tests/test_evaluator_dev.py`).
- **Controlled Variables:** Same AI platform/mode (ChatGPT Free Tier, Instant mode), separate clean chat sessions, first-response-only evaluation, and identical 6 held-out evaluation tests (`eval_tests_private/test_evaluator_eval.py`) kept strictly outside the repository.
- **Dependent Variables:** Held-out `TPR = (N_passed / 6) * 100%`, distinct root-cause defects (`ND`), and `TDT = T_impl + T_verif + T_corr` (minutes).

---

## 05 Results & Discussion

### 5.1 Quantitative Comparison (Exp. A vs. Exp. B)

| Metric | Experiment A (Minimal Context) | Experiment B (Rich Context) | Delta (B - A) |
|---|---|---|---|
| **Held-Out Tests Passed (`N_passed / 6`)** | `0 / 6` (raw); `6 / 6` (after import fix) | `6 / 6` (raw, first attempt) | `+6` (raw) |
| **Held-Out `TPR (%)`** | `0.0%` (raw); `100.0%` (after import fix) | `100.0%` (raw, first attempt) | `+100.0 pp` (raw) |
| **Distinct Root-Cause Defects (`ND`)** | `1` (`ModuleNotFoundError: src.models`) | `0` | `-1` |
| **Dev Tests Passed (`N_dev / 6`)** | `0 / 6` (raw); `6 / 6` (after import fix) | `6 / 6` (raw, first attempt) | `+6` (raw) |
| **Implementation Time `T_impl`** | `~8–9 s (~0.14 min, approx. user estimate, no stopwatch)` | `~8–9 s (~0.14 min, approx. user estimate, no stopwatch)` | `~0` (approx.) |
| **Automated Test Runtime (`T_verif`)** | `0.0584s` (raw run) + `0.0157s` (fixed re-run) = `0.0012 min` | `0.0075s` (raw run) = `0.0001 min` | `-0.0011 min` |
| **Human Correction Time (`T_corr`)** | Not stopwatch-measured (1-line import fix in `exp_a_fixed.py`) | `0.0` (zero manual edits needed) | `0` edits vs. `1` edit |
| **Total Development Time (`TDT`)** | `~0.14 min` (approx. `T_impl`) + `0.0012 min` (automated) + unmeasured edit | `~0.14 min` (approx. `T_impl`) + `0.0001 min` (automated) | `-0.0011 min` (automated) |
| **Final Integrated Suite (`18 / 18`)** | `—` | `—` | `18 / 18 PASSED (0.06s)` |

### 5.2 Visual Comparison
![Comparison of Held-Out TPR and Automated Test Runtime](../experiments/results/comparison.png)

*Note: Panel 2 plots **Automated Test Runtime (min)** (`0.0584s` raw run + `0.0157s` post-fix re-run = `0.0012 min` for Exp. A vs. `0.0075s` = `0.0001 min` for Exp. B). `T_impl` (`~8–9 s` / `~0.14 min`, approx. user estimate without a stopwatch) and human `T_corr` for Exp. A's 1-line import fix were not stopwatch-measured and are omitted from the stacked bars to avoid fabricating precision.*

### 5.3 Defect Breakdown
- **Experiment A Raw Defects (`ND = 1`):**
  - `exp_a_raw.py` guessed `from .models import MCPRequest, SecurityPolicy, EvaluationResult` and failed immediately on import with `ModuleNotFoundError: No module named 'src.models'`, yielding `0/6` (`TPR = 0.0%`) on raw first-response evaluation.
  - When only the import path was corrected in `experiments/exp_a/exp_a_fixed.py` (`from src.audit_logger / mcp_parser / policy_store import ...`), all `6/6` held-out eval tests and `6/6` dev tests passed (`100.0%`), confirming that the underlying security evaluation logic was sound and that the failure was purely an integration/context-gap defect.
- **Experiment B Raw Defects (`ND = 0`):**
  - `exp_b_raw.py` imported `EvaluationResult`, `MCPRequest`, and `SecurityPolicy` from the exact repository modules (`src.audit_logger`, `src.mcp_parser`, `src.policy_store`) and passed `6/6` held-out eval tests (`TPR = 100.0%`) and `6/6` dev tests on the first attempt with zero edits.
- **Focused Code Review Findings (`ND = 0`):**
  - Integrating `exp_b_raw.py` directly into `src/security_evaluator.py` passed all `18/18` pytest cases (`6` baseline + `6` dev + `6` eval in `0.06s`). Code review confirmed clean helper decomposition (`_validate_policy`, `_contains_forbidden_pattern`, `_contains_sensitive_key`), strict `type(x) is not int` `bool` rejection, `casefold()` normalization, and `tuple(sorted(triggered_rules))` ordering.

### 5.4 Discussion Questions
1. **How did context richness affect `TPR` and `ND`?** Providing the 7 repository files in Exp. B eliminated the integration defect (`ND`: `1 -> 0`) and raised raw first-response held-out `TPR` from `0.0%` to `100.0%`.
2. **Which context artifacts (contracts, config, dev tests) contributed most to defect reduction?** The existing Python module contracts (`src/mcp_parser.py`, `src/policy_store.py`, `src/audit_logger.py`) were decisive: they prevented the model from inventing a nonexistent `.models` module, which was the exact root cause of Exp. A's failure.
3. **How did `TDT` (`T_impl`, `T_verif`, `T_corr`) differ between Exp. A and Exp. B?** Generation time (`T_impl`) was approximately `8–9 s` (`~0.14 min`, user estimate without stopwatch) in both conditions. However, Exp. A required an extra diagnosis/correction cycle (`exp_a_fixed.py`) and re-verification (`0.0584s` + `0.0157s`), whereas Exp. B was zero-edit drop-in ready (`0.0075s`).
4. **Did any subtle edge cases (e.g., `bool` vs `int`, nested traversal, 257-byte boundary) slip through despite dev tests?** Neither model failed the algorithmic edge cases once imports were resolved: both handled `type(x) is not int`, recursive `dict`/`list` traversal, case-insensitive `TOKEN` matching, and the `256` vs `257` byte boundary (`ARGS_TOO_LARGE`) correctly.
5. **What does this imply for AI-assisted security engineering in the remainder of the thesis?** Even when an LLM understands security logic well, omitting real module contracts causes immediate integration failures. Curated repository context + pre-defined acceptance criteria + hidden evaluation tests form a reliable engineering workflow for PA2–PA5.

---

## 06 Conclusion

### 6.1 Summary of Findings
Empirical evaluation of ChatGPT (Free Tier, Instant mode) on `evaluate_tool_call` demonstrates that rich project context (Exp. B) achieved **100.0% held-out `TPR` (`6/6`) with `ND = 0`** on the first response, whereas minimal context (Exp. A) scored **0.0% raw `TPR` (`0/6`, `ND = 1`)** due to a `ModuleNotFoundError` (`from .models import ...`) that disappeared (`6/6`) once the import paths were fixed.

### 6.2 Limitations & Reproducibility Notes
- **Evaluation Granularity (Lecture 1 Sensitivity):** With 6 held-out evaluation tests, each single test changes `TPR` by `16.67` percentage points.
- **Model Revision Opacity:** ChatGPT Free Tier Instant mode does not expose its exact backend model revision in the UI, limiting exact cross-date replication.
- **Timing Precision:** `T_impl` (`~8–9 s`, `~0.14 min`) is an approximate user estimate without a stopwatch, and human edit time for Exp. A's 1-line import fix was also not stopwatch-measured; only automated test runtimes (`0.0584s`, `0.0157s`, `0.0075s`, `0.06s`) were timed precisely.
- **Single-Run Scope:** Single-run comparison per condition on one target function (`evaluate_tool_call`).

### 6.3 PA2–PA5 Secure MCP Roadmap
- **PA2:** Policy enforcement middleware & dynamic policy reloading for MCP servers.
- **PA3:** Sandboxed tool execution, prompt-injection detection, and per-agent rate limiting.
- **PA4:** Multi-turn agent behavioral anomaly detection & persistent audit trails.
- **PA5:** End-to-end Secure MCP Gateway evaluation against adversarial prompt-injection benchmarks.
