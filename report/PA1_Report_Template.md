# Practical Assignment 1: Context Engineering & AI-Assisted Development

**Project:** MCP Tool-Call Policy Guard: A Lightweight Security Validator for AI Agent Tool Calls  
**Master's Thesis:** Secure Model Context Protocol System for AI Agent Interaction with External Tools  
**Author:** `[YOUR_NAME]`  
**Model Evaluated:** `[MODEL_NAME_AND_VERSION]`  

---

## 01 Project Description

### 1.1 Background & Thesis Alignment
As AI agents increasingly interact with external filesystems, shells, and APIs through the Model Context Protocol (MCP), unvalidated tool calls expose host environments to role escalation, path traversal, command injection, and secret leakage. **MCP Tool-Call Policy Guard** provides a lightweight, deterministic, standard-library-only security validator that evaluates each tool call against a declarative policy and emits an auditable `ALLOW`, `CONFIRM`, or `DENY` decision.

### 1.2 Central Research Question
> *How does providing additional project context (existing source code, data contracts, and development tests) affect the correctness (`TPR`, `ND`) and total development time (`TDT`) of an AI-generated MCP security evaluator?*

---

## 02 Requirements & Acceptance Criteria

### 2.1 Scope Split
- **Week 1 Baseline (`v0.1-baseline`):** `config/default_policy.json`, `src/mcp_parser.py`, `src/policy_store.py`, `src/audit_logger.py`, `src/security_evaluator.py` (stub), and `tests/dev_tests/test_baseline.py`.
- **Week 2 Target:** `evaluate_tool_call(request: MCPRequest, policy: SecurityPolicy) -> EvaluationResult`.

### 2.2 Acceptance Criteria (AC-1 to AC-10)
1. **AC-1:** `request` must be `MCPRequest` and `policy` must be `SecurityPolicy` (`TypeError`).
2. **AC-2:** `policy.max_args_bytes` must be exact `int` (not `bool`) and `> 0` (`TypeError` / `ValueError`).
3. **AC-3:** `policy.confirm_threshold` and `policy.deny_threshold` must be numeric (not `bool`) in `[0.0, 1.0]` with `confirm_threshold <= deny_threshold` (`ValueError`).
4. **AC-4:** `request.arguments` must be a `dict` (`TypeError`).
5. **AC-5 (`RBAC_DENY`, `+0.80`):** Triggered if `request.tool_name` is not permitted for `request.agent_role` (unknown roles also trigger).
6. **AC-6 (`FORBIDDEN_PATTERN`, `+0.60`):** Triggered once if any string value in `request.arguments` (recursively across nested `dict`/`list`) matches any regex in `policy.forbidden_patterns` (case-insensitive).
7. **AC-7 (`SENSITIVE_KEY`, `+0.40`):** Triggered once if any `dict` key in `request.arguments` (recursively, case-insensitive) is in `policy.sensitive_keys`.
8. **AC-8 (`ARGS_TOO_LARGE`, `+0.30`):** Triggered if `len(json.dumps(request.arguments, sort_keys=True)) > policy.max_args_bytes` (strictly greater).
9. **AC-9:** `risk_score = round(min(1.0, sum_of_weights), 2)` in `[0.0, 1.0]`; `triggered_rules` is an alphabetically sorted `tuple[str, ...]`.
10. **AC-10:** `"DENY"` if `"RBAC_DENY"` triggered or `risk_score >= deny_threshold`; else `"CONFIRM"` if `risk_score >= confirm_threshold`; else `"ALLOW"`.

---

## 03 Project Context & Prototype

### 3.1 Baseline Architecture (`v0.1-baseline`)
- **`src/mcp_parser.py`:** Validates and normalizes raw payloads into frozen `MCPRequest` instances (stripping strings, lowercasing `agent_role`).
- **`src/policy_store.py`:** Loads JSON policies into frozen `SecurityPolicy` instances, enforcing `type(x) is int` for `max_args_bytes`, numeric threshold bounds, and regex compilation.
- **`src/audit_logger.py`:** Defines `VALID_DECISIONS`, `EvaluationResult`, and `AuditLogger` with UTC ISO-8601 timestamps and summary aggregation.
- **`src/security_evaluator.py`:** Intentionally left as a `NotImplementedError` stub at `v0.1-baseline`.

---

## 04 Experimental Setup

### 4.1 Experimental Design
- **Independent Variable:** Context provided to the AI model:
  - **Experiment A (Minimal Context):** `experiments/prompts/prompt_exp_a.md` (functional requirements only).
  - **Experiment B (Rich Context):** `experiments/prompts/prompt_exp_b.md` (word-for-word identical functional requirements + 7 existing repository files).
- **Controlled Variables:** Same AI model (`[MODEL_NAME_AND_VERSION]`), separate clean chat sessions, first-response-only evaluation, and identical 6 held-out evaluation tests (`eval_tests_private/test_evaluator_eval.py`) kept strictly outside the repository.
- **Dependent Variables:** Held-out `TPR = (N_passed / 6) * 100%`, distinct root-cause defects (`ND`), and `TDT = T_impl + T_verif + T_corr` (minutes).

---

## 05 Results & Discussion

### 5.1 Quantitative Comparison (Exp. A vs. Exp. B)

| Metric | Experiment A (Minimal Context) | Experiment B (Rich Context) | Delta (B - A) |
|---|---|---|---|
| **Held-Out Tests Passed (`N_passed / 6`)** | `TO_FILL` | `TO_FILL` | `TO_FILL` |
| **Held-Out `TPR (%)`** | `TO_FILL` | `TO_FILL` | `TO_FILL` |
| **Distinct Root-Cause Defects (`ND`)** | `TO_FILL` | `TO_FILL` | `TO_FILL` |
| **Dev Tests Passed (`N_dev / 6`)** | `TO_FILL` | `TO_FILL` | `TO_FILL` |
| **Implementation Time `T_impl` (min)** | `TO_FILL` | `TO_FILL` | `TO_FILL` |
| **Verification Time `T_verif` (min)** | `TO_FILL` | `TO_FILL` | `TO_FILL` |
| **Correction Time `T_corr` (min)** | `TO_FILL` | `TO_FILL` | `TO_FILL` |
| **Total Development Time `TDT` (min)** | `TO_FILL` | `TO_FILL` | `TO_FILL` |
| **Final Integrated Suite (`18 / 18`)** | `—` | `—` | `TO_FILL` |

### 5.2 Visual Comparison
`[INSERT_CHART: experiments/results/comparison.png]`

### 5.3 Defect Breakdown
- **Experiment A Defects:** `TO_FILL`
- **Experiment B Defects:** `TO_FILL`
- **Focused Code Review Findings:** `TO_FILL`

### 5.4 Discussion Questions
1. **How did context richness affect `TPR` and `ND`?** `TO_FILL`
2. **Which context artifacts (contracts, config, dev tests) contributed most to defect reduction?** `TO_FILL`
3. **How did `TDT` (`T_impl`, `T_verif`, `T_corr`) differ between Exp. A and Exp. B?** `TO_FILL`
4. **Did any subtle edge cases (e.g., `bool` vs `int`, nested traversal, 257-byte boundary) slip through despite dev tests?** `TO_FILL`
5. **What does this imply for AI-assisted security engineering in the remainder of the thesis?** `TO_FILL`

---

## 06 Conclusion

### 6.1 Summary of Findings
`TO_FILL` (summarize data-backed findings from Section 5 once Exp. A and Exp. B are completed).

### 6.2 Limitations
- Single-model, single-task evaluation (`evaluate_tool_call`, 6 dev + 6 held-out eval tests).
- Human timing granularity (`T_impl`, `T_verif`, `T_corr`) in single-developer sessions.

### 6.3 PA2–PA5 Secure MCP Roadmap
- **PA2:** Policy enforcement middleware & dynamic policy reloading for MCP servers.
- **PA3:** Sandboxed tool execution & argument sanitization.
- **PA4:** Multi-turn agent behavioral anomaly scoring & audit trail persistence.
- **PA5:** End-to-end Secure MCP Gateway evaluation against adversarial prompt-injection benchmarks.
