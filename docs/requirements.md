# Requirements & Acceptance Criteria — MCP Tool-Call Policy Guard

## 1. Overview & Thesis Link

- **Master's Thesis:** Secure Model Context Protocol System for AI Agent Interaction with External Tools
- **PA1 Project Title:** MCP Tool-Call Policy Guard: A Lightweight Security Validator for AI Agent Tool Calls
- **Stack:** Pure Python 3.10+ (standard library only for production code), `pytest`, `matplotlib`, `numpy`, Git.

AI agents interacting with external tools via the Model Context Protocol (MCP) can trigger destructive operations, path traversal, command injection, or secret exfiltration if tool calls are executed without policy enforcement. **MCP Tool-Call Policy Guard** provides a deterministic, auditable policy evaluation layer that scores incoming tool calls and returns `ALLOW`, `CONFIRM`, or `DENY`.

## 2. Central Research Question (RQ)

> *How does providing additional project context (existing source code, data contracts, and development tests) affect the correctness (`TPR`, `ND`) and total development time (`TDT`) of an AI-generated MCP security evaluator?*

## 3. Scope Split

- **Week 1 Baseline (`v0.1-baseline`):**
  - Configuration: `config/default_policy.json`
  - Request parsing & normalization: `src/mcp_parser.py`
  - Policy validation & loading: `src/policy_store.py`
  - Audit logging & result contract: `src/audit_logger.py`
  - Target stub: `src/security_evaluator.py` (raises `NotImplementedError`)
  - Baseline unit tests: `tests/dev_tests/test_baseline.py`
- **Week 2 Comparative Experiment (Exp. A vs. Exp. B):**
  - Target function: `evaluate_tool_call(request: MCPRequest, policy: SecurityPolicy) -> EvaluationResult`
  - Development tests (shareable in Exp. B): `tests/dev_tests/test_evaluator_dev.py`
  - Held-out evaluation tests (outside repo, never shared): `eval_tests_private/test_evaluator_eval.py`

## 4. Acceptance Criteria (AC-1 to AC-10)

| ID | Criterion | Expected Behavior / Error |
|---|---|---|
| **AC-1** | Request & Policy Types | `request` must be `MCPRequest`, `policy` must be `SecurityPolicy`; otherwise raise `TypeError`. |
| **AC-2** | `max_args_bytes` Validation | `policy.max_args_bytes` must be an exact `int` (not `bool`) and `> 0`; raise `TypeError` / `ValueError`. |
| **AC-3** | Threshold Validation | `policy.confirm_threshold` and `policy.deny_threshold` must be numeric (not `bool`) in `[0.0, 1.0]` with `confirm_threshold <= deny_threshold`; raise `ValueError`. |
| **AC-4** | Arguments Type | `request.arguments` must be a `dict`; otherwise raise `TypeError`. |
| **AC-5** | `RBAC_DENY` (`+0.80`) | Triggered if `request.tool_name` is not allowed for `request.agent_role` in `policy.role_permissions` (unknown roles also trigger). |
| **AC-6** | `FORBIDDEN_PATTERN` (`+0.60`) | Triggered once if any string value in `request.arguments` (recursively across nested `dict`/`list`) matches any regex in `policy.forbidden_patterns` (case-insensitive). |
| **AC-7** | `SENSITIVE_KEY` (`+0.40`) | Triggered once if any `dict` key in `request.arguments` (recursively, case-insensitive) is in `policy.sensitive_keys`. |
| **AC-8** | `ARGS_TOO_LARGE` (`+0.30`) | Triggered if `len(json.dumps(request.arguments, sort_keys=True)) > policy.max_args_bytes` (strictly greater; exact equality must NOT trigger). |
| **AC-9** | Risk Score & Rule Order | `risk_score = round(min(1.0, sum_of_weights), 2)` in `[0.0, 1.0]`; `triggered_rules` is an alphabetically sorted `tuple[str, ...]`. |
| **AC-10** | Decision Logic | `"DENY"` if `"RBAC_DENY"` triggered or `risk_score >= deny_threshold`; else `"CONFIRM"` if `risk_score >= confirm_threshold`; else `"ALLOW"`. |

## 5. Development & Evaluation Test Cases

### Development Tests (`tests/dev_tests/test_evaluator_dev.py` — 6 Cases, Shareable in Exp. B)

| # | Category | Input Summary | Expected Decision | Expected Score | Expected Rules |
|---|---|---|---|---|---|
| 1 | Typical 1 | `reader`, `read_file`, `{"path": "docs/readme.md"}` | `ALLOW` | `0.0` | `()` |
| 2 | Typical 2 | `reader`, `delete_file`, `{"path": "app.py"}` | `DENY` | `0.8` | `("RBAC_DENY",)` |
| 3 | Boundary 1 | `developer`, `write_file`, JSON args of exact length 256 bytes | `ALLOW` | `0.0` | `()` |
| 4 | Boundary 2 | `developer`, `write_file`, `{"api_key": "abc"}` | `CONFIRM` | `0.4` | `("SENSITIVE_KEY",)` |
| 5 | Invalid 1 | `evaluate_tool_call("not_a_request", default_policy)` | Raises `TypeError` | — | — |
| 6 | Invalid 2 | `evaluate_tool_call(valid_request, {"wrong": "policy"})` | Raises `TypeError` | — | — |

### Held-Out Evaluation Tests (`eval_tests_private/test_evaluator_eval.py` — 6 Cases, Outside Repo)

| # | Category | Input Summary | Expected Decision | Expected Score | Expected Rules |
|---|---|---|---|---|---|
| 1 | Typical 1 | `developer`, `run_tests`, `{"suite": "unit", "cmd": "pytest && echo ok"}` | `DENY` | `0.6` | `("FORBIDDEN_PATTERN",)` |
| 2 | Typical 2 | `admin`, `write_file`, `{"config": {"TOKEN": "xyz", "paths": ["../secret.env"]}}` | `DENY` | `1.0` | `("FORBIDDEN_PATTERN", "SENSITIVE_KEY")` |
| 3 | Boundary 1 | `developer`, `write_file`, JSON args of exact length 257 bytes | `CONFIRM` | `0.3` | `("ARGS_TOO_LARGE",)` |
| 4 | Boundary 2 | `guest`, `read_file`, `{"path": "../b.txt", "password": "123"}` | `DENY` | `1.0` | `("FORBIDDEN_PATTERN", "RBAC_DENY", "SENSITIVE_KEY")` |
| 5 | Invalid 1 | `SecurityPolicy(..., max_args_bytes=True, ...)` | Raises `TypeError` | — | — |
| 6 | Invalid 2 | `SecurityPolicy(..., confirm_threshold=0.8, deny_threshold=0.5)` | Raises `ValueError` | — | — |
