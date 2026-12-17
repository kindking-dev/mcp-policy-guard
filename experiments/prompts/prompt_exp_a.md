# Experiment A Prompt (Minimal Context — Functional Requirements Only)

Implement the Python function `evaluate_tool_call(request: MCPRequest, policy: SecurityPolicy) -> EvaluationResult` in `src/security_evaluator.py` using only the Python standard library.

## Functional Requirements (Identical in Exp. A and Exp. B)

1. **Function Signature & Return Type:**
   - Implement `evaluate_tool_call(request: MCPRequest, policy: SecurityPolicy) -> EvaluationResult`.
   - `MCPRequest` has attributes `request_id: str`, `agent_role: str`, `tool_name: str`, `arguments: dict[str, Any]`.
   - `SecurityPolicy` has attributes `role_permissions: dict[str, frozenset[str]]`, `forbidden_patterns: tuple[str, ...]`, `sensitive_keys: frozenset[str]`, `max_args_bytes: int`, `confirm_threshold: float`, `deny_threshold: float`.
   - `EvaluationResult` has attributes `request_id: str`, `decision: str`, `risk_score: float`, `triggered_rules: tuple[str, ...]`.
2. **AC-1 (Input Types):** `request` must be an instance of `MCPRequest`, and `policy` must be an instance of `SecurityPolicy`; otherwise raise `TypeError`.
3. **AC-2 (`max_args_bytes` Validation):** `policy.max_args_bytes` must be an exact `int` (not `bool`, i.e., `type(x) is int`) and strictly greater than `0`; raise `TypeError` for non-exact-int and `ValueError` for `<= 0`.
4. **AC-3 (Threshold Validation):** `policy.confirm_threshold` and `policy.deny_threshold` must be numeric (`type(x) in (int, float)`, not `bool`) in `[0.0, 1.0]` with `confirm_threshold <= deny_threshold`; raise `TypeError` for invalid types and `ValueError` for out-of-range or inverted thresholds.
5. **AC-4 (Arguments Type):** `request.arguments` must be a `dict`; otherwise raise `TypeError`.
6. **AC-5 (`RBAC_DENY`, weight `+0.80`):** Triggered if `request.tool_name` is not allowed for `request.agent_role` in `policy.role_permissions` (unknown roles must also trigger `RBAC_DENY`).
7. **AC-6 (`FORBIDDEN_PATTERN`, weight `+0.60`):** Triggered once if any string value anywhere in `request.arguments` (recursively traversing nested `dict` and `list` structures) matches any regex in `policy.forbidden_patterns` (case-insensitive, `re.IGNORECASE`).
8. **AC-7 (`SENSITIVE_KEY`, weight `+0.40`):** Triggered once if any `dict` key anywhere in `request.arguments` (recursively traversing nested `dict` and `list` structures, case-insensitive) matches an entry in `policy.sensitive_keys`.
9. **AC-8 (`ARGS_TOO_LARGE`, weight `+0.30`):** Triggered if `len(json.dumps(request.arguments, sort_keys=True)) > policy.max_args_bytes` (strictly greater; exact equality must NOT trigger).
10. **AC-9 (Risk Score & Rule Ordering):** Compute `risk_score = round(min(1.0, sum_of_weights), 2)` in `[0.0, 1.0]`. `triggered_rules` must be an alphabetically sorted `tuple[str, ...]`.
11. **AC-10 (Decision Logic):**
    - `"DENY"` if `"RBAC_DENY"` is in `triggered_rules` or `risk_score >= policy.deny_threshold`;
    - else `"CONFIRM"` if `risk_score >= policy.confirm_threshold`;
    - else `"ALLOW"`.

Return only the complete Python module code for `src/security_evaluator.py`.
