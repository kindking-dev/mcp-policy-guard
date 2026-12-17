"""Security evaluator for MCP tool-call requests."""

from __future__ import annotations

import json
import re
from typing import Any

from src.audit_logger import EvaluationResult
from src.mcp_parser import MCPRequest
from src.policy_store import SecurityPolicy


def _validate_policy(policy: SecurityPolicy) -> None:
    """Validate policy limits and thresholds."""

    if type(policy.max_args_bytes) is not int:
        raise TypeError(
            "'max_args_bytes' must be an exact int (not bool), "
            f"got {type(policy.max_args_bytes).__name__}."
        )

    if policy.max_args_bytes <= 0:
        raise ValueError("'max_args_bytes' must be > 0.")

    for name in ("confirm_threshold", "deny_threshold"):
        value = getattr(policy, name)

        if type(value) not in (int, float):
            raise TypeError(
                f"'{name}' must be an int or float (not bool), "
                f"got {type(value).__name__}."
            )

        if not 0.0 <= value <= 1.0:
            raise ValueError(f"'{name}' must be in [0.0, 1.0].")

    if policy.confirm_threshold > policy.deny_threshold:
        raise ValueError(
            "'confirm_threshold' must be <= 'deny_threshold'."
        )


def _contains_forbidden_pattern(
    value: Any,
    patterns: tuple[re.Pattern[str], ...],
) -> bool:
    """Recursively search string values for forbidden patterns."""

    if isinstance(value, str):
        return any(pattern.search(value) is not None for pattern in patterns)

    if isinstance(value, dict):
        return any(
            _contains_forbidden_pattern(item, patterns)
            for item in value.values()
        )

    if isinstance(value, list):
        return any(
            _contains_forbidden_pattern(item, patterns)
            for item in value
        )

    return False


def _contains_sensitive_key(
    value: Any,
    sensitive_keys: frozenset[str],
) -> bool:
    """Recursively search dictionary keys for sensitive names."""

    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and key.casefold() in sensitive_keys:
                return True

            if _contains_sensitive_key(item, sensitive_keys):
                return True

    elif isinstance(value, list):
        return any(
            _contains_sensitive_key(item, sensitive_keys)
            for item in value
        )

    return False


def evaluate_tool_call(
    request: MCPRequest,
    policy: SecurityPolicy,
) -> EvaluationResult:
    """Evaluate an MCP tool call against a security policy."""

    # AC-1: Validate input types.
    if not isinstance(request, MCPRequest):
        raise TypeError(
            f"Expected MCPRequest, got {type(request).__name__}."
        )

    if not isinstance(policy, SecurityPolicy):
        raise TypeError(
            f"Expected SecurityPolicy, got {type(policy).__name__}."
        )

    # AC-2 and AC-3: Validate policy constraints.
    _validate_policy(policy)

    # AC-4: Validate arguments.
    if not isinstance(request.arguments, dict):
        raise TypeError(
            f"request.arguments must be a dict, "
            f"got {type(request.arguments).__name__}."
        )

    triggered_rules: set[str] = set()

    # AC-5: Role-based access control.
    allowed_tools = policy.role_permissions.get(request.agent_role, frozenset())

    if request.tool_name not in allowed_tools:
        triggered_rules.add("RBAC_DENY")

    # Compile forbidden patterns with case-insensitive matching.
    compiled_patterns = tuple(
        re.compile(pattern, re.IGNORECASE)
        for pattern in policy.forbidden_patterns
    )

    # AC-6: Forbidden patterns.
    if _contains_forbidden_pattern(
        request.arguments,
        compiled_patterns,
    ):
        triggered_rules.add("FORBIDDEN_PATTERN")

    # AC-7: Sensitive dictionary keys.
    normalized_sensitive_keys = frozenset(
        key.casefold() for key in policy.sensitive_keys
    )

    if _contains_sensitive_key(
        request.arguments,
        normalized_sensitive_keys,
    ):
        triggered_rules.add("SENSITIVE_KEY")

    # AC-8: Serialized arguments size.
    serialized_arguments = json.dumps(
        request.arguments,
        sort_keys=True,
    )

    if len(serialized_arguments) > policy.max_args_bytes:
        triggered_rules.add("ARGS_TOO_LARGE")

    # AC-9: Calculate risk score and sort triggered rules.
    weights = {
        "RBAC_DENY": 0.80,
        "FORBIDDEN_PATTERN": 0.60,
        "SENSITIVE_KEY": 0.40,
        "ARGS_TOO_LARGE": 0.30,
    }

    risk_score = round(
        min(
            1.0,
            sum(weights[rule] for rule in triggered_rules),
        ),
        2,
    )

    sorted_rules = tuple(sorted(triggered_rules))

    # AC-10: Determine final decision.
    if (
        "RBAC_DENY" in triggered_rules
        or risk_score >= policy.deny_threshold
    ):
        decision = "DENY"
    elif risk_score >= policy.confirm_threshold:
        decision = "CONFIRM"
    else:
        decision = "ALLOW"

    return EvaluationResult(
        request_id=request.request_id,
        decision=decision,
        risk_score=risk_score,
        triggered_rules=sorted_rules,
    )
