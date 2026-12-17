import json
import re

from typing import Any

from src.audit_logger import EvaluationResult
from src.mcp_parser import MCPRequest
from src.policy_store import SecurityPolicy


def evaluate_tool_call(
    request: MCPRequest,
    policy: SecurityPolicy
) -> EvaluationResult:
    """Evaluate an MCP tool call against the security policy."""

    # AC-1: Validate input types
    if not isinstance(request, MCPRequest):
        raise TypeError("request must be an MCPRequest instance")

    if not isinstance(policy, SecurityPolicy):
        raise TypeError("policy must be a SecurityPolicy instance")

    # AC-2: Validate max_args_bytes
    if type(policy.max_args_bytes) is not int:
        raise TypeError("max_args_bytes must be an exact int")

    if policy.max_args_bytes <= 0:
        raise ValueError("max_args_bytes must be greater than 0")

    # AC-3: Validate thresholds
    for name, value in (
        ("confirm_threshold", policy.confirm_threshold),
        ("deny_threshold", policy.deny_threshold),
    ):
        if type(value) not in (int, float):
            raise TypeError(f"{name} must be an int or float")

        if not 0.0 <= value <= 1.0:
            raise ValueError(f"{name} must be between 0.0 and 1.0")

    if policy.confirm_threshold > policy.deny_threshold:
        raise ValueError(
            "confirm_threshold must be <= deny_threshold"
        )

    # AC-4: Validate arguments
    if not isinstance(request.arguments, dict):
        raise TypeError("request.arguments must be a dict")

    triggered_rules = set()

    # AC-5: RBAC_DENY
    allowed_tools = policy.role_permissions.get(request.agent_role, frozenset())

    if request.tool_name not in allowed_tools:
        triggered_rules.add("RBAC_DENY")

    # AC-6 and AC-7: Recursive argument inspection
    forbidden_regexes = [
        re.compile(pattern, re.IGNORECASE)
        for pattern in policy.forbidden_patterns
    ]

    sensitive_keys = {
        key.lower() for key in policy.sensitive_keys
        if isinstance(key, str)
    }

    def inspect(value: Any) -> None:
        if isinstance(value, dict):
            for key, nested_value in value.items():
                if isinstance(key, str) and key.lower() in sensitive_keys:
                    triggered_rules.add("SENSITIVE_KEY")

                inspect(nested_value)

        elif isinstance(value, list):
            for item in value:
                inspect(item)

        elif isinstance(value, str):
            if "FORBIDDEN_PATTERN" not in triggered_rules:
                for pattern in forbidden_regexes:
                    if pattern.search(value):
                        triggered_rules.add("FORBIDDEN_PATTERN")
                        break

    inspect(request.arguments)

    # AC-8: Arguments size validation
    serialized_arguments = json.dumps(
        request.arguments,
        sort_keys=True
    )

    if len(serialized_arguments) > policy.max_args_bytes:
        triggered_rules.add("ARGS_TOO_LARGE")

    # AC-9: Calculate risk score
    weights = {
        "RBAC_DENY": 0.80,
        "FORBIDDEN_PATTERN": 0.60,
        "SENSITIVE_KEY": 0.40,
        "ARGS_TOO_LARGE": 0.30,
    }

    risk_score = round(
        min(1.0, sum(weights[rule] for rule in triggered_rules)),
        2
    )

    sorted_rules = tuple(sorted(triggered_rules))

    # AC-10: Determine decision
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
