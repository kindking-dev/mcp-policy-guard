"""Security policy data model, validation, and JSON loader."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_REQUIRED_POLICY_KEYS = (
    "role_permissions",
    "forbidden_patterns",
    "sensitive_keys",
    "max_args_bytes",
    "confirm_threshold",
    "deny_threshold",
)


def _validate_max_args_bytes(value: Any) -> int:
    """Ensure max_args_bytes is an exact int (not bool) and strictly positive."""
    if type(value) is not int:
        raise TypeError(
            f"'max_args_bytes' must be an exact int (not bool), got {type(value).__name__}."
        )
    if value <= 0:
        raise ValueError(f"'max_args_bytes' must be > 0, got {value}.")
    return value


def _validate_threshold(value: Any, name: str) -> float:
    """Ensure a threshold is a numeric int/float (not bool) within [0.0, 1.0]."""
    if type(value) not in (int, float):
        raise TypeError(
            f"'{name}' must be an int or float (not bool), got {type(value).__name__}."
        )
    numeric = float(value)
    if not (0.0 <= numeric <= 1.0):
        raise ValueError(f"'{name}' must be in [0.0, 1.0], got {numeric}.")
    return numeric


@dataclass(frozen=True)
class SecurityPolicy:
    """Immutable security policy governing MCP tool-call evaluation."""

    role_permissions: dict[str, frozenset[str]]
    forbidden_patterns: tuple[str, ...]
    sensitive_keys: frozenset[str]
    max_args_bytes: int
    confirm_threshold: float
    deny_threshold: float

    def __post_init__(self) -> None:
        _validate_max_args_bytes(self.max_args_bytes)
        confirm = _validate_threshold(self.confirm_threshold, "confirm_threshold")
        deny = _validate_threshold(self.deny_threshold, "deny_threshold")
        if confirm > deny:
            raise ValueError(
                f"'confirm_threshold' ({confirm}) must be <= 'deny_threshold' ({deny})."
            )
        for pattern in self.forbidden_patterns:
            if not isinstance(pattern, str):
                raise TypeError(
                    f"Forbidden pattern must be str, got {type(pattern).__name__}."
                )
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"Invalid regex in forbidden_patterns '{pattern}': {exc}") from exc


def validate_policy(data: dict[str, Any]) -> SecurityPolicy:
    """Validate a raw policy dictionary and return a SecurityPolicy instance.

    Args:
        data: Raw dictionary loaded from a policy configuration file.

    Returns:
        A validated, immutable SecurityPolicy instance.

    Raises:
        TypeError: If data or any field has an invalid type (including bool for ints/floats).
        ValueError: If required keys are missing, thresholds are out of range, or regexes fail.
    """
    if not isinstance(data, dict):
        raise TypeError(f"Policy data must be a dict, got {type(data).__name__}.")

    missing = [key for key in _REQUIRED_POLICY_KEYS if key not in data]
    if missing:
        raise ValueError(f"Missing required policy keys: {', '.join(missing)}.")

    raw_roles = data["role_permissions"]
    if not isinstance(raw_roles, dict):
        raise TypeError(
            f"'role_permissions' must be a dict, got {type(raw_roles).__name__}."
        )
    role_permissions: dict[str, frozenset[str]] = {}
    for role, tools in raw_roles.items():
        if not isinstance(role, str) or not role.strip():
            raise ValueError("All role names in 'role_permissions' must be non-empty strings.")
        if not isinstance(tools, (list, tuple, set, frozenset)):
            raise TypeError(
                f"Tools for role '{role}' must be a sequence or set, got {type(tools).__name__}."
            )
        cleaned_tools = []
        for tool in tools:
            if not isinstance(tool, str) or not tool.strip():
                raise ValueError(f"Tool names for role '{role}' must be non-empty strings.")
            cleaned_tools.append(tool.strip())
        role_permissions[role.strip().lower()] = frozenset(cleaned_tools)

    raw_patterns = data["forbidden_patterns"]
    if not isinstance(raw_patterns, (list, tuple)):
        raise TypeError(
            f"'forbidden_patterns' must be a list or tuple, got {type(raw_patterns).__name__}."
        )
    patterns: list[str] = []
    for pattern in raw_patterns:
        if not isinstance(pattern, str):
            raise TypeError(
                f"Each forbidden pattern must be a str, got {type(pattern).__name__}."
            )
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ValueError(f"Invalid regex pattern '{pattern}': {exc}") from exc
        patterns.append(pattern)

    raw_sensitive = data["sensitive_keys"]
    if not isinstance(raw_sensitive, (list, tuple, set, frozenset)):
        raise TypeError(
            f"'sensitive_keys' must be a sequence or set, got {type(raw_sensitive).__name__}."
        )
    sensitive_keys: set[str] = set()
    for key in raw_sensitive:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("All entries in 'sensitive_keys' must be non-empty strings.")
        sensitive_keys.add(key.strip().lower())

    max_args_bytes = _validate_max_args_bytes(data["max_args_bytes"])
    confirm_threshold = _validate_threshold(data["confirm_threshold"], "confirm_threshold")
    deny_threshold = _validate_threshold(data["deny_threshold"], "deny_threshold")

    return SecurityPolicy(
        role_permissions=role_permissions,
        forbidden_patterns=tuple(patterns),
        sensitive_keys=frozenset(sensitive_keys),
        max_args_bytes=max_args_bytes,
        confirm_threshold=confirm_threshold,
        deny_threshold=deny_threshold,
    )


def load_policy(path: str | Path) -> SecurityPolicy:
    """Load and validate a SecurityPolicy from a JSON file."""
    policy_path = Path(path)
    raw_text = policy_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    return validate_policy(data)
