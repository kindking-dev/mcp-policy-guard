"""Parser and validator for incoming MCP tool-call requests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_REQUIRED_FIELDS = ("request_id", "agent_role", "tool_name", "arguments")


@dataclass(frozen=True)
class MCPRequest:
    """Normalized representation of an MCP tool-call request."""

    request_id: str
    agent_role: str
    tool_name: str
    arguments: dict[str, Any]


def _require_non_empty_str(value: Any, field_name: str) -> str:
    """Validate that a field is a non-empty string and return it stripped."""
    if not isinstance(value, str):
        raise TypeError(f"Field '{field_name}' must be a str, got {type(value).__name__}.")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"Field '{field_name}' must be a non-empty string.")
    return stripped


def parse_mcp_request(payload: dict[str, Any]) -> MCPRequest:
    """Parse and validate a raw MCP tool-call payload into an MCPRequest.

    Args:
        payload: Raw dictionary representing an MCP tool-call request.

    Returns:
        A normalized, immutable MCPRequest instance.

    Raises:
        TypeError: If payload is not a dict, string fields are not str, or
            arguments is not a dict.
        ValueError: If required keys are missing or string fields are empty.
    """
    if not isinstance(payload, dict):
        raise TypeError(f"Payload must be a dict, got {type(payload).__name__}.")

    missing = [key for key in _REQUIRED_FIELDS if key not in payload]
    if missing:
        raise ValueError(f"Missing required MCP request fields: {', '.join(missing)}.")

    request_id = _require_non_empty_str(payload["request_id"], "request_id")
    agent_role = _require_non_empty_str(payload["agent_role"], "agent_role").lower()
    tool_name = _require_non_empty_str(payload["tool_name"], "tool_name")

    arguments = payload["arguments"]
    if not isinstance(arguments, dict):
        raise TypeError(f"Field 'arguments' must be a dict, got {type(arguments).__name__}.")

    return MCPRequest(
        request_id=request_id,
        agent_role=agent_role,
        tool_name=tool_name,
        arguments=arguments,
    )
