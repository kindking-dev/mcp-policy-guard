"""Baseline unit tests for mcp_parser, policy_store, and audit_logger."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.audit_logger import AuditLogger, EvaluationResult
from src.mcp_parser import MCPRequest, parse_mcp_request
from src.policy_store import SecurityPolicy, load_policy, validate_policy

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "default_policy.json"


def test_parse_valid_request_and_normalization() -> None:
    payload = {
        "request_id": "  req-001  ",
        "agent_role": "  Developer ",
        "tool_name": " read_file ",
        "arguments": {"path": "README.md"},
    }
    req = parse_mcp_request(payload)
    assert isinstance(req, MCPRequest)
    assert req.request_id == "req-001"
    assert req.agent_role == "developer"
    assert req.tool_name == "read_file"
    assert req.arguments == {"path": "README.md"}


def test_parse_missing_field_raises_value_error() -> None:
    payload = {
        "request_id": "req-002",
        "agent_role": "reader",
        "arguments": {},
    }
    with pytest.raises(ValueError, match="Missing required"):
        parse_mcp_request(payload)


def test_parse_non_dict_arguments_raises_type_error() -> None:
    payload = {
        "request_id": "req-003",
        "agent_role": "reader",
        "tool_name": "read_file",
        "arguments": ["not", "a", "dict"],
    }
    with pytest.raises(TypeError, match="arguments"):
        parse_mcp_request(payload)


def test_load_default_policy() -> None:
    policy = load_policy(DEFAULT_POLICY_PATH)
    assert isinstance(policy, SecurityPolicy)
    assert policy.max_args_bytes == 256
    assert policy.confirm_threshold == 0.3
    assert policy.deny_threshold == 0.6
    assert "read_file" in policy.role_permissions["reader"]
    assert "delete_file" in policy.role_permissions["admin"]
    assert "api_key" in policy.sensitive_keys


def test_validate_policy_rejects_bool_max_args_bytes() -> None:
    raw = {
        "role_permissions": {"reader": ["read_file"]},
        "forbidden_patterns": ["&&"],
        "sensitive_keys": ["token"],
        "max_args_bytes": True,
        "confirm_threshold": 0.3,
        "deny_threshold": 0.6,
    }
    with pytest.raises(TypeError):
        validate_policy(raw)


def test_audit_logger_record_and_summary() -> None:
    logger = AuditLogger()
    logger.record(EvaluationResult("req-1", "ALLOW", 0.0, ()))
    logger.record(EvaluationResult("req-2", "CONFIRM", 0.4, ("SENSITIVE_KEY",)))
    logger.record(EvaluationResult("req-3", "DENY", 0.8, ("RBAC_DENY",)))

    summary = logger.summary()
    assert summary == {
        "total": 3,
        "counts": {"ALLOW": 1, "CONFIRM": 1, "DENY": 1},
    }
    assert len(logger.records) == 3
    assert "T" in logger.records[0]["timestamp"]
