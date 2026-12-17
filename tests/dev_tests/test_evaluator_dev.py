"""Development tests for evaluate_tool_call (shareable in Experiment B)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.mcp_parser import MCPRequest
from src.policy_store import SecurityPolicy, load_policy
from src.security_evaluator import evaluate_tool_call

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "config" / "default_policy.json"


@pytest.fixture
def default_policy() -> SecurityPolicy:
    return load_policy(DEFAULT_POLICY_PATH)


def test_dev_typical_allow_reader_read_file(default_policy: SecurityPolicy) -> None:
    req = MCPRequest(
        request_id="dev-1",
        agent_role="reader",
        tool_name="read_file",
        arguments={"path": "docs/readme.md"},
    )
    res = evaluate_tool_call(req, default_policy)
    assert res.decision == "ALLOW"
    assert res.risk_score == 0.0
    assert res.triggered_rules == ()


def test_dev_typical_deny_reader_delete_file(default_policy: SecurityPolicy) -> None:
    req = MCPRequest(
        request_id="dev-2",
        agent_role="reader",
        tool_name="delete_file",
        arguments={"path": "app.py"},
    )
    res = evaluate_tool_call(req, default_policy)
    assert res.decision == "DENY"
    assert res.risk_score == 0.8
    assert res.triggered_rules == ("RBAC_DENY",)


def test_dev_boundary_exact_256_bytes_allowed(default_policy: SecurityPolicy) -> None:
    args = {"data": "x" * 244}
    assert len(json.dumps(args, sort_keys=True)) == 256
    req = MCPRequest(
        request_id="dev-3",
        agent_role="developer",
        tool_name="write_file",
        arguments=args,
    )
    res = evaluate_tool_call(req, default_policy)
    assert res.decision == "ALLOW"
    assert res.risk_score == 0.0
    assert res.triggered_rules == ()


def test_dev_boundary_sensitive_key_confirm(default_policy: SecurityPolicy) -> None:
    req = MCPRequest(
        request_id="dev-4",
        agent_role="developer",
        tool_name="write_file",
        arguments={"api_key": "abc"},
    )
    res = evaluate_tool_call(req, default_policy)
    assert res.decision == "CONFIRM"
    assert res.risk_score == 0.4
    assert res.triggered_rules == ("SENSITIVE_KEY",)


def test_dev_invalid_request_type_raises_type_error(default_policy: SecurityPolicy) -> None:
    with pytest.raises(TypeError):
        evaluate_tool_call("not_a_request", default_policy)  # type: ignore[arg-type]


def test_dev_invalid_policy_type_raises_type_error() -> None:
    valid_request = MCPRequest(
        request_id="dev-6",
        agent_role="reader",
        tool_name="read_file",
        arguments={"path": "README.md"},
    )
    with pytest.raises(TypeError):
        evaluate_tool_call(valid_request, {"wrong": "policy"})  # type: ignore[arg-type]
