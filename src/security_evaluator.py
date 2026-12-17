"""Security evaluator for MCP tool-call requests (Week 1 baseline stub)."""

from __future__ import annotations

from src.audit_logger import EvaluationResult
from src.mcp_parser import MCPRequest
from src.policy_store import SecurityPolicy


def evaluate_tool_call(request: MCPRequest, policy: SecurityPolicy) -> EvaluationResult:
    """Evaluate an MCPRequest against a SecurityPolicy and return an EvaluationResult."""
    raise NotImplementedError("Reserved for Week 2 comparative experiment (Exp. A vs. Exp. B).")
