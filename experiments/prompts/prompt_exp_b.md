# Experiment B Prompt (Rich Project Context — Requirements + 7 Repository Files)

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

---

## Existing Repository Context (7 Files)

### 1. `README.md`
```markdown
# MCP Tool-Call Policy Guard

A lightweight, standard-library-only security validator for AI agent Model Context Protocol (MCP) tool-call requests.

## Research Context

This repository implements **Practical Assignment 1 (PA1): Context Engineering & AI-Assisted Development** as part of the Master's thesis:

> **Secure Model Context Protocol System for AI Agent Interaction with External Tools**

**Central Research Question (RQ):**
*How does providing additional project context (existing source code, data contracts, and development tests) affect the correctness (`TPR`, `ND`) and total development time (`TDT`) of an AI-generated MCP security evaluator?*

## Repository Structure

```text
mcp-policy-guard/
├── config/default_policy.json       # Default RBAC, pattern, key, and threshold policy
├── docs/                            # Requirements, development log, oral defence notes
├── experiments/                     # Exp. A & Exp. B prompts, raw outputs, and plots
├── report/                          # PA1 report template
├── scripts/evaluate_and_plot.py     # Comparative visualization script
├── src/
│   ├── mcp_parser.py                # MCPRequest parsing & normalization
│   ├── policy_store.py              # SecurityPolicy validation & JSON loading
│   ├── audit_logger.py              # EvaluationResult & AuditLogger
│   └── security_evaluator.py        # Target module (stub in v0.1-baseline)
└── tests/dev_tests/
    ├── test_baseline.py             # Baseline unit tests (parser, policy, logger)
    └── test_evaluator_dev.py        # 6 development tests for evaluate_tool_call
```

## Quick Start

```bash
pip install -r requirements.txt
pytest tests/dev_tests/test_baseline.py -v
```

On the `v0.1-baseline` tag, `src/security_evaluator.py` is intentionally a stub raising `NotImplementedError` prior to the Week 2 comparative experiment (Experiment A vs. Experiment B).
```

### 2. `src/mcp_parser.py`
```python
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
    """Parse and validate a raw MCP tool-call payload into an MCPRequest."""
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
```

### 3. `src/policy_store.py`
```python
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
    ...


def load_policy(path: str | Path) -> SecurityPolicy:
    policy_path = Path(path)
    raw_text = policy_path.read_text(encoding="utf-8")
    data = json.loads(raw_text)
    return validate_policy(data)
```

### 4. `src/audit_logger.py`
```python
"""Audit logging and evaluation result contracts for MCP tool calls."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

VALID_DECISIONS = frozenset({"ALLOW", "CONFIRM", "DENY"})


@dataclass(frozen=True)
class EvaluationResult:
    """Immutable outcome of evaluating an MCP tool call against a SecurityPolicy."""

    request_id: str
    decision: str
    risk_score: float
    triggered_rules: tuple[str, ...]


class AuditLogger:
    """In-memory audit logger for MCP tool-call evaluation results."""

    def __init__(self) -> None:
        self._records: list[dict[str, Any]] = []

    @property
    def records(self) -> tuple[dict[str, Any], ...]:
        return tuple(self._records)

    def record(self, result: EvaluationResult) -> dict[str, Any]:
        if not isinstance(result, EvaluationResult):
            raise TypeError(
                f"Expected EvaluationResult, got {type(result).__name__}."
            )
        if result.decision not in VALID_DECISIONS:
            raise ValueError(
                f"Invalid decision '{result.decision}'. Must be one of {sorted(VALID_DECISIONS)}."
            )

        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "request_id": result.request_id,
            "decision": result.decision,
            "risk_score": result.risk_score,
            "triggered_rules": result.triggered_rules,
        }
        self._records.append(entry)
        return entry

    def summary(self) -> dict[str, Any]:
        counts = {"ALLOW": 0, "CONFIRM": 0, "DENY": 0}
        for entry in self._records:
            counts[entry["decision"]] += 1
        return {"total": len(self._records), "counts": counts}
```

### 5. `src/security_evaluator.py`
```python
"""Security evaluator for MCP tool-call requests (Week 1 baseline stub)."""

from __future__ import annotations

from src.audit_logger import EvaluationResult
from src.mcp_parser import MCPRequest
from src.policy_store import SecurityPolicy


def evaluate_tool_call(request: MCPRequest, policy: SecurityPolicy) -> EvaluationResult:
    """Evaluate an MCPRequest against a SecurityPolicy and return an EvaluationResult."""
    raise NotImplementedError("Reserved for Week 2 comparative experiment (Exp. A vs. Exp. B).")
```

### 6. `config/default_policy.json`
```json
{
  "role_permissions": {
    "reader": ["read_file", "list_dir"],
    "developer": ["read_file", "list_dir", "write_file", "run_tests"],
    "admin": ["read_file", "list_dir", "write_file", "run_tests", "delete_file"]
  },
  "forbidden_patterns": [
    "\\.\\./",
    "\\.\\.\\\\",
    "&&",
    ";\\s*rm\\b",
    "\\|\\s*sh\\b"
  ],
  "sensitive_keys": [
    "password",
    "api_key",
    "secret",
    "token"
  ],
  "max_args_bytes": 256,
  "confirm_threshold": 0.3,
  "deny_threshold": 0.6
}
```

### 7. `tests/dev_tests/test_evaluator_dev.py`
```python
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
```
