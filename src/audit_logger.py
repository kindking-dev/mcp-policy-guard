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
        """Return a read-only snapshot of recorded audit entries."""
        return tuple(self._records)

    def record(self, result: EvaluationResult) -> dict[str, Any]:
        """Validate and record an EvaluationResult with a UTC ISO-8601 timestamp.

        Args:
            result: The EvaluationResult produced by the security evaluator.

        Returns:
            The recorded audit entry dictionary.

        Raises:
            TypeError: If result is not an EvaluationResult.
            ValueError: If result.decision is not in VALID_DECISIONS.
        """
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
        """Return aggregate counts across all recorded decisions."""
        counts = {"ALLOW": 0, "CONFIRM": 0, "DENY": 0}
        for entry in self._records:
            counts[entry["decision"]] += 1
        return {
            "total": len(self._records),
            "counts": counts,
        }
