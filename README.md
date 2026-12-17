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
