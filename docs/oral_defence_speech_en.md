# Oral Defence Speech (English) — PA1: MCP Tool-Call Policy Guard

**Target Duration:** ~5 minutes 50 seconds (5.5–6 minutes)  
**Project:** *MCP Tool-Call Policy Guard: A Lightweight Security Validator for AI Agent Tool Calls*  
**Thesis:** *Secure Model Context Protocol System for AI Agent Interaction with External Tools*  

---

## 1. Full Spoken Script (~5:50)

### `0:00–0:50` — Opening, Thesis Link & Problem
`[ACTION: Show README.md and docs/requirements.md on screen]`

Good day. My project for Practical Assignment 1 is **MCP Tool-Call Policy Guard**, a lightweight, standard-library-only security validator for AI agent tool calls.

This work directly supports my Master's thesis: *"Secure Model Context Protocol System for AI Agent Interaction with External Tools."* When an AI agent connects to filesystems or shells through MCP, a single prompt-injected or misrouted tool call can trigger unauthorized file deletion, path traversal, shell injection, or secret leakage. Before any tool executes, we need a deterministic policy guard.

Our central research question for PA1 is: *How does providing additional project context—specifically existing source code, data contracts, and development tests—affect the correctness (`TPR`, `ND`) and total development time (`TDT`) of an AI-generated MCP security evaluator?*

---

### `0:50–2:10` — Architecture & Live Prototype Demo
`[ACTION: Open src/mcp_parser.py, src/policy_store.py, src/audit_logger.py, and src/security_evaluator.py]`

The prototype is built around four cleanly separated modules using only the Python standard library:
1. **`mcp_parser.py`** parses raw JSON payloads into an immutable `MCPRequest`, stripping whitespace and normalizing `agent_role` to lowercase.
2. **`policy_store.py`** loads `config/default_policy.json` into a frozen `SecurityPolicy`. Notice our strict type guards: in Python, `isinstance(True, int)` is `True`, so we explicitly check `type(x) is not int` for `max_args_bytes` and `type(x) not in (int, float)` for thresholds, while enforcing `0.0 <= confirm_threshold <= deny_threshold <= 1.0` and compiling regex patterns.
3. **`audit_logger.py`** defines `EvaluationResult` and `AuditLogger`, recording every decision—`ALLOW`, `CONFIRM`, or `DENY`—with a UTC ISO-8601 timestamp.
4. **`security_evaluator.py`** is the target module for our experiment. It evaluates four rules—`RBAC_DENY` (`+0.80`), recursive `FORBIDDEN_PATTERN` (`+0.60`), recursive case-insensitive `SENSITIVE_KEY` (`+0.40`), and `ARGS_TOO_LARGE` (`+0.30` when serialized JSON strictly exceeds `max_args_bytes`)—normalizes `risk_score` to `[0.0, 1.0]`, sorts `triggered_rules` alphabetically, and outputs the final decision.

---

### `2:10–3:20` — Experimental Setup (Exp. A vs. Exp. B)
`[ACTION: Show experiments/prompts/prompt_exp_a.md and prompt_exp_b.md side-by-side; highlight git tag v0.1-baseline]`

To test the effect of context engineering cleanly, we froze the repository at tag `v0.1-baseline` (commit `0f08dc1d`), where `security_evaluator.py` was strictly a `NotImplementedError` stub.

We then ran two independent, clean chats using the same AI platform—**ChatGPT Free Tier, Instant mode**—taking only the **first response** from each chat:
- **Experiment A (Minimal Context)** received only `prompt_exp_a.md` with the 10 acceptance criteria.
- **Experiment B (Rich Context)** received the **word-for-word identical** functional requirements block, plus 7 existing repository files: `README.md`, our three contract modules, the stub, `default_policy.json`, and 6 shareable development tests.

Crucially, our 6 held-out evaluation tests in `eval_tests_private/test_evaluator_eval.py` were kept **strictly outside** the Git repository and were never shown to the model.

---

### `3:20–4:50` — Live Evaluation Tests & Results
`[ACTION: Run pytest in terminal and display experiments/results/comparison.png]`

Let's look at what happened empirically when we tested both raw first responses against the 6 held-out evaluation tests:
- **Experiment A (Raw)** scored **0 out of 6** (`TPR = 0.0%`, `ND = 1`). Why? Because without seeing our repository structure, the model hallucinated `from .models import MCPRequest, SecurityPolicy, EvaluationResult`, which immediately failed with `ModuleNotFoundError: No module named 'src.models'`. Once we fixed only that 1-line import path in `exp_a_fixed.py`, it passed **6 out of 6** (`100.0%`).
- **Experiment B (Raw)**, grounded in the 7 repository files, imported the exact modules (`src.mcp_parser`, `src.policy_store`, `src.audit_logger`) and passed **6 out of 6** held-out tests (`TPR = 100.0%`, `ND = 0`) on the very first attempt with zero manual edits.

As shown in `comparison.png`, automated test runtime was `0.0012 min` for Exp. A (`0.0584s` raw run + `0.0157s` post-fix re-run) versus `0.0001 min` (`0.0075s` raw run) for Exp. B (`0.0` human correction), while `T_impl` was approximately `8–9 s` (`~0.14 min`, user estimate without a stopwatch) in both runs. After integrating Exp. B into `src/security_evaluator.py` and performing a focused code review, all **18 out of 18 tests** (6 baseline + 6 dev + 6 held-out eval) pass in `0.06s` on tag `v1.0-final` (commit `85af201a`).

---

### `4:50–5:50` — Conclusions, Honest Limitations & PA2–PA5 Roadmap
`[ACTION: Show report/PA1_Report_Template.md Section 6]`

Our main takeaway directly confirms the **Interface Mismatch Problem** from Lecture 1: even when an LLM generates sound security logic, withholding real project contracts causes an immediate integration failure (`0%` raw pass rate), whereas curated repository context achieves `100%` first-attempt integration.

We also report four honest limitations:
1. With 6 held-out evaluation tests, each test represents `16.67` percentage points of `TPR`.
2. This is a single-run comparison per condition.
3. ChatGPT Free Tier Instant mode does not expose the exact backend model revision in the UI.
4. `T_impl` (`~8–9 s`, `~0.14 min`) was an approximate user estimate without a stopwatch, and human edit time for Exp. A's 1-line import fix was also not stopwatch-measured, so only automated test runtimes (`0.0584s`, `0.0157s`, `0.0075s`) are timed precisely.

In PA2 through PA5, we will extend this core validator into a full Secure MCP Gateway with prompt-injection detection, per-agent rate limiting, and behavioral anomaly detection. Thank you—I am ready for your questions.

---

## 2. Exact Live Demo Terminal Commands

```powershell
# 1. Show baseline vs. final Git history and tags
cd c:\Users\Islam\Desktop\ASS\ASD_1\mcp-policy-guard
git log --oneline --decorate -n 2

# 2. Reproduce Exp. A raw ModuleNotFoundError (from .models import ...)
python -c "import importlib.util, sys; sys.path.insert(0, '.'); import src; s = importlib.util.spec_from_file_location('src.security_evaluator', 'experiments/exp_a/exp_a_raw.py'); m = importlib.util.module_from_spec(s); m.__package__ = 'src'; sys.modules['src.security_evaluator'] = m; s.loader.exec_module(m)"

# 3. Run the complete 18-test suite (6 baseline + 6 dev + 6 private held-out eval)
python -m pytest tests/dev_tests/ ../eval_tests_private/test_evaluator_eval.py -v
```

---

## 3. Short Spoken Answers to the 7 PA1 Key Review Questions

1. **Context Engineering vs. Prompt Engineering:**
   Prompt engineering focuses on how we phrase instructions inside a single prompt. Context engineering designs the entire information environment—existing source files, exact type contracts, configuration schemas, and development tests—so the model grounds its code in real project interfaces rather than guessing.

2. **Which elements of project context influence AI-generated code quality:**
   In our experiment, the existing module contracts (`mcp_parser.py`, `policy_store.py`, `audit_logger.py`) were the most decisive because they prevented Exp. A's `src.models` import hallucination. Configuration files (`default_policy.json`) and dev tests (`test_evaluator_dev.py`) also anchor exact edge-case behavior such as byte-length boundaries and rule sorting.

3. **Why acceptance criteria must be defined before interacting with an AI assistant:**
   Pre-defined acceptance criteria act as an objective oracle before any code is generated. Without them, a developer risks "vibe coding"—subconsciously adjusting expectations to match whatever plausible-looking output the AI produced.

4. **Why evaluation tests must be withheld from the AI assistant:**
   Keeping `eval_tests_private/` outside the repository prevents test-set leakage. If the AI sees the evaluation tests, `TPR` measures memorization of those exact inputs rather than true generalization to unseen edge cases like `257`-byte payloads or `bool` vs. `int` checks.

5. **Independent, dependent, and controlled variables in this experiment:**
   The **independent variable** is context richness (minimal requirements in Exp. A vs. requirements + 7 repo files in Exp. B). The **dependent variables** are held-out `TPR (%)`, distinct root-cause defects (`ND`), and development time components (`TDT`). The **controlled variables** are the AI platform/mode, clean chat sessions, first-response-only rule, identical functional requirements, and identical held-out tests.

6. **Whether increasing context amount guarantees improved code correctness:**
   No—more context does not automatically mean better code. Dumping irrelevant or contradictory files can dilute model attention or cause overfitting to development tests; context must be curated, accurate, and aligned with the module contracts.

7. **Factors influencing reproducibility of generative AI experiments:**
   Reproducibility is affected by silent backend model updates (such as ChatGPT Free Tier not exposing its exact revision), stochastic sampling (`temperature > 0`), and chat history leakage. We mitigate these by pinning `v0.1-baseline` in Git, using fresh chats, saving raw first responses untouched, and logging exact verification commands.

---

## 4. Quick Backup Answers to 3 Tough Follow-Up Questions

- **"Why only 6 evaluation tests?"**
  Six tests were chosen to balance clean coverage across three structured categories—2 typical, 2 boundary (`257`-byte size, unknown role + multi-rule), and 2 invalid (`bool` `max_args_bytes`, inverted thresholds)—matching the 6 dev tests in a 1:1 split. We explicitly acknowledge in Section 6.2 that each test represents `16.67` percentage points of `TPR`, and we plan larger adversarial suites in PA2–PA5.

- **"Why wasn't `T_impl` measured with a stopwatch?"**
  In ChatGPT Free Tier Instant mode, both responses streamed in roughly `8–9 s` (`~0.14 min`), and we did not run a manual stopwatch during generation or the 1-line import edit. Rather than fabricating precision, we recorded `T_impl` honestly as `~8–9 s (~0.14 min, approx. user estimate, no stopwatch)` and timed only our automated test runs (`0.0584s`, `0.0157s`, `0.0075s`) precisely.

- **"Was Experiment A's actual security logic wrong?"**
  No—and that is the most interesting finding. Once we fixed only the 1-line hallucinated import (`from .models import ...`) in `exp_a_fixed.py`, Exp. A passed all `6/6` held-out evaluation tests, proving its security logic was sound and that the `0%` raw score was purely an interface-mismatch failure caused by missing repository context.
