# Oral Defence Notes — PA1: MCP Tool-Call Policy Guard

## 5–7 Minute Live Demo Script

1. **Problem & Thesis Motivation (1 min):**
   - Introduce the Master's thesis: *Secure Model Context Protocol System for AI Agent Interaction with External Tools*.
   - Explain why MCP tool calls need a deterministic security guard: prompt-injected or misbehaving agents can attempt RBAC escalation (`delete_file` as `reader`), path traversal (`../`), shell chaining (`&&`, `; rm`, `| sh`), secret exfiltration (`api_key`, `token`), or oversized argument payloads.
2. **Repository & Baseline Architecture (1.5 min):**
   - Show `config/default_policy.json`, `src/mcp_parser.py`, `src/policy_store.py`, and `src/audit_logger.py`.
   - Highlight strict type safety (`type(x) is not int` to reject `bool` in Python where `isinstance(True, int)` is `True`) and immutable `@dataclass(frozen=True)` contracts.
   - Show `v0.1-baseline` where `src/security_evaluator.py` was a `NotImplementedError` stub.
3. **Controlled Experiment Design: Exp. A vs. Exp. B (1.5 min):**
   - Show `experiments/prompts/prompt_exp_a.md` and `experiments/prompts/prompt_exp_b.md`, emphasizing that the functional requirements block is word-for-word identical.
   - Explain that Exp. B adds the 7 repository files (source contracts, default config, and 6 dev tests), while `eval_tests_private/test_evaluator_eval.py` remains strictly outside the repository.
4. **Live Test Execution & Results (1.5 min):**
   - Run `pytest tests/dev_tests/ -v` and `pytest ../eval_tests_private/test_evaluator_eval.py -v` (18 tests total).
   - Walk through `experiments/results/comparison.png` (`TPR` and `TDT` breakdown) and `docs/development_log.csv`.
5. **Key Takeaways & Next Steps (0.5–1 min):**
   - Summarize how context engineering impacted `TPR`, `ND`, and `TDT`, and preview PA2–PA5 (policy enforcement middleware, sandboxing, and end-to-end MCP server integration).

---

## Answers to the 7 PA1 Key Review Questions

### 1. What is the difference between Context Engineering and Prompt Engineering?
**Prompt engineering** optimizes the phrasing, tone, role framing, and step-by-step instructions within a single prompt. **Context engineering** designs the *entire information environment* supplied to the model—existing source files, exact type contracts, configuration schemas, and development tests—so the model grounds its output in real project constraints rather than guessing interfaces.

### 2. Which context elements in Exp. B were most influential, and why?
- **Existing data contracts (`src/mcp_parser.py`, `src/policy_store.py`, `src/audit_logger.py`):** Prevented signature mismatches, wrong attribute names, and `EvaluationResult` field ordering errors.
- **Development tests (`tests/dev_tests/test_evaluator_dev.py`):** Anchored exact edge-case semantics such as `json.dumps(..., sort_keys=True)` byte-length boundaries (256 vs. 257 bytes) and `triggered_rules` tuple sorting.
- **Default policy (`config/default_policy.json`):** Clarified concrete regex patterns and lowercase key/role conventions.

### 3. Why must Acceptance Criteria (AC-1 to AC-10) be defined *before* invoking AI?
Defining AC beforehand establishes an objective, unambiguous oracle. Without pre-defined AC, a developer may unconsciously accept plausible-looking AI output ("vibe coding") or shift requirements to match what the AI happened to generate, invalidating both software quality and experimental measurement.

### 4. Why must `eval_tests_private/` stay hidden from the AI?
Keeping the 6 held-out evaluation tests strictly outside the repository and out of all prompts prevents **test-set leakage / overfitting**. If the AI sees the evaluation tests, `TPR` measures memorization/pattern-matching against known test inputs rather than true generalization to unseen edge cases (nested structures, `bool` vs `int`, inverted thresholds, 257-byte boundary).

### 5. What are the Independent, Dependent, and Controlled variables in this experiment?
- **Independent Variable (IV):** Context richness (Exp. A: functional requirements only vs. Exp. B: identical requirements + 7 repository files).
- **Dependent Variables (DVs):** Held-out True Positive Rate (`TPR %`), Number of distinct root-cause defects (`ND`), and Total Development Time (`TDT = T_impl + T_verif + T_corr` in minutes).
- **Controlled Variables:** Same AI model and version, clean chat session per run, first-response-only evaluation, identical functional requirements text, and identical held-out evaluation test suite.

### 6. Does providing more context *always* guarantee better correctness?
No. Excessive, irrelevant, or contradictory context can dilute attention ("lost in the middle"), introduce stale assumptions, or bias the model toward over-fitting to dev tests while missing general requirements. Context must be **curated, accurate, and contract-aligned**—which is why empirical measurement (`TPR`, `ND`) is necessary.

### 7. What factors threaten or support reproducibility in AI-assisted software experiments?
- **Threats:** Model version drift (silent backend updates), non-deterministic sampling (`temperature > 0`), chat history contamination, and inconsistent timing/defect-counting definitions.
- **Mitigations:** Pinning and recording exact model name/version, using fresh clean chats, saving raw first responses untouched (`exp_a_raw.py`, `exp_b_raw.py`), tagging `v0.1-baseline` in Git before running experiments, and logging `T_impl`, `T_verif`, `T_corr` in `docs/development_log.csv`.
