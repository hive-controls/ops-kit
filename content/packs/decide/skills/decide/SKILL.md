---
name: decide
description: Run calibrated bounded decisions (yes_no, choice, rubric) through configured decision models via ops_decide.
---

# Decide

Execute bounded, repeatable classification, gating, or rubric-scoring calls against fast/calibrated models declared in `providers.yaml`.

## Modes
- `yes_no` — Binary gate with calibrated confidence and rationale.
- `choice` — Mutually exclusive selection across `choices` (`>= 2`).
- `rubric` — Structured evaluation against an explicit scoring rubric.

## Procedure
1. Pass concrete `question`, concise `context`, and explicit `choices` or `rubric`.
2. Let `ops_decide` select your configured `decide`-capable model (or pass an explicit `model` alias / `tier`).
3. Inspect `decision`, `confidence`, and `probabilities`; never replace deterministic safety/syntax checks (like shell AST or denylist gates) with probabilistic model calls.
