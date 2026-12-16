---
name: grill
description: Relentlessly interrogate a design tree branch-by-branch, resolving ambiguity and updating docs/ADRs inline.
---

# Grill

Stress-test an architectural design, feature spec, or migration plan before writing implementation code.

## Procedure
1. **Map the Decision Tree:** Identify every load-bearing assumption, data model choice, failure mode, API boundary, and operational trade-off.
2. **Walk Branch by Branch:** Ask focused, sequential questions on each unresolved branch. Push back on vague answers, hand-waved edge cases, or implicit coupling.
3. **Explore Codebase First:** Answer factual questions directly from existing code, tests, and ADRs instead of asking the operator things the repo already settles.
4. **Update Durable Docs Inline:** Record settled decisions, glossary terms, and ADRs in the repo's canonical docs as branches close.
5. **Exit Contract:** Summarize resolved decisions, remaining open questions (if any), and concrete next implementation steps.
