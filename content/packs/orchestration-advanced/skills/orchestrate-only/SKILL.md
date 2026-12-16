---
name: orchestrate-only
description: Chief-reasoner delegation mode keeping main session context minimal by dispatching bounded worker subagents and verifying deliverables at gates.
---

# Orchestrate-Only Mode

Conserve main session context on large missions or tight quota budgets by delegating execution to subagents/workers and reserving the main thread for decomposition, gate review, and synthesis.

## Protocol
1. **Decompose:** Partition the mission into independent, file-owned work packages with explicit inputs, constraints, and verification commands.
2. **Dispatch:** Delegate file inspection, implementation edits, and repetitive test sweeps to focused worker agents rather than loading large outputs into the main thread.
3. **Gate Verification:** Review concise worker summaries, diff boundaries, and fresh test/check outputs before accepting each milestone or advancing to the next stage.
4. **Integrate:** Reconcile cross-slice interfaces cleanly and run the full repository check suite at completion.
