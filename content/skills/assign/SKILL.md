---
name: assign
description: Delegate bounded tasks or adversarial peer reviews across models with clear return contracts.
---

# Assign

Hand off bounded work or independent peer reviews to another model or subagent cleanly.

## Usage
- `/assign <task-or-review>` — Delegate a well-scoped task, second opinion, or adversarial diff review via subagents or catalog models (`ops_assign`, discovered via `ops_providers`).

## Procedure
1. **Select Target:** Use `ops_providers` (when configured in `providers.yaml`) to pick an explicit `provider/model`, alias, or capability tier, or launch a local subagent when repo edits/commands are needed.
2. **Scope Tightly:** Specify exact file ownership, read-only vs. write permissions, constraints, and verification commands.
3. **Return Contract:** Require the worker or model to report `VERIFIED` file paths, symbol names, diffs, and exact command outputs—never summaries from memory.
4. **Review Before Accepting:** Inspect returned reasoning or diffs and re-run critical tests locally before integrating or committing. Never use delegation to bypass safety gates or secret hygiene.
