---
name: retro
description: Run structured reflection via mid-session --incident post-mortem or end-of-session --drift retro.
---

# Retro

Capture root causes and rule-fidelity gaps when work goes wrong or a session concludes.

## Modes
- `/retro --incident` — Mid-session post-mortem after a failure, regression, or repeated fix loop.
- `/retro --drift` — End-of-session audit comparing session actions against repo rules (`AGENTS.md` / core rules).

## Procedure
1. **Pause Execution (`--incident`):** Stop further edits until the failure timeline and root cause are established from tool outputs and diffs.
2. **Audit Against Ground Truth (`--drift`):** Prefer a fresh subagent/reviewer to inspect the session diff and transcript against active rules for scope creep, skipped verification, or unverified claims.
3. **Output:** Produce concise findings (what happened, root cause, rule gap, concrete countermeasure) and propose `/memory save` or `/memory promote` for durable lessons.
