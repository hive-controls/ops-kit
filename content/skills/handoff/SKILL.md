---
name: handoff
description: Save session continuity as an end-of-session handoff or mid-session --quick WIP checkpoint.
---

# Handoff

Preserve session state so the next session or machine can resume without re-discovering context.

## Usage
- `/handoff` — Full end-of-session handoff summary and continuity record.
- `/handoff --quick` — Mid-session WIP checkpoint (respecting repo commit, push, and trailer policy).

## Procedure
1. **Inspect State:** Check `git status`, `git diff --stat`, current branch, and latest test/check results. Never assume tests passed unless run after the final edit.
2. **Quick Mode (`--quick`):**
   - Refuse to commit directly to protected branches (`main`, `master`).
   - Only stage, commit, and push a WIP checkpoint when repository instructions/policy allow auto-commit and auto-push; otherwise record the WIP summary without committing. Follow repository commit trailer policy (by default omit AI attribution trailers unless `policy.allow_ai_attribution: true` or repo policy requires them).
3. **Full Handoff Mode:**
   - Record objective, verified progress, failing or unverified areas, modified files/branches, and ranked next 3 actions (`NEXT:`).
   - Persist durable continuity via `write_memory` (`kind: "checkpoint"`, concise `summary`, full structured `body`) and open/update the active workstream via `manage_thread` (plus the PR description where applicable).
