---
name: ops
description: Run opskit repository and machine operations (enroll, sync, doctor, profile, equip).
---

# Ops

Thin operational wrapper delegating configuration, synchronization, and diagnostics to the `opskit` CLI.

## Commands
- `opskit enroll [--profile solo|standard|team] [--public-repo] [--packs <name>]` — Initialize `.opskit.yaml` in the current repo.
- `opskit profile <init|set-harness|set-mcp>` — Manage machine-global `profile.yaml`.
- `opskit sync [--check]` — Project rules, skills, and secret-ref MCP configs across enabled harnesses.
- `opskit doctor [--json] [--ci]` — Verify budgets, embedded schemas, denylist cleanliness, equip refs, and harness health.
- `opskit equip check` / `opskit exec-env --secret KEY -- <cmd>` — Validate secret references and inject secrets strictly into child-process memory.

## Rules
- Never hand-edit generated lock ledgers or write plaintext secrets into harness configs.
- Run `opskit sync --check` or `opskit doctor` after changing `.opskit.yaml` or `profile.yaml`.
