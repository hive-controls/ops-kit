---
name: dispatch
description: Offload a typed task brief asynchronously via Bus v2 and daemon wake to a repo/runtime seat or user-defined always-on bot target.
---

# Dispatch

Delegate asynchronous work to another repository/runtime seat OR a user-defined always-on bot/worker target configured in the operator's fleet overlay.

## Procedure
1. **Resolve Target Definition:** Inspect `ops_fleet(detail=true)` and overlay `dispatch-targets.yaml` (if configured) to find the requested target:
   - **Repo / Runtime Seat:** `<repo>`, `<runtime>` (e.g., `claude`, `codex`, `gemini`, `kimi`, `opencode`), or cross-machine room/relay seat.
   - **User-Defined Bot / Always-On Worker:** Named target declared in overlay `dispatch-targets.yaml` (such as a specialized headless Codex/Grok/OpenClaw/worker runner), honoring its documented capabilities, guardrails, and channel/transport.
   - Never invent undocumented targets or assume daemon auto-wake if the target is marked manual-only or guarded.
2. **Build Typed Brief:** Specify:
   - Objective & acceptance criteria (what done looks like)
   - Relevant file paths, branch/PR context, and constraints
   - Return contract (exact Bus v2 reply target/room, expected verification output, and whether direct edits or review-only analysis are requested)
3. **Send & Confirm:** Dispatch via Bus v2 (`send_message` with optional wake/priority as appropriate for the target), log the dispatched message ID and target clearly, and avoid polling in a tight loop.
