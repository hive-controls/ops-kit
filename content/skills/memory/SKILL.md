---
name: memory
description: Save or recall curated memory, run human-confirmed /memory promote, consolidate entries, and manage threads.
---

# Memory

Manage curated cross-session memory, multi-session threads, and doc graduation.

## Subcommands
- `/memory save <insight>` — Persist a decision, dead-end, or invariant with provenance and scope.
- `/memory recall <query>` — Search curated memory by keyword, scope, or thread before repeating past work.
- `/memory promote <id> <target-doc>` — Graduate a verified conclusion into a canonical doc, then stamp it with `promote_memory` (requires explicit human confirmation before editing the doc).
- `/memory consolidate` — Review duplicate, superseded, or contradicted entries and merge cleanly.
- `/memory thread <start|close|list|attach> [name]` — Tag ongoing multi-session work arcs.

## Rules
- Record concise `title`, `purpose`, `body`, and source provenance; exclude raw noise.
- Never auto-promote into canonical documentation without explicit user approval of both content and target file.
