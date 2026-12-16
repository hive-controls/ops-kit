---
name: orient
description: Establish deterministic session or topic orientation across repo docs, config, memory, and code graph.
---

# Orient

Orient rapidly at session start or before modifying an unfamiliar area.

## Usage
- `/orient` — Cold-start repository bootstrap.
- `/orient <topic>` — Bounded context retrieval for a concrete subsystem, symbol, or decision.

## Procedure
1. **Bootstrap:** Run `opskit context` (or `opskit doctor --json` when context service is unavailable) and read `.opskit.yaml`, `AGENTS.md`, and recent commits.
2. **Topic Retrieval (`<topic>` provided):**
   - Query the codebase knowledge graph (`search_graph`, `trace_path`, `get_architecture`) before broad text search.
   - Recall relevant prior decisions and dead-ends via `opskit` memory tools.
   - Inspect only the target files, schemas, and tests governing `<topic>`.
3. **Output:** Summarize verified entry points, active invariants/constraints, relevant prior decisions, and immediate next step. Label unverified assumptions explicitly.
