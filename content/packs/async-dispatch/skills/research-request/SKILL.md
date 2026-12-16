---
name: research-request
description: Format a structured deep-research brief and dispatch it asynchronously via Bus v2 to the configured knowledge-library repo.
---

# Research Request

Offload deep, multi-lane research asynchronously so the receiving knowledge-library agent synthesizes durable, wiki-linked pages without filling the current context window.

## Procedure
1. **Resolve Target Repo:** Check `ops_fleet(detail=true)` or your overlay (`fleet-index.yaml` / `dispatch-targets.yaml`) for the configured knowledge-library repo target; do not hardcode personal repo paths. If none is configured, ask the operator which target repo should receive the request.
2. **Author Typed Brief:** Include:
   - Core question & decision this research informs
   - Required lanes (e.g., `--recent`, `--community`, primary docs, code examples)
   - Explicit constraints, non-goals, and expected output structure (sources, trade-offs, wiki links)
   - Callback repo/thread/room where the concise summary + links should be posted back
3. **Dispatch via Bus v2:** Send the brief via `send_message` targeting the knowledge-library repo (the daemon wakes online peers when configured), report the message ID cleanly, and continue local work.
4. **Verify Receipt Only on Demand:** Check `check_messages` later or await daemon wake notification when the synthesized answer arrives.
