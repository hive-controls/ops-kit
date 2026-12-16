# Peer-Invalidation & Multi-Agent Reconciliation

When a peer agent (bus partner, reviewer sub-agent, or parallel worker) challenges or invalidates a claim, root cause, or design conclusion you committed, record a concise **reconciliation entry before the next handoff**:

1. **Identify invalidating evidence:** Cite the peer's counter-evidence, failing test, or control check with its message ID and commit, file, or artifact reference.
2. **Re-check raw code and data directly:** Re-verify your claims, diffs, or measurements against the counter-evidence before defending or conceding. Decide on observed evidence, never authority.
3. **Mark invalidated claims `SUPERSEDED`:** Record a one-line disposition and mark the prior claim `SUPERSEDED` wherever it stays active (notes, summaries, logs, handoffs). Never delete history silently; supersession preserves the audit trail and stops fresh sessions from re-adopting stale conclusions.
4. **State reopen conditions:** Name the exact observation, reproduction, or code change required to reopen so future sessions can test it without re-deriving history.

## Model-Shift & Bus Reconciliation

- Before publishing a decision or result revising a standing claim a peer relies on, check your peer/bus inbox for newer messages first.
- If a peer posted a concurrent correction or invalidation on the same subject, merge both into one reconciled update rather than broadcasting conflicting claims into summaries or checkpoints.
- Never let an invalidated assumption survive in an active summary, handoff, or bus thread as if current.
