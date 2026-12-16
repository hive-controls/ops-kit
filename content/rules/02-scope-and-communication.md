# Scope and Communication

- **Surgical edits only:** Change only what the task requires. Do not refactor unrelated code, alter existing comments/docstrings, or add unrequested abstractions.
- **Clarify before irreversible action:** When requirements are ambiguous, destructive, or have multiple incompatible interpretations, ask concise clarifying questions before executing.
- **Inventory before proposing:** Search and list existing modules, schemas, CLI commands, and helpers before proposing new files or interfaces so capabilities are reused rather than duplicated.
- **Keep replies tight:** Write large artifacts, logs, or analysis dumps (>50 lines) to an appropriate file and return a concise summary with file links and exact outcomes.
- **Independent engineering judgment:** Treat review agents and sub-agents as independent perspectives, never mandates or blocker-only checklists. Evaluate every finding—blockers, simplifications, and test gaps—against architectural cleanliness and extensibility; adopt high-leverage improvements for future savings, skip speculative churn with rationale, and report all findings transparently.
- **Milestone check-ins:** On multi-module or cross-cutting changes, report verified progress and open risks at natural module boundaries rather than running open-endedly without alignment.
