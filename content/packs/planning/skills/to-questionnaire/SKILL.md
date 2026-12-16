---
name: to-questionnaire
description: Convert unresolved design branches into an async structured Markdown questionnaire with recommended defaults.
---

# To Questionnaire

Turn open architectural or product decisions into a crisp async Markdown questionnaire so human reviewers can decide at their own pace.

## Procedure
1. **Collect Open Branches:** List only genuinely undecided questions that cannot be verified from code or existing docs.
2. **Structure Each Question:** Include:
   - Concise question + why it matters now
   - 2-4 concrete options with trade-offs and reversibility
   - Recommended default (marked clearly) and blank `[ ]` / `Answer:` slot
3. **Group by Priority:** Separate **Blocking** decisions from **Deferrable** preferences.
4. **Output:** Write cleanly to stdout or a requested planning/design doc path without interrupting flow.
