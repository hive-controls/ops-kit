---
name: pr
description: Run pre-flight checks, perform structured code review (--review-only), and create pull requests.
---

# PR

Verify branch health, review the diff critically, and open or review a pull request.

## Usage
- `/pr` — Run pre-flight gates, self-review diff, and open a PR.
- `/pr --review-only [pr-ref]` — Review an existing PR or local branch diff without creating or modifying a PR.

## Procedure
1. **Pre-flight (`--review-only` skips push/PR creation):**
   - Verify active branch is not protected (`main`, `master`) and working tree is clean of unintended files.
   - Run the repository's lint, vet, denylist/budget checks, and full test suite (with race detector where supported).
   - If the repository enables `docs:` in `.opskit.yaml`, run `opskit docs lint` and `opskit docs llms --check` (and update the architecture map e.g. `docs/architecture.md` if structural boundaries changed).
2. **Structured Two-Axis Review:**
   - Run two independent review passes in parallel (or separated passes without cross-pollution) before merging findings:
     - **Axis 1 — Code Quality & Safety:** Inspect `git diff` for architectural invariants, logic bugs, concurrency/error handling, edge cases, test rigor, and secret/denylist hygiene.
     - **Axis 2 — Spec & Requirement Fidelity:** Compare implemented behavior strictly against the stated PR goal, linked issue, and acceptance criteria; flag missing requirements, silent scope creep, or unrequested changes.
   - Verify architectural maps and canonical docs remain accurate when components or interfaces changed.
   - Merge both axes and report findings ordered by severity (`critical`, `high`, `medium`, `low`) with exact `file:line` references.
3. **Independent Review Triage (Before Push/Merge):**
   - Do not merely clear blockers and discard the rest, nor blindly implement every suggestion. Each actor (author, reviewer, sub-agent) contributes an independent perspective toward a clean, integrated, extensible architecture.
   - Re-assess **every** finding (blockers, simplifications/extractions, and verification gaps) independently against the repo's North Star architecture and engineering values: adopt high-leverage structural improvements and real test gaps as compounding future savings, and decline low-leverage churn or speculative abstractions with explicit rationale.
   - Share the full disposition transparently (what was adopted vs. skipped and why) rather than hiding non-blocking findings.
4. **Create PR (default mode):**
   - Push branch cleanly, create PR with a conventional title, concise summary, and exact verification results observed.
