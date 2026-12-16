# ADR-0006: Agents as Pack Content & Universal Subagent Projection

- **Status:** Accepted
- **Date:** 2026-12-09
- **Scope:** Canonical portable subagent definitions (`agents/<name>.md`), strict frontmatter schema, pack/overlay/repo-local loading precedence, universal 9-adapter projection (`claude`, `codex`, `gemini`, `opencode`, `kimi`, `antigravity`, `hermes`, `grok`, `t3`), `kit.lock` ownership and pruning, conformance enforcement, token budgeting, stray-agent adoption, `opskit local add agent`, and the first official consumer pack (`design-review`) in `github.com/hive-controls/ops-kit`.

---

## Context

Reusable specialized subagents (such as read-only UI/design auditors, pre-build design advisors, and domain reviewers) previously had no canonical representation in `ops-kit`. Teams either duplicated hand-maintained `.claude/agents/*.md` files across repositories or pasted long persona instructions into `AGENTS.md`. Both workarounds violate `ops-kit`'s core engineering principles:

1. **Harness Silos (Violates Principle 1):** Repo-local `.claude/agents/*.md` definitions are invisible to Codex, Gemini CLI, OpenCode, Kimi CLI, Antigravity, Hermes, and Grok.
2. **Context Bloat (Violates Principle 5 & Universal `<= 32 KiB` Rules Cap):** Inlining persona instructions into `AGENTS.md` or `SOUL.md` burns always-on tokens on every session even when the persona is never invoked.
3. **Unenforced Read-Only Safety (Violates Principle 4):** Prompt prose saying "do not edit files" is weaker than native mechanical tool/sandbox restrictions (`disallowedTools`, `sandbox_mode = "read-only"`, tool allowlists, OpenCode `permission` deny rules).
4. **Unmanaged Drift:** `opskit adopt`, `opskit doctor`, and `opskit local add` handled rules and skills, leaving unmanaged repo agent files invisible to drift checks and stray-file remediation.

Extending `ops-kit`'s existing pack, overlay, and `HarnessAdapter` IR with a first-class **`AgentDoc`** surface — reusing the same symlink-safe loaders, `kit.lock` 3-way CAS reconciliation, `HarnessSurfaces` conformance suite, `projection: local` exclusions, and `budget.packs` checks — solves this at the right abstraction boundary with zero shims or per-harness silos.

---

## Empirical Harness Evidence Ledger

| Harness | Native Agent Surface | Read-Only Mechanism | Status | Evidence Notes |
|---|---|---|---|---|
| **`claude`** | `.claude/agents/<name>.md`, `~/.claude/agents/<name>.md` | Mechanical (`tools` allowlist + `disallowedTools: [Write, Edit, Bash]`) | `VERIFIED` | Claude Code subagent docs (`name`, `description`, `tools`, `disallowedTools`, `effort`, `maxTurns`, `skills`). |
| **`codex`** | `.codex/agents/<name>.toml`, `~/.codex/agents/<name>.toml` | Mechanical (`sandbox_mode = "read-only"`) | `VERIFIED` | OpenAI Codex CLI standalone agent TOML (`name`, `description`, `developer_instructions`, `sandbox_mode`, `model_reasoning_effort`). Kit manages only `kit.lock`-owned files in `agents/` and preserves all foreign `.toml` files. |
| **`gemini`** | `.gemini/agents/<name>.md`, `~/.gemini/agents/<name>.md` | Mechanical (`tools` allowlist) | `VERIFIED` | Gemini CLI local subagent docs (`name`, `description`, `kind: local`, `tools`, `max_turns`). |
| **`opencode`** | `.opencode/agents/<name>.md`, `~/.config/opencode/agents/<name>.md` | Mechanical (`permission` deny map: `edit`, `bash`, `webfetch`) | `VERIFIED` | OpenCode agent markdown docs (`description`, `mode`, `permission`). |
| **`kimi`** | `.agents/agents/<name>.md`, `~/.agents/agents/<name>.md` (+ `.kimi-code/agents/` `InspectOnly`) | Mechanical (`tools` allowlist) | `VERIFIED` | Kimi CLI agent docs (`name`, `description`, `tools`); legacy `.kimi-code/agents/` tracked as `InspectOnly` for `adopt` discovery. |
| **`antigravity`** | Managed plugin bundle: `.agents/plugins/opskit-agents/` (repo) & `~/.gemini/config/plugins/opskit-agents/` (machine) containing `plugin.json` + `agents/<name>.md` | Mechanical (explicit `tools: [read_file]`) | `VERIFIED` | Antigravity plugin & agent docs: `plugin.json` `name` is a global unique key (so machine uses `"opskit-agents"` and repo uses `"opskit-repo-agents"` inside the `opskit-agents/` bundle dir to avoid cross-scope shadowing); `agents/<name>.md` sets `name`, `description`, `subagent`, `mainAgent`, and ALWAYS emits explicit `tools` because omitting `tools` collapses to a small read-only default. |
| **`hermes`** | Fallback: `~/.hermes/skills/agent-<name>/SKILL.md` (`Capabilities.Agents = false`) | `prose-only` (explicitly noted) | `VERIFIED` | Hermes uses profiles + `delegate_task` rather than per-agent files. Progressive-disclosure `SKILL.md` wrapper keeps `AGENTS.md`/`SOUL.md` at zero added bytes while making personas available on demand. |
| **`grok`** | Fallback: `~/.agents/skills/agent-<name>/SKILL.md` (`Capabilities.Agents = false`) | `prose-only` until verified | `ASSUMED` | `.grok/agents/` & `~/.grok/agents/` exist in docs, but exact frontmatter and tool-restriction enforcement are not yet locally verified against live `grok` CLI; ship with progressive-disclosure `SKILL.md` wrapper fallback until CLI-verified. |
| **`t3`** | None (`Capabilities.Agents = false`) | N/A | `VERIFIED` | Delegation-only harness; underlying provider CLIs own agent projection. |

---

## Locked Architecture Decisions

### Decision 1 — Canonical Layout, Scoping & Single-Source Safe ID Validation

1. **Three-Tier Authoring Hierarchy (Zero Core Agents):**
   - Core embedded baseline ships **zero** always-on agents so `budget.rules` (`<= 1,500` est. tokens / `<= 5,500` B) and `budget.skills` (`<= 600` est. tokens / `<= 2,200` B) remain untouched.
   - Agents live exclusively in opt-in packs, overlays, or repo-local authoring directories:
     - **Official embedded pack:** `content/packs/<pack>/agents/<name>.md`
     - **Overlay / machine-local pack override:** `<overlay>/packs/<pack>/agents/<name>.md`, `<config-dir>/packs/<pack>/agents/<name>.md` (exact same pack precedence: `local > later overlay > embedded`)
     - **Overlay global agent:** `<overlay>/agents/<name>.md` → machine-scoped `IRBundle.Agents`
     - **Overlay per-repo agent:** `<overlay>/repos/<slug>/agents/<name>.md` → repo-scoped `IRBundle.RepoAgents`
     - **Repo-local authored agent:** `<repo>/.opskit/local-agents/<name>.md` → repo-scoped `IRBundle.RepoAgents` (excluded via `.git/info/exclude` alongside `local-rules/` and `local-skills/` when `public_repo: true && !track_local_authored`).
2. **Collision Policy (Fail-Closed):**
   - Duplicate agent names across `overlay`, machine `pack`, `repo-pack`, `overlay-repo`, and `local-agents` fail closed during IR compilation (mirroring `seenSkills`). Enabling the same pack in both `profile.yaml` and `.opskit.yaml` projects cleanly to both scopes without self-colliding.
3. **Unified Identifier Validator (`internal/formats/safeid.go`):**
   - Consolidate the `^[a-z][a-z0-9-]*$` regex once in `formats.IsSafeKebabID` / `formats.ValidateSafeKebabID` and eliminate duplicate regex definitions across `content/embed.go`, `internal/overlay/overlay.go`, and `cmd/opskit/local.go`.

---

### Decision 2 — Strict Portable Frontmatter Schema (`agents/<name>.md`)

Each canonical agent file is flat Markdown (`<name>.md`) with strict YAML frontmatter parsed via `yaml.Decoder.KnownFields(true)`. Unknown vendor-specific keys (including `harness_overrides`) are **rejected fail-closed in v1** to guarantee portability across all harnesses.

Allowed frontmatter keys:

| Key | Required | Type / Values | Default | Notes |
|---|---|---|---|---|
| `name` | Yes | `^[a-z][a-z0-9-]*$` | — | Must match filename stem `<name>.md`; must NOT collide with reserved built-ins (`self`, `browser`, `research`, `explorer`, `default`). |
| `description` | Yes | Non-empty string | — | Delegation trigger summary; measured in `budget.packs`. |
| `mode` | No | `subagent \| all \| primary` | `subagent` | Controls subagent vs primary visibility on harnesses supporting mode selection. |
| `read_only` | No | `bool` | `false` | Maps to mechanical read-only tool/sandbox/permission restrictions on native adapters. |
| `tools` | No | List of `read \| search \| edit \| write \| shell \| web` | `[read, search]` if `read_only: true`, else harness default | **Fail-closed security invariant:** if `read_only: true` and `tools` includes `edit`, `write`, or `shell`, parsing and planning fail closed with an error. |
| `model_tier` | No | `inherit \| xhigh \| high \| medium \| low` | `inherit` | Vendor-neutral reasoning/effort hint; never hardcodes vendor model IDs. |
| `max_turns` | No | Integer `0` (unset) or `1..200` | `0` | Upper bound on subagent turns where supported (`claude` `maxTurns`, `gemini` `max_turns`). |
| `skills` | No | List of valid kebab IDs | `[]` | Canonical skill names to preload where supported (`claude` `skills`). |

**Full-Body Compilation (Not Pointer Stubs):** Unlike repo-local `SKILL.md` files (which a main agent reads explicitly on demand), a subagent's markdown/TOML body *is* its system prompt at spawn time. Compiling full rendered prompts directly into native harness surfaces avoids wasting a mandatory read turn on every spawn and works cleanly for minimal-tool read-only agents. Under `projection: local`, projected repo agent files are automatically added to `.git/info/exclude`.

**Filesystem Hardening:** `LoadAgentTreeFS` and `LoadAgentTreeOS` reject symlinks (including ancestor symlinks via `paths.RejectSymlinks`), non-regular files, nested directories, files exceeding `5 MiB` (`MaxSkillAssetBytes`), and non-`.md` files.

---

### Decision 3 — Universal 9-Adapter Projection & Shared Engine Helpers

1. **Single-Source Helpers (`internal/harness`):**
   - `AgentDoc`, `AgentSurface { Scope, Dir, LockPrefix, Ext, ManifestPath, ManifestLockKey, InspectOnly }`, `Capabilities.Agents`, `IRBundle.Agents`, and `IRBundle.RepoAgents` live in `internal/harness/adapter.go`.
   - `HarnessSurfaces.MatchesChange` and `CoversPath` validate both agent files and optional plugin manifests (`plugin.json`).
   - `PlanAgentTree`, `PlanPruneAgentFile`, `RenderMarkdownFrontmatter`, `AgentFallbackSkillDoc`, and `MergeAgentFallbackSkills` live once in `internal/harness/helpers.go` — handling sorting, validation, read-only enforcement, CAS digests, empty-dir cleanup, and fallback skill collision guards uniformly across all adapters.
2. **Antigravity Managed Plugin Bundle Lifecycle:**
   - Emits `<plugin-root>/plugin.json` + `<plugin-root>/agents/<name>.md` ONLY when at least one agent is active in that scope.
   - Uses distinct global plugin names (`"opskit-agents"` for machine scope, `"opskit-repo-agents"` for repo scope) to prevent silent shadowing in Antigravity's global plugin namespace.
   - When the last agent is removed from a scope, `plugin.json` is omitted from `Plan`, pruned via `kit.lock`, and both empty `agents/` and empty `opskit-agents/` directories are removed (stopping before `.agents/plugins/` or `~/.gemini/config/plugins/`), while preserving any foreign files.
3. **Progressive-Disclosure Fallback (`hermes`, `grok`):**
   - Harnesses without verified native agent files project machine-scoped agents as `agent-<name>/SKILL.md` with `"Subagent persona: <description>"` and an honest read-only prose note when `read_only: true`, failing closed on skill name collisions and adding **zero bytes** to `AGENTS.md` or `SOUL.md`. Until `grok` native `.grok/agents/` is CLI-verified, its `agent-<name>/SKILL.md` fallback writes to `~/.agents/skills/` (which is shared with `kimi` and `antigravity`).
4. **Mandatory Conformance Enforcement (`internal/harness/conformance.go`):**
   - Every adapter with `Capabilities.Agents == true` is verified by `CheckConformance` for: `ScopeFilter` surface isolation, `Plan 1` → `Surfaces.MatchesChange` → `Apply 1` → `Plan 2` (`NoOp == true`) → concurrent-edit CAS refusal → `Prune` → empty-dir cleanup → **negative-control foreign agent file survival**.

---

### Decision 4 — Budgets, Diagnostics, Adoption & Authoring UX

1. **Token Budgets (`internal/budget`, `cmd/opskit/doctor.go`, `content/embed_test.go`):**
   - `budget.packs` counts agent routing metadata (`name: description`) alongside pack rules and skill metadata.
   - `budget.MaxSingleAgentWarnTokens = 2500` (`MaxSingleAgentWarnBytes = 12 KiB`) warns in `opskit doctor` (`budget.packs`) and is enforced as a hard CI cap for embedded pack agents in `content/embed_test.go`.
   - `harness.<name>` doctor checks and `opskit doctor --board` report `agents=<bool>`.
2. **Stray-Agent Discovery & Migration (`internal/adopt`, `internal/doctor/stray_check.go`):**
   - `adopt.Scan` inspects all adapter-declared repo `AgentSurface`s (both writable and `InspectOnly`, plus `.claude/agents/` fallback), emitting unmanaged repo agents as `category: "agent"` with `allowed_actions: ["keep", "migrate_local", "quarantine"]` (or `["keep", "quarantine"]` when metadata cannot be normalized).
   - `migrate_local` normalizes harness-native `.md` or Codex `.toml` agent definitions into strict canonical `.opskit/local-agents/<name>.md` and reversibly quarantines the original file in Stage 1.
   - `stray.harness_files` in `opskit doctor` includes unmanaged repo agents alongside stray rules and skills.
3. **Authoring Ergonomics (`cmd/opskit/local.go`):**
   - `opskit local add agent <name> [--fleet]` scaffolds a valid canonical read-only agent stub in `.opskit/local-agents/<name>.md` (or `<overlay>/repos/<slug>/agents/<name>.md`) and immediately runs repo sync.

---

### Decision 5 — First Consumer Pack (`content/packs/design-review/`)

To validate the kernel against an active real-world consumer (satisfying Charter Red-Flag #6), this ADR ships the opt-in **`design-review`** pack (kept cleanly separate from `design-sprint` so repositories wanting read-only review subagents do not pull the full sprint workflow skill):

- **`design-auditor`** (`read_only: true`, `tools: [read, search]`, `model_tier: high`): Discovery-first 8-category UI audit that dynamically locates the repository's design-token module, flags raw literal leaks and touch-target/spacing floor regressions, and explicitly scopes web-only WCAG/DOM checks away from native/in-engine UIs.
- **`design-advisor`** (`read_only: true`, `tools: [read, search]`, `model_tier: high`): Project-context-aware advisor supporting both Pre-Build Consultation (user journey/funnel framing, existing component reuse inventory before proposing new primitives, cross-screen impact, platform traps) and Post-Build Critique.

---

## Consequences

- Teams author specialized subagents once in canonical Markdown and project them mechanically across Claude Code, Codex, Gemini CLI, OpenCode, Kimi CLI, and Antigravity, with zero-bloat progressive-disclosure fallback on Hermes and Grok.
- Core always-on token budgets stay unchanged; `AGENTS.md` remains well below the universal `32 KiB` ceiling.
- Foreign hand-authored agent files on disk remain protected by `kit.lock` ownership, CAS verification, and conformance negative-control tests.
- Future verification of live `grok` CLI agent frontmatter can flip `grok`'s `Capabilities.Agents` from `false` to `true` without changing the canonical `AgentDoc` schema.
