# ADR-0004: Generic Adoption & Consolidation Infrastructure (`opskit adopt`), Overlay Data Separation, Git-Gate Chaining & Daemon Secret Bootstrap

- **Status:** Accepted
- **Date:** 2026-12-03
- **Amended 2026-12-16:** `internal/migrate/` and `cmd/opskit/{migrate,cutover}.go`, which this ADR dogfooded and froze, were removed from ops-kit before the public release; no decision is rewritten. The other items in Decision 2's retirement list are unchanged by that removal.
- **Scope:** Core architecture for public open-source adoption (`opskit adopt` CLI + Cockpit UI), strict `ops-kit` vs overlay (`my-fleet`) data separation, conformance-enforced `HarnessSurfaces`, non-clobbering git-gate chaining, full doctor diagnostics, cross-OS daemon secret bootstrap, and public onboarding documentation (`README.md`) in `github.com/hive-controls/ops-kit`.

---

## Context

Dogfooding `opskit enroll` and `opskit migrate --from-v6` on brownfield repositories surfaced three structural issues that must be solved cleanly in core infrastructure—not bolted on as an afterthought—before public release:

1. **Private migration trivia violates public/private separation of concerns:**
   - `internal/migrate/` contains ~107 KB of Go source hardcoding filenames, shell scripts, plugin IDs, and SQLite schemas specific to a private predecessor that does not exist in the wild, alongside secondary legacy hooks in `internal/service`, `internal/daemon`, `internal/doctor`, `internal/cockpit`, `internal/mcp`, and `cmd/opskit`.
   - Public `ops-kit` must remain a pure, vendor- and predecessor-neutral engine; fleet/predecessor-specific data belongs strictly in external overlays (e.g., `my-fleet`).
2. **Real-world adoption requires integrated consolidation and reversible quarantine:**
   - External adopters arrive with existing AI and workflow strata across repo and machine scopes (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/settings.json` hooks, `.mcp.json` / harness MCP configs, `.claude/{rules,skills,commands}/`, custom `.githooks/*` or `.git/hooks/*` linters).
   - Stamping `opskit` on top without transparent discovery, consolidation, and reversible quarantine produces broken hooks (`exit 127`), split-brain MCP stores, clobbered repo linters, and redundant rules inflating context budgets.
   - Adoption cannot duplicate harness path tables or config patchers separately from `internal/harness`, `internal/formats`, `internal/syncer`, and `internal/doctor`—it must build on one conformance-enforced core surface model.
3. **Ergonomic and runtime gaps surfaced during brownfield dogfooding:**
   - `opskit git-gate install` silently overwrote existing `.githooks/pre-commit` logic and auto-staged the file.
   - `opskit doctor` (`denylist.repo`) reported only the first finding (even with `--json`), and `doctor.RenderText` ignored `CheckResult.Details`.
   - `BWSResolver` (`bws:<uuid>`) previously required `BWS_ACCESS_TOKEN` in `os.LookupEnv` and `bws` on minimal `PATH`, causing failures in macOS LaunchAgents, Linux `systemd --user`, Windows Task Scheduler, and GUI-launched `opskit mcp` hosts; `internal/daemon/stream.go` permanently disabled SSE on transient startup token failures.

---

## Architectural Foundation: Module Boundaries, Separation of Concerns & Performance

### A. Strict Engine-vs-Data Boundary (`ops-kit` vs Private Overlays)

| Layer | Owner | Allowed Contents | Forbidden Contents |
| :--- | :--- | :--- | :--- |
| **Public Engine (`ops-kit`)** | `github.com/hive-controls/ops-kit` | Generic Go engine, embedded JSON schemas (`opskit`, `profile`, `equip`, `adopt-plan`, `adopt-rules`), generic harness adapters & surface descriptors, generic structural detectors (broken script paths, split-brain capability overlap, plaintext MCP `env`, custom git hooks, language toolchains), reversible quarantine, OS vault / `bws` secret resolvers. | Any private fleet names, machine hostnames, personal repo slugs, or predecessor kit identifiers anywhere in code, allowlists, schemas, defaults, or tests after pre-`v0.1.0` retirement. |
| **Private Overlay (`my-fleet`, etc.)** | External user/org repo registered in `profile.yaml` | Pure validated YAML/Markdown data: `fleet-index.yaml`, `providers.yaml`, `dispatch-targets.yaml`, `packs/`, `rules/`, `skills/`, `repo-rules/<slug>/*.md`, `adopt-rules/*.yaml`. | Executable code/scripts run by `opskit`, symlinks, paths outside allowed structural namespaces, wildcards in exact-ID matchers, or rules that bypass user consent / `kit.lock` / `preserve_paths`. |

### B. Acyclic Core Module Architecture (Single Canonical Source of Truth)

```text
Layer 0 (Primitives):    internal/paths, internal/formats, internal/atomicfile,
                         internal/redact, internal/denylist, internal/proctree
                                          │
Layer 1 (Core Domains):  internal/secrets (shared NewRegistryWithEquipSecrets),
                         internal/overlay (data loaders + adopt-rules validator),
                         internal/policy (mvdan.cc/sh/v3 AST + overrides),
                         internal/harness (HarnessAdapter.Surfaces + shared extract/strip)
                                          │
Layer 2 (Orchestrators): internal/syncer, internal/gitgate, internal/adopt,
                         internal/doctor, internal/cockpit, internal/daemon
                                          │
Layer 3 (Entrypoints):   cmd/opskit (injects one shared *secrets.Registry + adapter registry)
```

1. **Mandatory, Conformance-Enforced `HarnessAdapter.Surfaces(target Target) HarnessSurfaces`:**
   - Added directly to `HarnessAdapter` (`internal/harness/adapter.go`), respecting `target.RepoRoot`, `target.ScopeFilter`, `target.Paths`, and adapter-specific active profiles (`hermes` active profile + root config; `claude` `.mcp.json` + `~/.claude.json` with `ProjectMapKey: "projects"`).
   - `harness.CheckConformance` verifies every file/subtree path emitted by `Plan()` and `Prune()` is declared in `Surfaces(target)`.
   - `internal/doctor/hooks_check.go` iterates `ad.Surfaces(target).Hooks` rather than hardcoding harness names.
   - Shared `internal/harness` helpers (`ExtractMCPSurface`, `StripMCPSurfaceKeys`, `ExtractHookSurface`, `StripHookEntries`) keep `adopt` and adapters on one code path.
   - `foreignSurfaces` in `internal/adopt` holds ONLY non-adapter tools (`.cursorrules`, `.cursor/*`, `~/.cursor/mcp.json`, `.cursor/mcp.json`, `.github/copilot-instructions.md`).
2. **Core `internal/formats` Patcher Fixes:**
   - **Non-vivifying removal:** `PatchJSON`, `PatchJSONC`, and `PatchYAML` return `src` unchanged when `len(owned) == 0` and any intermediate `path` segment does not exist.
   - **Antigravity empty-group pruning:** Dedicated group-aware helper (`PatchAntigravityHooksJSON`) removes a named hook group cleanly when stripping its last event leaves only `"enabled"`.
   - **Shared TOML MCP table key helpers:** `TOMLMCPTableKey` and `TOMLMCPServerName` live once in `internal/formats`.

### C. Performance & Operational Soundness
- **Request-scoped `scanCache` (`< 150ms` offline `adopt.Scan` target):** Strictly scoped to one `adopt.Scan` call (never reused by `Apply` Phase 0, which reads fresh `atomicfile.ReadSnapshot` from disk). Deduplicates `os.Lstat`, bounded `<= 1 MiB` reads, SHA-256 hashing, config parsing, `lookPathCache` (critical for Windows/WSL2 `PATH`), and at most one `git config --get core.hooksPath` per scan.
- **Zero hot-path overhead for `git-gate pre-commit`:** Evaluates `block_commit_on_protected` before `len(staged) == 0`; skips `trusted-hooks.json` when `len(pol.PreCommitCommands) == 0`.
- **Single shared `*secrets.Registry` + lock-free bounded `CheckAll`:** Wired across `doctor`, `equip`, `exec-env`, `cockpit`, and `mcp`; `sync.Mutex` is never held across subprocess execution; `CheckAll` runs with bounded concurrency (`4` workers).

---

## Locked Architecture Decisions

### Decision 1 — Generic Adoption & Consolidation Engine (`internal/adopt`, `opskit adopt`)
- **CLI & Cockpit Contract (`schema/adopt-plan.schema.json`, `version: 1`):**
  - `opskit adopt [--repo <dir>] [--scope repo|machine|all] [--json] [--out-plan <path>]` (read-only scan).
  - `opskit adopt --apply [--plan <approved.json>] [--dry-run] [--yes-recommended] [--trust-overlay <name>] [--confirm-plan-sha256 <hex>]`.
  - `opskit adopt --list-quarantine [--json]` and `opskit adopt --restore <quarantine-id> [--dry-run] [--force]`.
  - Strict `--scope` isolation: `--scope repo` never mutates `$HOME`/`profile.yaml`; `--scope machine` never mutates `<repo>`/`.opskit.yaml`.
  - `opskit enroll` remains the non-interactive greenfield `.opskit.yaml` initializer, using generic `adopt.Scan(ScopeRepo)` pre-flight notices when brownfield strata exist.
- **Cockpit Web UI Transport & Untrusted Plan Re-Validation:**
  - Phase 1 uses explicit artifact exchange (`plan.json` → Cockpit UI → `approved-plan.json`), preserving `WakeHub`'s browser-CORS `403` block.
  - `--apply --plan` re-runs local `adopt.Scan` fresh and accepts ONLY `{item.id -> selected_action}` and `{profile, public_repo, packs}`, validating against locally computed `allowed_actions` and per-item CAS SHA-256 digests.
  - `AdoptionPlan` and `manifest.json` pass evidence through `redact.DLP` and emit MCP `env` key names only (never raw secret values).
- **Generic Scanners:** Broken/overlapping hooks (`mvdan.cc/sh/v3/syntax` + `$HOME`/`$CLAUDE_PROJECT_DIR` + interpreter script check), broken/split-brain/plaintext-env MCPs (conservative `selected_action: keep` default for plaintext MCPs), instruction/rule/skill strata (`CLAUDE.md` preserve vs `migrate_agents_md`, `local-skills` collision guard), git hooks (static `CallExpr` → `chain`), and shallow toolchain → pack recommender (`python`, `go`, `typescript`, `react`, `rust`, `swift`, `luau`, `ci-full`/`ci-light`, `ui-verify`).
- **Two-Stage `adopt --apply` Transaction & Reversible Quarantine:**
  - **Stage 1 (Write-Ahead Transactional Consolidation):** Pre-flight containment + explicit `os.Lstat` symlink rejection + fresh CAS snapshots + single-write coalescing per file + in-memory schema validation; write-ahead `0600` `manifest.json` under `<data-dir>/quarantine/<id>/` (`0700`) with reverse-order CAS auto-rollback on mid-batch failure.
  - **Stage 2 (Idempotent Finalization):** Optional post-commit `syncer.Apply` and `gitgate.Install` (cleanly separated from `manifest.json` so `kit.lock` is never duplicated).

### Decision 2 — Structural Overlay Deprecation Rules (`<overlay>/adopt-rules/*.yaml`) & Legacy Retirement
- Declarative YAML manifests validated against `schema/adopt-rules.schema.json` (symlinks rejected via `os.Lstat`).
- **Structural fail-closed path boundaries (zero hardcoded private names):**
  - `scope: machine` `paths`: depth `>= 2` inside known harness directories minus sensitive deny-list (`settings.json`, `settings.local.json`, `projects/`, `credentials*`, `*.db`, `*.sqlite*`, and never `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.config/ops-kit`, `.local/share/ops-kit`, `Library/Keychains`, or whole config files).
  - `scope: repo` `paths`: harness metadata subtrees (`.claude/**`, `.agents/**`, `.codex/**`, `.gemini/**`, `.opencode/**`, `.cursor/**`, `.cursorrules`, `.githooks/**`); repo-root legacy metadata files outside those dirs allowed ONLY when `overlays[].trusted_adopt_rules == true` and not a protected repo/code/secret file.
  - `mcp_servers` and `claude_plugins` require exact literal key matches (no globs, never `"opskit"`); `hook_substrings` requires `minLength >= 6` and cannot match `"opskit"`/`"git-gate"`; `gitignore_lines` cannot match `paths.IsSecretPath`.
  - Paths in `kit.lock` or `preserve_paths` are forced to `keep`/`preserve`; untrusted overlays (`trusted_adopt_rules: false` default) cap `selected_action` to `keep`.
- **Two-Phase Legacy Retirement:** Freeze `internal/migrate/` immediately; remove `internal/migrate/`, `cmd/opskit/{migrate,cutover}.go`, `DetectLegacyRelay`, `DetectLegacyRelayLock`, `daemon.legacy_relay`, and `CLAUDE_OPS_*` env fallbacks in the pre-`v0.1.0` public-flip cleanup PR and enable `TestPublicPurity`.

### Decision 3 — Safe, Non-Clobbering Git-Gate Hook Chaining & Trust Pinning
- `policy.pre_commit_commands`: strict `argv` objects (`{name, argv, timeout_seconds}`), executed directly via `exec.CommandContext` with sanitized env (stripping `BWS_ACCESS_TOKEN`, `OPSKIT_COCKPIT_*`, and secret keys from `equip.yaml`).
- `<data-dir>/trusted-hooks.json` (`0600`) pins `canonicalRepoRoot -> sha256(canonicalJSON(pre_commit_commands))`; `opskit git-gate trust` enforces TTY + `!proctree.IsAgentAncestor`. `RunPreCommit` fails closed on digest mismatch.
- `policy.block_commit_on_protected` runs before `len(staged) == 0` (blocking `--allow-empty` on protected branches) and wires `RunPreCommit` `overridesDir` (`git-gate-pre-commit`).
- `opskit git-gate install` refuses to silently overwrite modified `.githooks/*` without `--force` (with `0600` backup), does not auto-stage without `--stage`, inspects `core.hooksPath`/`.git/hooks/*`, and prints a cross-machine `PATH` reminder.

### Decision 4 — Full Denylist Diagnostics in `opskit doctor`
- `denylist.repo` emits all findings in `CheckResult.Details["findings"]` + `total_findings`; `doctor.RenderText` renders up to `25` findings grouped by file (or all with `--verbose`), never printing raw secret values.

### Decision 5 — Cross-OS Background-Service Secret Bootstrap (`bws:` + OS Vault) & SSE Resilience
- Implemented on `main`: `bws` fallback `PATH` probing, strict `keychain:`/`credman:`/`file:` `BWS_ACCESS_TOKEN` bootstrap with lock-free coalescing, `Registry.Invalidate` on HTTP 401 refresh, `stream.go` startup backoff retry, and macOS Keychain ACL/lock diagnostics.

### Decision 6 — Public Onboarding & Credential Hosting Documentation (`README.md`)
- Document the 4-tier Credential Hosting guide (`bws:<uuid>` + OS-vault bootstrap recipe, `keychain:`/`credman:`, `file:` `0600`, `env.`) and the `opskit adopt` → `opskit equip` → `opskit sync` → `opskit doctor` workflow in `README.md`.
