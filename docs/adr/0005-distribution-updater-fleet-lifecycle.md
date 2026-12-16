# ADR-0005: Product Distribution, High-Trust Self-Updater, Fleet Overlay Lifecycle, Multi-Repo Projection & Unified One-Offs

- **Status:** Accepted
- **Date:** 2026-12-04
- **Amended 2026-12-15:** Decision 1.3 (passive release polling): the default for development builds changed (maintainer decision). `daemon.update_check` unset polls only in release builds (`upgrade.IsReleaseBuild`), `true` polls in every build, `false` never polls; a stored result is used only by the build that made it; a 401/403/404 from the releases API is logged once per process and recorded as `source_status`, not as an error; only a successful check is pushed in the node inventory.
- **Status note 2026-12-16:** The repository is being published. The sentences below about "private pre-`v0.1.0` prereleases" and about a private repository answering 401, 403 or 404 describe the situation at the time. The behaviour still holds: an unauthenticated request now succeeds for a public repository, and `GITHUB_TOKEN` or `GH_TOKEN` stays optional for rate limits and private forks.
- **Scope:** Binary release/distribution (`install.sh` / `install.ps1`, `opskit upgrade`, daemon release checks), declarative private overlay lifecycle (`fleet.yaml`, `opskit fleet join` / `fleet update`), orthogonal repo `projection` vs `public_repo`, machine-local `<data-dir>/repos.json` + `opskit sync --all`, symmetric `<overlay>/repos/<slug>/` overrides, read-only `include_instructions:` pointers, unified repo lifecycle hooks, `opskit local add`, dynamic change provenance, and Cockpit telemetry/schema contracts in `github.com/hive-controls/ops-kit`.

---

## Context

`ops-kit` serves three distinct operational modes with one static Go binary:

1. **Maintainer / Source Development:** Building and dogfooding `opskit` from a git checkout (`make install`, `opskit daemon restart`, mechanical CLI/daemon/HEAD staleness warnings).
2. **Solo Product Consumer (Zero Go Toolchain):** Installing pre-built binaries via Homebrew, Scoop, winget, or thin bootstrap scripts, configuring built-in core rules/packs and per-repo `.opskit/local-*`, and upgrading transparently without hidden mutations.
3. **Fleet Operator / Team:** Managing a private declarative overlay repository (`my-fleet`) across multiple workstations (macOS, Linux, Windows) and enrolled repositories (both public and private, solo and mixed-team) with consistent rules, skills, MCPs, hooks, and drift visibility.

Conflating these three lifecycles into ad-hoc repo scripts, silent auto-updaters, or nightly PR spam creates security risks, noisy git histories, and split-brain harness configs. This ADR locks the pure-Go, zero-Bash, high-trust contracts separating **Engine (`ops-kit`)** from **Overlay Data (`my-fleet`)** and **Project Source (`<repo>/.opskit/`)**.

---

## Locked Architecture Decisions

### Decision 1 — Product Distribution, High-Trust `opskit upgrade` & Passive Release Polling

1. **Thin Day-0 Installers (`install.sh`, `install.ps1`):**
   - Detect OS/arch (`darwin/{arm64,amd64}`, `linux/{amd64,arm64}`, `windows/amd64`), download the pinned release archive and `checksums.txt`, verify SHA-256 before extraction, install `opskit` into `~/.local/bin` (Unix) or `%LOCALAPPDATA%\ops-kit\bin` (Windows), and hand off immediately to `opskit`.
   - Support optional `gh auth token` / `GITHUB_TOKEN` authentication so private pre-`v0.1.0` prereleases (`v0.1.0-rc1`) can be end-to-end tested on secondary workstations before the public flip.

2. **High-Trust Self-Updater (`opskit upgrade [--check|--dry-run|--version <tag>|--pre|--yes|--json]`):**
   - **Never auto-upgrades silently.**
   - `--check` queries release availability and exits cleanly; `--dry-run` (and interactive default before `--yes`) renders the release changelog diff from current version to target version alongside a `sync --dry-run` projection preview so operators inspect exact binary and harness changes prior to applying.
   - **Host & Archive Hardening:**
     - Pin GitHub release API and asset download hosts strictly to `api.github.com`, `github.com`, and `objects.githubusercontent.com`.
     - Verify `checksums.txt` SHA-256 **before** extracting any archive bytes.
     - Extract **only** the single target `opskit` / `opskit.exe` regular file bounded via `io.LimitReader` directly into a temporary file adjacent to the target binary (ignoring symlinks, directory entries, and foreign files to eliminate Zip-Slip/tar-traversal and archive-bomb hazards).
     - Refuse silent downgrades or implicit prerelease jumps unless `--version` or `--pre` is explicitly passed.
   - **Package-Manager Guard:** Inspect both the unresolved invocation path and `os.Executable()` (symlink-resolved) to detect Homebrew Cellar or Scoop installs; refuse self-overwrite and print `brew upgrade opskit` / `scoop update opskit` instead.
   - **Cross-OS Swap & Post-Upgrade Child Execution:** Perform atomic replacement on Unix and the standard `.exe` → `.exe.old` rename dance on Windows. Immediately **exec the newly installed binary** for `opskit daemon restart --if-installed` and `opskit sync` (never invoking `syncer` from the outgoing process with stale embedded content).

3. **Passive Daemon Release Polling:**
   - `opskit daemon` polls GitHub Releases 2–4 times/day (respecting optional `GITHUB_TOKEN` when present) and caches the result in `<data-dir>/update-check.json` (`0600`).
   - Surfacing is strictly read-only via `opskit context` (`SessionStart` `Warnings:`), `opskit doctor`, and Cockpit telemetry.
   - Configured via `profile.yaml`: `daemon.update_check` unset polls only in **release builds** (`upgrade.IsReleaseBuild`: the version stamp parses as strict SemVer, e.g. `v0.1.0` or `v0.1.0-rc1`; an unstamped `dev`, a git-describe build such as `v0.1.0-rc1-4-g283bfbd`, a GoReleaser snapshot such as `0.1.1-SNAPSHOT-283bfbd` (stamp pinned by `snapshot.version_template` in `.goreleaser.yaml`), `-dirty` and bare commit hashes are development builds that make no request); `true` polls in every build; `false` never polls (airgapped/CI hosts).
   - When the releases API answers 401, 403 or 404 (private repository, or no release) the daemon logs it once per process at info level, records `source_status` in `update-check.json` (no `error`, `update_available: false`) and stays silent on later ticks. Network errors, 429 and 5xx keep warning on every tick and record `error`. A stored `update-check.json` result describes the build that made it: `opskit doctor`, `opskit context` and the node inventory use it only when its `current_version` is the running version (`daemon.LoadUpdateCheckFor`). The node inventory carries `update_check` only for a check that succeeded; a refused or failed attempt stays in `update-check.json`, the log and `opskit doctor`.

---

### Decision 2 — Declarative Fleet Overlay Lifecycle (`opskit fleet` & `schema/fleet.schema.json`)

1. **Strict `seed` vs. `live` Split in `<overlay>/fleet.yaml`:**
   - **`seed:` (join-time only):** Initial defaults (`min_opskit_version`, `profile`, `cockpit`, `daemon.enabled`, `required_secrets` ref hints without plaintext values). Applied non-destructively during `opskit fleet join` only when corresponding keys in `profile.yaml`/`equip.yaml` are unset; `opskit fleet update` **never** overwrites local user overrides.
   - **`live:` (overlay-managed contributions):** Declarative overlay `packs` and shared `mcps` (`env_refs` only). Any addition or modification of an executable MCP `command` during `fleet join` or `fleet update` requires explicit diff preview + operator confirmation (or trust pinning), preventing an unreviewed overlay commit from silently executing local commands.

2. **Commands & Workspace Flexibility (`opskit fleet join` / `fleet update`):**
   - `opskit fleet join <git-url> [--dir <path>] [--name <slug>] [--json]`:
     - Clones using the operator's existing system `git` credentials (no custom auth code), hardened with `--` argument separation, `-c core.symlinks=false`, and `-c submodule.recurse=false`.
     - Defaults clone destination to `<data-dir>/overlays/<name>` (clean managed storage for secondary machines) unless `--dir` specifies an editable workspace path.
     - Registers the overlay in `profile.yaml`, applies non-destructive `seed:` defaults, runs `opskit equip check`, `opskit sync`, and optional `opskit daemon install`.
   - `opskit fleet update [--dry-run] [--json]`:
     - Previews incoming commits/files before pulling.
     - Refuses to clobber dirty or detached overlay working trees; executes `git pull --ff-only` only when clean, then runs `opskit sync`.
   - Ordered multi-overlays in `profile.yaml` (`overlays: [...]`) and plain non-git local overlay directories remain supported without adding a separate "profiles" layer.
   - **Bugfix & Trust Gate:** Fix `enroll.RegisterOverlay` (`internal/enroll/enroll.go`) so `UpsertYAMLSequenceItemByKey` preserves `trusted_adopt_rules`; granting `trusted_adopt_rules: true` requires interactive TTY + `!proctree.IsAgentAncestor` (never bypassed by an unguarded CLI flag).

---

### Decision 3 — Multi-Repo Projection, Unified One-Offs, `include_instructions:` & Provenance

1. **Orthogonal `public_repo` vs. `projection` (`local` | `committed`):**
   - Keep `public_repo: true` strictly for **visibility & denylist strictness** (plus preserving legacy `.opskit/local-{rules,skills}/` exclusion in `.git/info/exclude` for existing `public_repo: true` repos so upgrading never leaks private local files into `git status`).
   - Introduce `projection: local | committed` (+ explicit `track_local_authored: true` opt-in) so **private** and **public** enrolled repos alike can project compiled harness outputs (`AGENTS.override.md`, `CLAUDE.local.md`, `.agents/rules/opskit.md`, projected harness skill dirs, `.opskit/kit.lock`) via `.git/info/exclude` (`projection: local`) without dirtying git or requiring nightly upgrade PRs, while keeping authored `.opskit.yaml` and `.opskit/local-{rules,skills}/` committable when desired.

2. **Machine-Local Repo Registry (`<data-dir>/repos.json`) & `opskit sync --all`:**
   - Record enrolled repository roots on the local workstation in `<data-dir>/repos.json` (`0600`, updated automatically on `enroll`, `adopt`, and `sync`).
   - `opskit sync --all [--check|--dry-run|--json]` refreshes or produces a single cross-repo drift report across all enrolled repos on that machine after `opskit upgrade` or `opskit fleet update`.

3. **Canonical Slug Resolution & Symmetric `<overlay>/repos/<slug>/`:**
   - Unify all repo-slug resolution (`contextbundle`, `syncer`, `doctor`, overlay overrides) onto `ResolveProjectSlug` (`remote.origin.url` normalized basename with `filepath.Base` fallback) so git worktrees and custom-named local clones match deterministically.
   - Extend overlay per-repo overrides symmetrically from `<overlay>/repo-rules/<slug>/` (preserved for backward compatibility) to `<overlay>/repos/<slug>/{rules/*.md,skills/*/SKILL.md,repo.yaml}` supporting private rules, skills, extra `packs`, `preserve_paths`, `mcps`, `include_instructions`, and repo lifecycle hooks without touching the target repository's git history.

4. **Read-Only `include_instructions:` Pointer (Mixed-Team Harness Parity):**
   - Support `include_instructions: [...]` in `.opskit.yaml` or `<overlay>/repos/<slug>/repo.yaml` (e.g., `["CLAUDE.md"]`, `[".github/copilot-instructions.md"]`, `[".cursorrules"]`).
   - `opskit` **never** copies these files into `my-fleet` or maintains delta patches. At `opskit sync` time, `opskit` reads the committed project files directly from the repo on disk (via `ContainPath` + symlink rejection) and projects their content into the git-excluded override files of harnesses that do **not** natively load them (while skipping harnesses that already load the source file natively, e.g., skipping `CLAUDE.local.md` for `CLAUDE.md` to avoid double token cost).

5. **Unified Repo One-Off Lifecycle Hooks (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`):**
   - Declared identically in `.opskit.yaml` or `<overlay>/repos/<slug>/repo.yaml` and projected through `opskit hook <harness> <event>` rather than raw harness-specific shell strings.
   - **Security & Runtime Invariants:**
     - Strict `argv` specs + bounded timeouts (fitting within the 10s harness hook budget); zero shell interpolation.
     - Reuse one shared child-env sanitizer extracted from `internal/gitgate` (stripping `BWS_ACCESS_TOKEN`, `OPSKIT_COCKPIT_*`, and `equip.yaml` secret keys).
     - Pin trust digests in a versioned ledger (`trusted-hooks.json` `version: 2` or `<data-dir>/trusted-lifecycle-hooks.json`) gated on interactive TTY + `!proctree.IsAgentAncestor` (never colliding with `gitgate`'s v1 `repos` map).
     - `PreToolUse` repo hooks require deterministic tool matchers (never spawning on unrelated tools), run strictly **after** AST safety policy (cannot override blocks) and **before** RTK compaction, and surface honest per-harness capabilities in `sync --dry-run` / `doctor` (e.g., noting harnesses that lack `Stop` or native hook sync).

6. **Ergonomic Authoring (`opskit local add`) & Dynamic Change Provenance:**
   - `opskit local add rule|skill <name> [--fleet]` scaffolds the canonical rule/skill in `.opskit/local-{rules,skills}/` (or `<overlay>/repos/<slug>/` with `--fleet`) and immediately invokes `opskit sync` across all enabled harnesses.
   - Stray unmanaged harness-file detection in `doctor`/`adopt` reuses `HarnessAdapter.Surfaces` + `internal/adopt` scanner to flag raw `.claude/rules/` or `.codex/skills/` edits and offer promotion into `.opskit/local-*`.
   - **Dynamic Change Provenance:** Compute `"What tangibly changed for this repo?"` dynamically during `opskit upgrade` and `opskit fleet update` from source-tagged IR/manifest diffs (separating public `ops-kit` release changes vs. private `my-fleet` overlay commits vs. exact repo harness files touched) without bloating `.opskit/kit.lock` with history prose.

---

### Decision 4 — Cockpit Control Plane Contracts & Backlog

1. **Versioned `--json` Schemas & Read-Only Node Telemetry:**
   - `opskit upgrade`, `opskit fleet`, `opskit sync --all`, and `opskit adopt` expose versioned `--json` plan/preview contracts for Cockpit UI settings and upgrade views.
   - `opskit daemon` emits read-only node inventory telemetry to Cockpit (`version`, `commit`, `os`/`arch`, cached `update-check.json`, active overlays, and `<data-dir>/repos.json` drift summary).
2. **Deferred Remote Rollout Execution:**
   - Push-style remote execution of `upgrade` / `fleet update` dispatched from Cockpit to workstation daemons is **explicitly deferred** to a dedicated security ADR governed by local `profile.yaml` opt-in policy (`daemon.remote_rollout: false` default) and strict subcommand allowlists — **never** authorized via free-form prose `guard:` strings in `fleet-index.yaml`.
3. **Backlog — Public Reference Example (`hive-controls/fleet-example`):**
   - Publish a separate zero-PII public reference overlay repository (`fleet.yaml`, `fleet-index.yaml`, `providers.yaml`, sample `packs/`, `repos/`, and `adopt-rules/`) so new adopters can inspect or test-join a canonical layout.

---

## Consequences

- Solo users, mixed-team repositories, and multi-machine fleets operate on one unified, PR-free local projection model with zero Bash hot paths and zero duplicated harness tables.
- Implementing packages (`internal/upgrade`, `internal/fleet`, `internal/envclean`, `internal/syncer`, `internal/hookrt`, `internal/adopt`) will execute in focused, Charter-reviewed PRs against these locked contracts.
