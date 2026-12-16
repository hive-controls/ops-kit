# ADR-0001: ops-kit (`opskit`) v1 Foundation Decisions

- **Status:** Accepted
- **Date:** 2026-12-01
- **Status note 2026-12-16:** The repository is being published; the "Private until `v0.1.0`" visibility line (Decision 6) and the "while private" and "public flip" lines (Decision 7) are historical. They describe the plan at the time, not the current state. The Homebrew, Scoop and winget manifests in Decision 7 are still not built.
- **Amended 2026-12-16:** the importer and cutover commands this ADR describes (`opskit migrate --import-v6-db` and the Swap 2 cutover) were removed from ops-kit before the public release; no decision is rewritten.
- **Scope:** Phase B + pre-implementation architecture review decisions locking Milestone 0 and Phase 1–2 for `github.com/hive-controls/ops-kit` (`opskit`).

---

## Context

`ops-kit` (`opskit`) is a greenfield, single-binary Go agent-ops kernel designed to replace the private predecessor kit (v6) cleanly across macOS, Linux, and Windows (`x86_64` and `arm64`) without Bash in runtime hot paths, without personal fleet coupling, and without structurally-inert gates.

Empirical reconnaissance during Phase A (`VERIFIED` on macOS `go1.26.3 darwin/arm64`) and an independent pre-implementation architecture review surfaced several critical discrepancies and edge cases:
1. Antigravity 2.0 user-scope MCP config lives at `~/.gemini/config/mcp_config.json` (not `~/.gemini/antigravity/mcp_config.json`), and Antigravity 2.0 supports full lifecycle hooks via `.agents/hooks.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`, `Stop`).
2. Legacy `~/.claude/memory.db` has a `CHECK (runtime IN ('claude','codex','kimi','grok'))` constraint on `entries.runtime`, 50+ v6-coupled columns, and scoring views using `ln()` and `SQRT()`.
3. T3 Code and Hermes both ship CLI wake/messaging entry points (`t3 thread send <id> -` via stdin; `hermes send -t <target> -f -` via stdin and `hermes -p <profile> -z <prompt>` via positional prompt + `--accept-hooks`), while `hermes mcp-serve` moved to an optional plugin.
4. Shared harness configs (`~/.codex/config.toml` at 112 KB / 2,044 lines with comment relocation across tables, `~/.config/opencode/opencode.jsonc` with `//` comments, `~/.hermes/profiles/<p>/config.yaml` with inline comments) are continuously mutated by their harnesses and corrupted by naïve `# START/END` markers or whole-file re-serialization.
5. `os.UserConfigDir()` differs from `~/.config` on macOS (`~/Library/Application Support`) and Windows (`%AppData%`), requiring unified cross-OS resolution in `internal/paths` plus structural PII/secret hygiene enforcement in CI from commit #1.

The 9 locked decisions below resolve these findings.

---

## Locked Decisions

### Decision 1 — Antigravity & Gemini CLI Adapter Targets
Split **Antigravity** and **Gemini CLI** into two distinct `HarnessAdapter` implementations.

- **Antigravity (`VERIFIED` on macOS via built-in customization docs and `~/.gemini/`):**
  - **User-scope root:** `~/.gemini/config/`
  - **User-scope MCP config:** `~/.gemini/config/mcp_config.json` (Stdio `{"mcpServers": {"<id>": {"command", "args", "env"}}}` or Streamable HTTP `{"url"}`).
  - **Repo-scope:** `AGENTS.md` / `GEMINI.md` (24 KB per-file cap), `.agents/rules/*.md`, `.agents/skills/<name>/SKILL.md`, and `.agents/hooks.json` (lifecycle hooks using camelCase JSON stdin/stdout).
  - **Deduplication rule:** Do NOT duplicate full baseline rules into both `AGENTS.md` and `GEMINI.md` in the same repo (Antigravity loads both; keep canonical baseline in `AGENTS.md` and verify `@AGENTS.md` / `~/.agents/skills/` discovery empirically in Phase 1).
- **Gemini CLI (`VERIFIED` on macOS in `~/.gemini/`):**
  - **User-scope:** `~/.gemini/settings.json` (`hooks`, `mcpServers`), `~/.gemini/GEMINI.md`, `~/.gemini/skills/<name>/SKILL.md`.
  - **Repo-scope:** `GEMINI.md`.
- **Windows paths (`ASSUMED`):** `%USERPROFILE%\.gemini\...` mirror layout; to be verified on Windows CI/host before Phase 1 exit.

### Decision 2 — SQLite Schema & `modernc.org/sqlite` Strategy (Phase 2)
Adopt a clean, vendor-neutral **v2 SQLite schema** under `<data-dir>/{memory,messages}.db` (resolved via `internal/paths`) using pure-Go `modernc.org/sqlite` (`WAL` mode + `busy_timeout`), rather than writing directly into legacy `~/.claude/{memory,messages}.db`.

- **Why:**
  - Eliminates 50+ legacy v6 columns and the restrictive `entries.runtime CHECK (runtime IN ('claude','codex','kimi','grok'))` constraint that would reject Antigravity, Gemini CLI, OpenCode, Hermes, and T3 Code writes.
  - Keeps storage vendor-neutral on machines that do not use Claude Code.
  - Computes recency/decay scoring in Go and standard SQL rather than depending on SQLite `ln()`/`SQRT()` view functions.
- **Zero-data-loss coexistence & Swap 2 cutover:**
  - Provide an explicit, idempotent **read-only importer** (`opskit migrate --import-v6-db`, plus optional read-only incremental tail in `opskit daemon` during Phase 2→3 transition) keyed by `id`/`content_hash`, guaranteeing zero mutation risk to existing v6 databases.
  - Because v6→v2 coexistence is one-way, Phase 2 Swap 2 MUST cut **all** local harnesses' MCP registrations (including `~/.claude.json`) onto `opskit mcp` simultaneously so v2 `messages.db` acts as the single live bus with zero split-bus drift.

### Decision 3 — Multi-Runtime Push-Wake & Integration Contract
`opskit daemon` exposes a stable **local HTTP/SSE wake API** paired with a pluggable **`WakeAdapter` interface** (`Kind`, `Available`, `Wake(ctx, WakePayload)`) targeting **T3 Code, Hermes, Claude (CLI/Desktop), Codex (CLI/Desktop), OpenCode (CLI/Desktop), Kimi, Grok, and Antigravity/Gemini**:

- **Tier 1 — Direct programmatic wake:**
  - **T3 Code (`VERIFIED`):** Probe `~/.t3/bin/t3` (and Windows `%USERPROFILE%\.t3\bin\t3.{cmd,exe}`) in addition to `exec.LookPath("t3")`, since `~/.t3/bin` is not on default `PATH`. Wake via `t3 thread send [--wait] [--json] [--base-dir <dir>] <thread> -` reading payloads from stdin (`-`), eliminating Windows `.cmd` multiline quoting traps and queuing cleanly on busy threads.
  - **Hermes (`VERIFIED`):** Resolve active profile via `~/.hermes/active_profile` → `~/.hermes/profiles/<profile>/` (fallback `~/.hermes/`); splice `SOUL.md` markers and `yaml.Node`-merge `config.yaml` (`mcp_servers`); wake via `hermes -p <profile> --accept-hooks -z <prompt>` (positional prompt string, not stdin `-`) or `hermes send -t <target> -f -` (stdin `-`, noting `mcp-serve` is an optional Hermes plugin).
  - **Claude CLI, Codex CLI, OpenCode CLI/local server, Kimi, Grok (`ASSUMED`):** Exact session-resume flags, active TUI writer-lock behavior (e.g., `~/.codex/thread-writer-locks/`), and local-server endpoints will be empirically verified at Phase 2 start before coding each Tier 1 wake adapter.
- **Tier 2 — Desktop GUIs & Hookless Fallback:** Where a desktop GUI (Claude Desktop, Codex Desktop, OpenCode Desktop, Antigravity) lacks a stable documented turn-injection API, `opskit daemon` delivers wakes via its local HTTP/SSE + socket/pipe bus (`opskit wait` / MCP tool / hook injection) plus native OS notifications — never brittle UI automation.
- **Phase 1 T3 Code `HarnessAdapter` scope:** Detection (`~/.t3`, `~/.t3/bin/t3`, `T3CODE_THREAD_ID`), `doctor` health reporting, and typed wake-readiness metadata (without mutating `~/.t3/userdata/settings.json`, since T3 delegates rules/skills/MCPs to its underlying provider CLIs).

### Decision 4 — Windows Zero-Symlink Policy & Dual-Scope `kit.lock`
- **Zero committed git symlinks** in `ops-kit` or any managed adopter repo (accounting for Windows hosts with Developer Mode OFF).
- Canonical repo instruction file is `AGENTS.md`, paired with a 1-line `@AGENTS.md` pointer in `CLAUDE.md`.
- `opskit sync` uses atomic temp-file-and-rename copy writes (`internal/atomicfile` with CAS SHA-256 check + `0600` `.bak-<UTC>` backup for pre-existing non-empty user files) uniformly across macOS, Linux, and Windows (no Windows junctions by default).
- **Dual-scope `kit.lock` (`kit-lock.schema.json`):**
  - **Repo ledger (`scope: "repo"`):** `<repo>/.opskit/kit.lock` (automatically added to `.git/info/exclude` when `public_repo: true`; slash-normalized relative paths, normalized LF SHA-256) tracking ONLY repo-scope files (`AGENTS.md`, `CLAUDE.md`, `.agents/*`, `.githooks/*`).
  - **Machine ledger (`scope: "machine"`):** `<data-dir>/kit.lock` tracking ALL user-scope targets (`~/.agents/skills/*`, `~/.gemini/skills/*`, and kit-owned fragments inside shared harness configs).
  - **Subtree hashing for shared configs:** For shared harness configs (`~/.claude.json`, `~/.codex/config.toml`, `~/.config/opencode/opencode.jsonc`, `~/.gemini/settings.json`, `~/.hermes/...`), store the canonicalized SHA-256 of **ONLY the kit-owned subtree/entries** (`mode: "subtree"`), never the whole file, so normal harness writes never false-trigger heal-vs-protect conflicts.

### Decision 5 — v1 Secret-Ref Backends in `equip.yaml`, Zero-Plaintext-Write & Offline Degradation
Enforce secret-ref-only configuration (following a prior Go kernel's `equip` hygiene — literal secret values rejected by JSON Schema and never logged):

- **Zero-Plaintext-Write Invariant:** `opskit sync` **NEVER** writes resolved secret values into any harness config file on disk (`~/.gemini/config/mcp_config.json`, `~/.claude.json`, `~/.codex/config.toml`, etc.). `equip.yaml` powers `opskit doctor` / `opskit equip` presence/resolvability checks and non-secret env-var passthroughs (e.g., Codex `env_vars = ["NAME"]`). Runtime secret injection into child processes uses `opskit exec-env --secret KEY -- <cmd>` (and Phase 2 `opskit mcp --proxy`), resolving strictly into child-process memory.
- **Phase 1 resolvers:** `env.NAME` and `bws:<uuid>` (`bws secret get <uuid> --output json` with a 3s timeout).
- **Reserved in schema (accepted and round-tripped, reported `reserved` / unmet until implemented):** `keychain:<name>`, `credman:<name>`, `file:<path>#<key>`.
- **Offline / missing-secret degradation:** Missing `bws` CLI, unset `BWS_ACCESS_TOKEN`, or unset env vars degrade cleanly to structured `unmet` / `warn` diagnostics with actionable `opskit equip` hints — never fatal to `opskit sync` or standalone offline operation.

### Decision 6 — Go Module Path, License & Repo Visibility
- **Go module path:** `github.com/hive-controls/ops-kit` (Go `1.26.3`, matching a prior Go kernel).
- **License:** MIT.
- **Visibility:** Private until `v0.1.0`, then flipped public open-core with zero module-path, JSON Schema `$id`, or package-manager URL churn.

### Decision 7 — Cross-OS Binary Distribution
Target machines never require a Go toolchain installed:
- **Phase 1 (while private):** Ship `.goreleaser.yaml` cross-compiling `darwin/{arm64,amd64}`, `linux/{amd64,arm64}`, and `windows/amd64` with checksums and `goreleaser check` / `--snapshot` CI verification, plus private GitHub Releases.
- **At `v0.1.0` public flip:** Activate and live-test **Homebrew tap** (`hive-controls/tap/opskit`), **Scoop bucket**, and **winget** manifests (avoiding untestable manifests pointing at private release tarballs during Phase 1).

### Decision 8 — Day-1 PII Hygiene & `internal/denylist`
- Sanitize and enforce structural hygiene checks across all docs, fixtures, and code so no personal emails, personal GitHub handles, literal home paths, private/Tailscale/prod IPv4 addresses, cloud resource IDs, or credentials are ever committed to the public repository.
- Ship only structural/universal scrubs in public `ops-kit` (`internal/denylist`), supporting optional external `OPSKIT_DENYLIST_LITERALS` loaded from outside the repo so private team or user literals stay external.

### Decision 9 — Config Ownership, Cross-OS `internal/paths`, Surgical Patchers, Token+Byte Budgets & Beat 2 Fleet
- **Config ownership boundaries:**
  - `<repo>/.opskit.yaml` (`opskit.schema.json`): repo `profile` (`solo | standard | team`), `public_repo`, `packs`, repo `policy` overrides, and optional repo-local `mcps` only.
  - `<config-dir>/profile.yaml` (`profile.schema.json`): machine-wide enabled/disabled harnesses, user-scope MCP catalog (retiring Doc 03's separate `mcps.toml` and `config.yaml`), optional `cockpit_url`, and global defaults.
  - `<config-dir>/equip.yaml` (`equip.schema.json`): secret refs + provider choices.
  - Dual-scope `kit.lock` (`kit-lock.schema.json`).
- **Unified `internal/paths`:** Always uses `os.UserHomeDir()` (never `os.Getenv("HOME")`), with `OPSKIT_CONFIG_DIR` and `OPSKIT_DATA_DIR` test/operator overrides:
  - **Unix (macOS/Linux):** config `<home>/.config/ops-kit` (`XDG_CONFIG_HOME`), data/ledger/SQLite `<home>/.local/share/ops-kit` (`XDG_DATA_HOME`).
  - **Windows:** config `%APPDATA%\ops-kit`, mutable data/ledger/SQLite `%LOCALAPPDATA%\ops-kit`.
- **CLI dispatch:** Stdlib `os.Args` + `flag.FlagSet` verb dispatch (zero runtime CLI framework dependencies, matching a prior Go kernel 1:1).
- **Pre-built surgical config patchers (Milestone 0 `internal/formats`):**
  - **JSONC:** `github.com/tailscale/hujson` AST patching preserving comments and trailing commas.
  - **YAML:** `gopkg.in/yaml.v3` `yaml.Node` tree mutation preserving comments and key order.
  - **TOML:** Content-owned section-span editor validated on input and output with `github.com/pelletier/go-toml/v2` (zero `# START/END` comment markers, preserving foreign tables and comments).
  - **JSON:** Key-scoped merge (`SetEscapeHTML(false)`), preserving foreign top-level keys.
- **Deterministic offline token + byte budgets (`internal/budget`):**
  - Core rules: `<= 1,500` est. tokens AND `<= 5,500` bytes (4 rules).
  - Core skill metadata: `<= 600` est. tokens AND `<= 2,200` bytes (~9 skills).
  - Zero-dependency estimator `max(ceil(utf8Bytes/3.6), pretokenCount)`, guarded by negative-control tests (exceeding caps or empty set fails).
- **Beat 2 parallel fleet (after Milestone 0.1 lands cleanly on `main`):**
  - **Cross-track contracts:** `IRBundle.UserMCPs`/`RepoMCPs` MUST exclude disabled (`enabled: false`) servers so adapters and `syncer` prune them uniformly; Track 1D (`syncer`) owns `.git/info/exclude` updates when `public_repo: true`.
  - **Track 1A (`flash`):** `internal/harness/{claude,antigravity,gemini,t3}` (JSON + detection adapters).
  - **Track 1B (`inherit`):** `internal/harness/{codex,opencode,hermes,kimi,grok}` (surgical TOML/JSONC/YAML adapters).
  - **Track 1C (`flash`):** `content/` (4 core rules + ~9 core `SKILL.md`s) + `internal/enroll/`.
  - **Track 1D (`inherit`):** `internal/syncer` (dual-scope `kit.lock` + `--check`) + `internal/doctor` (`--json`, `--ci`, `--board` schema, secret canary, conformance runner).
  - **Beat 3 (Coordinator):** Wire adapter registry in `cmd/opskit`, run full conformance + `go test -race ./...` + dogfood `opskit sync --check` & `opskit doctor` on `ops-kit`.

---

## Evidence Status Ledger

| Subject | Status | Source |
|---|---|---|
| Go toolchain `go1.26.3 darwin/arm64` | `VERIFIED` | Local `go version` probe |
| Sibling Go kernel schema/embed/equip/doctor/CLI/YAML-Node patterns | `VERIFIED` | Sibling Go kernel blueprint |
| Export denylist universal scrubs & `.env.example` heuristics | `VERIFIED` | `internal/denylist` & `internal/redact` specification |
| Antigravity `~/.gemini/config/mcp_config.json`, `.agents/hooks.json`, `AGENTS.md` | `VERIFIED` | Built-in `agy-customizations` docs + local `~/.gemini/` |
| Gemini CLI `~/.gemini/settings.json`, `GEMINI.md`, `~/.gemini/skills/` | `VERIFIED` | Local `~/.gemini/` inspection |
| Live user configs (`opencode.jsonc` comments, `codex/config.toml` 2,044L, `hermes/profiles/<profile>/config.yaml` 884L) | `VERIFIED` | Architecture review + local disk inspection |
| Legacy `~/.claude/memory.db` `entries.runtime` `CHECK` & `ln()`/`SQRT()` views | `VERIFIED` | `sqlite3 ~/.claude/memory.db .schema` |
| Legacy `~/.claude/messages.db` schema | `VERIFIED` | `sqlite3 ~/.claude/messages.db .schema` |
| T3 Code `~/.t3/bin/t3 thread send <id> -` & Hermes `-z` / `send -f -` / `active_profile` | `VERIFIED` | Local binary `--help` + `~/.t3/`, `~/.hermes/` inspection |
| Windows `%USERPROFILE%\.gemini\...` & `%APPDATA%`/`%LOCALAPPDATA%` layout | `ASSUMED` | Verified via `windows-latest` CI matrix from Milestone 0 |
| Claude / Codex / OpenCode / Kimi / Grok CLI & Desktop wake endpoints | `ASSUMED` / `UNVERIFIED` | To be probed empirically at Phase 2 start |

---

## Consequences & Phase C Entry

Phase C (Milestone 0) builds the compilation, schema, path, surgical-format, atomic-write, secret-ref, budget, denylist, and conformance spine solo on `main` before Beat 2 parallel tracks branch off.
