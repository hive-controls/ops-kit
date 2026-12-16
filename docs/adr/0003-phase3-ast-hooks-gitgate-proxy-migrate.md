# ADR-0003: Phase 3 — Shell AST Hook Engine, Git-Gate, MCP Proxy, and v6 Migration

- **Status:** Accepted
- **Date:** 2026-12-01
- **Amended 2026-12-16:** the code that moves a machine off the old kit (`internal/migrate`, `cmd/opskit/{migrate,cutover}.go`, Decision 5) is removed from ops-kit before the public release (a maintainer decision); the old kit and an earlier private build keep it. Decision 5 is otherwise unchanged and no decision is rewritten ([ADR-0007](0007-cockpit-v2-control-plane.md) Decision 8).
- **Reader note 2026-12-16:** "v6" is the earlier, private kit that `opskit` replaced: a set of Bash hooks, Bash MCP servers and SQLite state. It is not part of this repository and is not needed to use `opskit`. The v6 hooks, the `opskit migrate` command and the migration steps named below are history; the migration code was removed before publication, and every decision is kept as written. Decision 1's analyser is replaced in substance by [ADR-0009](0009-policy-floor-shell-analysis.md); its "fail closed" lines state the intent, and [SECURITY.md](../../SECURITY.md) states what the code does today.
- **Context:** Phases 0–2.5 established the Go `1.26.3` single static binary (`opskit`), dual-scope rule/skill/MCP syncer, Fleet Cockpit, SQLite `memory.db`, Room/Wake daemon, and unified credential scanner (`internal/redact`). Phase 3 completes the 4-layer defense stack and provides a clean migration off the predecessor kit's (v6) legacy Bash hooks and SQLite state.

---

## Decision 1: Pure-Go Shell AST Policy Engine (`mvdan.cc/sh/v3`)

- **Decision:** Replace all v6 Bash/grep guardrail hooks with an in-process Go policy engine in `internal/policy` using `mvdan.cc/sh/v3/syntax` (no subshell spawning, zero Bash in runtime hot paths).
- **Pipeline:**
  1. Parse shell snippets (`syntax.NewParser(syntax.Variant(syntax.LangBash))`) with a fallback parse pass for Zsh/POSIX variants before failing closed on unparseable multi-command shell lines containing metacharacters.
  2. Normalize command names across Windows/POSIX (`strings.ToLower`, strip `.exe`/`.cmd`/`.bat`, `filepath.Base`), resolve shell `VAR=val` assignments (`base=${cmd}`, arrays), and reject/unwrap indirect execution wrappers: `env`, `sudo`, `command`, `builtin`, `exec`, `nohup`, `nice`, `ionice`, `timeout`, `stdbuf`, `time`, `xargs`, `watch`, and nested `sh -c`/`bash -c`/`zsh -c`/`dash -c`/`pwsh -Command`/`cmd /c`/`eval`.
  3. Inspect `CallExpr`, `Subshell`, `CmdSubst`, `ProcSubst`, `Redirect`, `Block`, `Pipeline`, and `BinaryCmd` AST nodes recursively (capped depth to prevent stack exhaustion).
  4. Resolve symlinks and clean paths via `internal/mcp.ContainPath` and `IsSecretPathResolved` before deciding path/secret rules; treat `@file`, `key=file`, and `file://` arguments as file reads where flags take paths (e.g., `curl -d @.env`, `psql -f`, `git -C`).
  5. Fail closed when high-risk binaries are fed stdin via pipe/heredoc without static verification where required, or when command substitution / unresolvable indirection targets a protected operation (`git push`, `rm -rf`, secret file access).

## Decision 2: Non-Spoofable Override Tokens (`~/.opskit/override.<nonce>`) and Process Tree Ancestry

- **Decision:** Replace spoofable v6 `CLAUDE_OVERRIDE=1` env vars and predictable `/tmp` sentinel files with single-use HMAC/CSPRNG-bound override tokens stored exclusively in `~/.opskit/override` (`0600`, TTL-bounded, rule-scoped, action-hash bound) created only via `opskit override --rule <id> --reason <text>` from an authenticated interactive TTY or ancestor-verified non-agent parent process.
- **Process Tree Guard (`internal/proctree`):**
  - Cross-platform ancestor inspection (`sysctl KERN_PROC` / `ps` fallback or `proc` on Linux, Windows Toolhelp32 `CreateToolhelp32Snapshot`).
  - `opskit override` rejects creation when an agent harness binary (`claude`, `gemini`, `codex`, `kimi`, `grok`, `hermes`, `antigravity`, `opencode`) appears in the direct ancestry unless invoked interactively from a user TTY, and verifies git-gate/hook overrides against exact rule ID and normalized target/branch/command digest.
  - Explicit human-readable denial messages explain which rule fired, why the action was blocked, and the exact `opskit override` or safe alternative command.

## Decision 3: Verified Harness Hook Projection & Single-Change-Per-File Invariant

- **Decision:** Project `opskit hook <harness> <event>` entries only to harnesses whose real on-disk hook schema has been verified:
  - **Claude Code:** `~/.claude/settings.json` and `<repo>/.claude/settings.json` (`hooks.PreToolUse`, `hooks.PostToolUse`, `hooks.Stop` — seconds timeouts, snake_case stdin `tool_name`/`tool_input`, `hookSpecificOutput`).
  - **Gemini CLI:** `~/.gemini/settings.json` (`hooks.BeforeTool`, `hooks.AfterTool`, `hooks.SessionStart` — **millisecond** timeouts, `{"decision":"allow|deny","reason":"..."}`, exit `2` block).
  - **Antigravity:** `<repo>/.agents/hooks.json` (named `opskit-guardrails` object, camelCase `toolCall.{name,args}`, `PreToolUse`/`PostToolUse` matcher blocks, flat `Stop` handler array).
- **Experimental Harnesses:** Do not emit unverified hook config blocks for `codex`, `kimi`, `grok`, or `hermes` in Phase 3; surface an explicit `CapabilityStatus` note rather than polluting user configs with guessed schemas.
- **Config Patching Invariants:**
  - Introduce `formats.PatchHookEventsJSON` to merge/remove `opskit`-owned hook entries inside shared event arrays while preserving foreign user hooks untouched.
  - Adapters editing multiple subtrees in a single shared JSON file (e.g., `~/.gemini/settings.json` with both `mcpServers` and `hooks`) MUST emit **at most one `PlannedChange` per physical file path** per `Plan()` pass to prevent self-CAS digest conflicts.

## Decision 4: Layered Defense Boundaries (`git-gate`, `mcp --proxy`, `rtk_rewrite`, and `.opskit/local-rules`)

- **Local Git Gate (`internal/gitgate`, `opskit git-gate`):**
  - Enforces `.githooks/pre-commit`, `.githooks/commit-msg`, `.githooks/pre-push` (`core.hooksPath = .githooks`), inspecting **only staged index content** (`git show :<path>`) on `pre-commit` via `denylist.ScanBytes(..., strictCredentials=true)` where `export-denylist: ok` NEVER suppresses credential/secret findings.
  - Enforces branch protection (`policy.protected_branches`, `allow_direct_main`), oversize staged blob checks, symlink prohibition (ADR-0001), and `.githooks/*` executable bit repair (`chmod 0755` + `git update-index --chmod=+x` on Windows `core.filemode=false`).
- **MCP Tool Proxy (`internal/mcp/proxy.go`, `opskit mcp --proxy`):**
  - Wraps upstream stdio MCP servers as a policy-enforcing JSON-RPC bridge, evaluating tool-call arguments (`ContainPath`, `IsSecretPathResolved`) before forwarding and applying `RedactDLP` on upstream responses.
- **RTK Output Compaction (`internal/policy/rtk.go`):**
  - Runs strictly **after** security policy approval, returning explicit `overwrite`/rewritten tool input only for allowlisted verbose read-only inspection commands (`git status`, `git diff`, `git log`, `go test`, `npm test`, etc.) when `rtk_rewrite` is enabled and `rtk` binary is installed (`LookPath`).
- **Repo-Local Rule Overrides:** `.opskit/local-rules/*.md` are loaded exclusively for repo-scoped syncs after embedded core rules, sorted deterministically as `local/<filename>`, preserving core token/byte budgets for baseline rules.

## Decision 5: Safe `opskit migrate --from-v6` Cutover

- **Decision:** Provide an idempotent, backup-backed v6-to-ops-kit migrator (`internal/migrate/from_v6.go`) defaulting to `--dry-run`, importing legacy SQLite memories/threads via `modernc.org/sqlite` (preserving legacy IDs, project scopes, and metadata without duplicating already-imported rows), stripping legacy v6 shell hooks (matching explicit v6 script signatures/markers while keeping unrelated user hooks), migrating repo `.opskit.yaml` / `.opskit/local-rules/`, and re-running `syncer.Apply` on `--apply` so `kit.lock` remains clean.
