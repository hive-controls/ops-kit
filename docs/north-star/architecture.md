# `ops-kit` Architecture & Invariants

**`ops-kit` (`opskit`)** is a single static Go binary (`go1.26.3`, zero Bash in runtime hot paths) that acts as the vendor-neutral agent-operations kernel across AI coding harnesses and operating systems (**macOS, Linux, Windows**).

---

## Core Design Goals

1. **Universal Harness Plane:** Compile one canonical rule, skill, MCP, and hook representation into native harness formats without symlinks, duplicated rule drift, or brittle marker scripts.
2. **Boundary-Down Defense Stack:** Move guardrails off prompt prose into deterministic Go AST evaluation, OS git hooks, stdio MCP proxying, and secret-reference isolation.
3. **Standalone Offline-First:** Work 100% locally on a single developer workstation (`memory.db`, `messages.db`, dual-scope `kit.lock`), while optionally pairing with an always-on **Cockpit** control plane and push-wake daemon for cross-machine coordination.
4. **Honest Mechanism Reporting:** Never present inert prose as verified enforcement; `opskit doctor --board` and `opskit doctor --ci` report exact capability and wiring state.

---

## Non-Negotiable Engineering Invariants

1. **Zero Bash in Runtime Hot Paths & Zero Git Symlinks:** Cross-platform consistency across macOS, Linux, and Windows (even with Windows Developer Mode off) using atomic temp-file writes and centralized `0600` backups under `<data-dir>/backups`.
2. **Zero Plaintext Secrets on Disk:** `equip.yaml` and `profile.yaml` store only secret references (`env:`, `bws:`, `keychain:`, `credman:`, `file:`). Plaintext values are resolved strictly in child-process memory (`opskit exec-env`) and never written into harness config files.
3. **Comment- and Key-Preserving Config Patching:** Shared harness configs are mutated surgically (`hujson` for JSONC, `yaml.v3` `Node` for YAML, content-owned section patching for TOML, key-scoped / array-preserving JSON) guarded by LF-normalized SHA-256 compare-and-swap (CAS) checks.
4. **Bounded Core Context:** Embedded core baseline rules (`<= 1,500` est. tokens / `<= 5,500` bytes) and core skill metadata (`<= 600` est. tokens / `<= 2,200` bytes) are CI-gated in `internal/budget`; repo-specific additions live separately in `<repo>/.opskit/local-rules/*.md`.
5. **Repo Hygiene Gate:** `internal/denylist` runs in CI and `opskit git-gate` to block PII, personal paths, private IPv4 addresses, credentials, and AI commit trailers.

---

## 4-Layer Defense Stack

| Layer | Component | What It Enforces |
|---|---|---|
| **1. PreToolUse / BeforeTool Hook** | `opskit hook <harness> <event>` (`internal/policy`, `internal/hookrt`) | Parses shell commands with `mvdan.cc/sh/v3/syntax` AST (unwrapping `env`, `sudo`, `timeout`, `xargs`, `sh -c`, `eval`, heredocs, variable indirection), blocks secret-file access (every file-tool path, and shell commands from a fixed list of readers), override tampering and agent calls of the human-only approval commands (`opskit override`, `opskit hook trust`, `opskit git-gate trust`, `opskit fleet trust`), recursive deletes of a root, home or system directory or of the repository, `--no-verify` bypasses, force pushes, direct pushes to protected branches, and a download piped into a shell; runs strictly post-gate `rtk` output compaction when configured. It is a guard against agent mistakes and plain injected commands, not a sandbox: [SECURITY.md](../../SECURITY.md) lists its limits. |
| **2. Local Git Gate** | `opskit git-gate` (`.githooks/{pre-commit,commit-msg,pre-push}`) | Scans **staged index blobs only** for strict credentials (ignoring `export-denylist: ok`), symlinks, secret paths, and `> 5 MiB` blobs; blocks AI `Co-Authored-By` trailers; blocks protected-branch deletion or direct pushes without a single-use human-TTY `opskit override`. |
| **3. Stdio MCP Policy Proxy** | `opskit mcp --proxy -- <cmd>` (`internal/mcp/proxy.go`) | Wraps external stdio MCP servers without a shell, enforces path containment (`ContainPath`) and `IsSecretPathResolved` before forwarding `tools/call`, and scrubs responses with `RedactDLP`. |
| **4. Secret Hygiene & Doctor CI** | `opskit equip`, `opskit exec-env`, `opskit doctor --ci` | Verifies secret refs, schema validity, file permissions, canary leaks, hook wiring, git-gate installation, and token budgets. |

**Privacy gate (what a push publishes).** Pre-push, `opskit git-gate scan-commits` and `scan-text` (CI, `.github/workflows/privacy.yml`) read the git objects a push sends (`rev-list --objects` into one `cat-file --batch`, replace refs ignored): whole commit and tag objects, tree entry names, whole blobs (NUL files and UTF-16: private terms only), plus ref names and PR text. What the remote has comes from `git ls-remote`, never from local tracking refs. It runs for `public_repo` repositories (the checked-out, pushed, old-tip or remote-default `.opskit.yaml` says so) and wherever `OPSKIT_DENYLIST_LITERALS` is set. The private terms (`private_terms_file` in `profile.yaml`; word-boundary match, digits end a word) are never printed, and `export-denylist: ok` never hides one. `.opskit.yaml` cannot name the list; it only says whether a repository is public, and one push cannot flip that off; `git_gate: false` does not switch the scan off while a list is loaded.
Not covered: a squash message typed at merge time is checked only after it lands (`privacy.yml`, push to main); a file with a NUL byte gets private terms only, in the staged gate too, so a credential inside one is not scanned. A term matches as a whole word, so plurals and joined forms (a name fused with "Laptop" or "PC") must be listed as their own lines; compressed content (gzip, docx, pdf streams) is not looked inside; a branch pushed without a PR is checked by the local hook, not by CI.

---

## Configuration Ownership

- **`<repo>/.opskit.yaml`** (`opskit.schema.json`): Repository profile (`solo`, `standard`, `team`), `public_repo` (`.git/info/exclude` management), optional `packs`, repo `policy` (`protected_branches`, `allow_direct_main`, `strict_doctor`, `rtk_rewrite`, `git_gate`, `extra_secret_paths`, `disabled_rules`), and repo MCPs. `disabled_rules` can only switch off rules the `internal/policy` rule table marks `Disableable`; the permanent floor (`secret-file-access`, `override-tamper`, neither overridable nor disableable) stays enforced regardless (their emission sites never consult the disabled set; the rule table keeps other code from filtering them), and `opskit doctor` warns when a repo lists one. Every other policy rule is disableable by that same file, which an agent can edit (SECURITY.md, limit 7). This floor lives in the hook policy engine: `profile.yaml` `hooks.enabled: false` stops `opskit sync` from wiring hooks into harness configs, so no hook runs and the floor goes with it.
- **Decision and coverage.** The hook policy collects every finding of a tool call (every statement of a compound command; every command and path of one MCP call) and allows the call only when each finding is covered: a permanent finding (`secret-file-access`, `override-tamper`) never is, an overridable one only by its own single-use token for that rule, action key and repository root; the same finding raised twice needs one token. Tokens are checked first and consumed all or none, claimed in one global order, only after every other check has passed (the hook runtime's pre-tool lifecycle hooks; git-gate's pre-commit checks and `pre_push_commands`), so a call denied later spends none. Every printed `opskit override` command (the hook's and git-gate's) comes from one formatter, `policy.OverrideInstruction`. It prints each value inside double quotes and refuses only a value holding a character that stays live there in bash, zsh, PowerShell or cmd (`"` and the typographic double quotes, `$`, backtick, `%`, `!`, a doubled or final backslash, control and format characters), naming the part that holds it; any other path (spaces, an 8.3 short name's `~`, parentheses, `&`, accented letters) prints a command those shells read back exactly (it assumes `opskit` runs as a native executable, not through a `.cmd` wrapper).
- **`<config-dir>/profile.yaml`** (`profile.schema.json`): Enabled/disabled harnesses, user MCP catalog, optional `hooks` (`enabled`, `rtk_rewrite`, `timeout_seconds`), `daemon` tuning, and `cockpit` fleet endpoints.
- **`<config-dir>/equip.yaml`** (`equip.schema.json`): Secret references and provider bindings only.
- **Dual-Scope `kit.lock`** (`kit-lock.schema.json`): `<repo>/.opskit/kit.lock` for repo targets and `<data-dir>/kit.lock` for machine/subtree digests.
- **CLI `--json` envelope** (`cli-envelope.schema.json`): every `--json` command prints `{"envelope":1,"kind":"<verb>.<sub>","ok","data","warnings","error"}`; `data` is the command payload unchanged (kind `adopt.plan` is `adopt-plan.schema.json`); the kind table and the single emitting helper live in `cmd/opskit/envelope.go`.
