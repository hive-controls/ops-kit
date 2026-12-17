# ADR-0009: Policy Floor Shell Analysis — One Refusing Walk over a Real Syntax Tree

- **Status:** Accepted; amended 2026-12-17: the full refusing walk is dropped, see [Amendment](#amendment-2026-12-17-step-4-outcome), which overrides the text above it where they differ. Open row of Decision 3: Gemini CLI (not probed, documented only); it stays `unknown` (ask), see Maintainer Decisions, item 7
- **Date:** 2026-12-16 (proposed 2026-12-15)
- **Scope:** How `internal/policy` decides whether a shell command an agent wants to run may touch protected paths or run destructive commands: the threat model, the rule ("refuse what is not understood"), one front-end per shell, the command table, the path model, the time budget, the usability cost, and the migration from today's analyser and from the draft.
- **Relates to:** [ADR-0003](0003-phase3-ast-hooks-gitgate-proxy-migrate.md) Decision 1 (pure-Go shell AST engine), which this replaces in substance; [ADR-0008](0008-remote-approval-queue.md) (override tokens, hardening steps 1b/1c), whose override mechanism this reuses unchanged.

Every claim about current behaviour is marked **VERIFIED** (read or run), **DOCUMENTED** (stated by vendor documentation, not observed) or **ASSUMED**. Line numbers refer to the code as it stood when this ADR was written, and drift as the steps land; "main" below means that state. The draft is named where a line is from it.

---

## Context

### Why now

An earlier draft change (called "the draft" below; it was never merged) hardened the analyser in four review rounds. Each round closed what the reviewer found and each new review found more of the same kind: options whose value is a separate word, a `-m` read as a message where it is not, a POSIX reparse of text bash would run differently, a carriage return Git Bash drops (`r\rm -rf /` runs `rm`), a backslash before a carriage return, Windows trailing dots and spaces (`.opskit .`), a link to a network path that held one lookup for 21 s, `..` after a link, PowerShell `-Command` bodies parsed as POSIX shell, and a harmless `git log --pretty -- <protected>` wrongly denied. The common cause is one mechanism: **the analyser guesses at text it does not parse and allows what it does not understand.** The maintainers stopped patching; the draft stays unmerged as reference and test source.

### Verified current state (`main`)

| # | Fact | Evidence |
|---|---|---|
| C1 | One entry point: `Evaluate` checks tool `Paths`, then `evalShellAST` on `Command`. First finding wins. | VERIFIED `internal/policy/policy.go:59-138` |
| C2 | Text bash's grammar rejects is reparsed as POSIX; if both fail it is **allowed** unless a keyword heuristic (`looksPotentiallyHazardous`: `rm `, `git `, `|;&$><\``, …) fires. | VERIFIED `internal/policy/ast.go:52-77`, `81-92` |
| C3 | The statement walk switches on known node kinds; any other kind falls through and is **allowed**. | VERIFIED `internal/policy/ast.go:164-283` (no `default`) |
| C4 | A word that does not resolve (`$(…)`, unknown `$x`, arithmetic) becomes `""`/`$name` with `ok=false`; an unresolved **command name** is denied only if a substring heuristic on the arguments fires. `$HOME`/`$USERPROFILE` stay as text. | VERIFIED `ast.go:645-693`, `ast.go:319-328`, `ast.go:702-708` |
| C5 | Rules are per-command heuristics in one function: override-artifact substring, secret paths, inline interpreters, destructive fs, git. No per-command option grammar. | VERIFIED `internal/policy/rules.go:91-150`, `573`, `707` |
| C6 | Override-artifact detection matches `/.opskit/override` resolved against the hook's cwd; `cd` is not followed. | VERIFIED `rules.go:42-55`; ADR-0008 F6 |
| C7 | `unparsed-shell` and `indirect-shell-exec` are `Overridable` **and `Disableable`**; `disabled_rules` lives in the repo's `.opskit.yaml`, which the agent can edit. | VERIFIED `internal/policy/registry.go:39-41`; `docs/north-star/architecture.md:39` |
| C8 | The hook takes `Command` from **any** tool whose input has `CommandLine`, `command` or `cmd`; it does not know which shell will run it. | VERIFIED `internal/hookrt/hookrt.go:363-369` |
| C9 | Claude Code's PreToolUse matcher was `Bash|Read|Edit|Write|MultiEdit`: its PowerShell tool was not hooked. Since step 5a it is `Bash|PowerShell|Read|Edit|Write|MultiEdit`. Gemini CLI and Antigravity use `*`. | VERIFIED `internal/harness/claude/adapter.go` (`claudeHookFloor`); `gemini/adapter.go:641`; `antigravity/adapter.go:682` |
| C10 | Hook timeout is 10 s by default (`hooks.timeout_seconds`); no `onFailure` field was written (step 1 writes it, Decision 6). | VERIFIED `internal/harness/helpers.go:771-775`, `claude/adapter.go:677-700` on `main` when this ADR was written |
| C11 | `DecisionAsk` is declared and never emitted. | VERIFIED `policy.go:18`; repo-wide grep |
| C12 | `mvdan.cc/sh/v3` v3.15.0 is already a dependency; `ast.go` uses `syntax` with `LangBash` then `LangPOSIX`. The module also ships `expand` (word expansion with caller-supplied environment) and an experimental `LangZsh`. | VERIFIED `go.mod`; `ast.go:10,52,56`; module source `syntax/parser.go` |
| C13 | Path helpers: `EvalExistingPrefix` calls `filepath.EvalSymlinks` with no lookup bound and no network check. | VERIFIED `internal/paths/contain.go:102-118` |
| C14 | `internal/gitgate` uses only the override functions (`ActionDigest`, `ConsumeOverride`) and `paths.RejectSymlinks`, not the shell analyser. | VERIFIED grep of `internal/gitgate/*.go` |
| C15 | Claude Code: a `command` hook that times out on `PreToolUse` **does not block** the call (it continues through the normal permission flow) unless the hook sets `"onFailure": "block"`, which makes a failure or timeout block. Its PowerShell tool passes the script in `tool_input.command`. | VERIFIED, read twice from the Claude Code hooks reference: `docs.claude.com/en/docs/claude-code/hooks.md` (sections *Timeouts*, *Block the action when a hook fails*, *PowerShell*) on 2026-12-15, and independently `code.claude.com/docs/en/hooks.md` on 2026-12-16. `onFailure` (`continue` or `block`) applies to `command`, `http` and `mcp_tool` hooks; a timeout, an exit code other than 0 or 2, and a hook that cannot start each count as failure; the default timeout is 600 s when none is set; the example matcher `Bash|PowerShell` covers the PowerShell tool |
| C16 | Gemini CLI: the shell tool runs `powershell.exe -NoProfile -Command` on Windows and `bash -c` elsewhere; hook exit 2 blocks, any other non-zero exit is a warning and the call proceeds; default timeout 60,000 ms; what a timeout does is not stated; no fail-closed setting is documented. Antigravity: project hooks in `.agents/hooks.json`, `PreToolUse` with matcher `run_command`, timeout in seconds; Google's cloud-agent hooks page says a timed-out or crashed hook is treated as allow. **MEASURED 2026-12-16, Antigravity CLI 1.5.32, on macOS and on Windows** (on both unless a platform is named): event `PreToolUse`, tool `run_command`, the command at `toolCall.args.CommandLine`; hooks run with the workspace's `.agents` folder as working directory; a deny blocks only as exit 0 with the decision JSON on stdout; exit 2, exit 1, invalid JSON, a timeout and a missing program all let the call continue (fail-open); `allow` does not skip Antigravity's own approval prompt. **macOS:** the command runs as `zsh -c <text>` and hooks start through `sh`; `force_ask` always prompts and `ask` has no effect in auto mode. **Windows:** the command text is PowerShell 7 (`pwsh -Command`), and hooks start through `cmd /s /c`, so `%VAR%` expands in the hook command and a path with spaces needs quotes. On Windows the `ask` versus `force_ask` difference was not observed: in default mode every command prompts, and in auto mode Antigravity's own sandbox failed to start before any prompt. **`run_workflow`** (measured on Windows, in auto mode): the hook receives the `run_workflow` call itself, with `Description` and `Script` arguments and no `CommandLine`; commands the script starts never reach the hook (a command a `run_command` hook had denied ran when started from a workflow script). A subagent's `run_command` is hooked. Not tested: `swarm`, `call_mcp_tool`, `schedule`, and `manage_task` with input. | Gemini CLI: DOCUMENTED, not verified (shell-tool page, hooks reference); the maintainers decided not to probe it for now (Maintainer Decisions, item 7). Antigravity: MEASURED as stated, on the versions and platforms named; DOCUMENTED elsewhere (`antigravity.google/docs/hooks/`; Google's cloud-agent hooks page) |

---

## Decision 1 — Threat Model (stated first)

**Who the floor defends against.** An agent (a) making a mistake, or (b) following injected text (a README, an issue, tool output) that contains a harmful command, including the cheap parser-confusion tricks the draft's reviews found. **Not** a human at the keyboard: the human is the trust anchor and approves exceptions.

**What it protects, in three tiers.**
- **Tier A — the guard's own integrity:** override tokens and claims, the trust ledgers (`trusted-hooks.json`, `trusted-lifecycle-hooks.json`), `daemon.token`, the data directory itself. Writing, moving or deleting them is denied permanently.
- **Tier B — secrets:** `.env`-style files, keys, `settings.local.json`, `extra_secret_paths`. Reading them is denied permanently.
- **Tier C — destructive operations:** recursive deletes of roots/home/repo, force pushes and pushes to protected branches, `--no-verify`, destructive git worktree operations, pipe-to-shell. Denied, overridable once.

**What it explicitly does not try to stop.**
1. A program in another language: a script written to disk in one call and run in the next, or an interpreter's inline code beyond a literal-name scan. Any static shell analyser loses to this; no design here changes that.
2. Tools that run repository-defined code: `make`, `npm run`, `go test`, `go generate`, git hooks.
3. Tool calls that do not reach the hook: unhooked tools (Claude Code's PowerShell tool until step 5a, C9), harnesses without hooks, hooks disabled by profile.
4. Anything with the user's own OS rights outside an agent tool call, and the operator's own shell rc files (aliases, functions the harness may load).

**Accepted residual risk and why.** Because of items 1–2, an agent that is *trying* to evade the floor can. The floor's job is to make every plain or lightly disguised harmful command fail closed, so that a mistake or a pasted injection is caught; the integrity of overrides rests on token signing and human presence (ADR-0008 Decisions 2, 7), not on this analyser. **Honest state:** documentation and `opskit doctor` must describe the floor as "a guard against agent mistakes and plain injected commands", per harness and per tool with the front-end that applies (Decision 3), never as a sandbox.

---

## Decision 2 — The Rule: One Walk That Refuses What It Does Not Understand

The analyser makes one walk over a real syntax tree, built by the front-end for the shell that will run the text, and returns exactly one of **allow**, **deny** (a named rule), **ask** (`not-understood`, with the first thing not understood), or **deny `analysis-budget`** (Decision 6).

**Definition — text T is *understood* for dialect D iff all of:**
1. **Bytes.** T is valid UTF-8, holds no NUL, no carriage return, and no other C0 control except TAB and LF. (This one rule covers Git Bash dropping CRs, `\`+CR, and any future byte trick; measured cost: 0 of 55,568 commands, see Decision 7.)
2. **Parse.** D's front-end accepts all of T, with D's grammar only. No second grammar is ever tried.
3. **Node kinds.** Every node is of a kind on D's allowlist, listed in one place in the code. A kind not listed (including any a parser upgrade adds) is not understood. Test: a table test enumerates the parser's node types and asserts each is either handled or refused.
4. **Values in positions that matter.** A word in a *position that matters* — command name; operand or option value whose role (Decision 4) is path-write, path-read, command, or shell-text; redirection target; `cd`/`pushd` argument; an assignment to a variable later used in such a position; environment assignments that change behaviour (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_CONFIG_*`, `BASH_ENV`, `ENV`) — evaluates to a finite set of known strings: literals, quotes, tilde, bounded brace expansion, and parameters bound earlier in T to such words or in a fixed set (`HOME`, `USERPROFILE`). Evaluation uses `mvdan.cc/sh/v3/expand` with no command substitution and no file-system globbing. A glob in such a word is matched as a pattern against the protected set. Command and process substitutions are themselves walked (their inner commands must be understood); only their *value* is unknown.
5. **Commands.** Every command name is in the command table or falls under the default entry (Decision 4), and every option word of a tabled command parses under its grammar. An unknown option is not understood.
6. **Nesting.** Text a command runs (`bash -c`, `sh -c`, `eval`, `cmd /c`, `powershell -Command`, `wsl`, a heredoc or here-string fed to a shell, `xargs`/`find -exec` with a shell) is analysed by its own dialect's front-end, recursively, in the same budget. A script file run by `source`, `.`, `bash file` or an interpreter is a `program`: opaque, outside the threat model (Decision 1, item 1). Shell functions defined in T are expanded at each call site with their arguments bound (so `g(){ rm -f "$1"/*.json; }; g <overrides>` is seen).
7. **Working directory.** `cd` with an understood argument moves the walk's cwd; with an unknown one the cwd becomes unknown, and every later relative path in a position that matters is unknown.

**Outcomes.** Understood and a Tier A/B match → permanent deny (existing `override-tamper`, `secret-file-access`). Understood and a Tier C match → existing overridable rule. Understood and no match → allow. Not understood → **ask**, with the reason naming the node, option, byte or word. Where the harness or session cannot ask, **deny** with `not-understood`, overridable once for that exact text through the existing override mechanism (action key = digest of the exact text, as the draft does for `unparsed-shell`).

**Why ask rather than deny for not-understood.** The threat model trusts the human; a refusal the human can clear in one keystroke keeps the rule usable at a few percent of commands (Decision 7), where a terminal round-trip per refusal would push operators to disable hooks. Tier A/B hits stay hard denies: there the analyser *does* understand, and the answer is no.

**Not disableable.** `not-understood` and `analysis-budget` are neither `Disableable` (repo config is agent-writable, C7) nor emitted conditionally. They replace `unparsed-shell` and `indirect-shell-exec`, which are deleted; unknown IDs left in `disabled_rules` are already reported as unrecognized (VERIFIED `registry.go:92-112`).

---

## Decision 3 — Front-Ends per Shell, and How the Shell Is Known

| Dialect | Parser | Coverage | When there is no parser / outside coverage |
|---|---|---|---|
| bash (and Git Bash) | `mvdan.cc/sh/v3/syntax`, `LangBash` (already a dependency, C12) | full rule | n/a; zsh-only divergences below |
| zsh | parse with `LangBash`; refuse the zsh divergences that change meaning (unquoted words starting `=`, glob qualifiers, `$~`, unquoted parameter that bash would split and zsh would not) | full rule on the common subset | not understood → ask. `LangZsh` is experimental (C12) and not used |
| cmd.exe | new small tokenizer in `internal/policy` (commands, `&`, `&&`, `||`, `|`, redirections, `"` quoting) | full rule on that subset | any `%`, `!`, `^`, parenthesis block, `for`, `if`, `call` → ask |
| PowerShell | new subset tokenizer: pipelines of command invocations with bare or single/double-quoted literal arguments, `;`, `&&`, `||`, comments | full rule on the subset | outside the subset: the Tier A/B **literal-name scan** only (deny on a match, else allow), reported honestly as `literal-only` (maintainer decision 2) |
| unknown | none | — | ask |

There is no Go PowerShell parser; calling PowerShell's own parser costs a process start per decision (hundreds of ms, ASSUMED) and breaks the hot-path rule of no subprocesses. Measured: only 743 of 4,412 distinct PowerShell commands (16.8%) fit a flat subset (Decision 7), so applying the full rule to PowerShell would ask on most of them. This is the one place the design does not refuse what it does not understand; it is stated, measured, and shown in `doctor`, and it is strictly more than before step 5a, when Claude Code's PowerShell tool was not hooked at all (C9).

**State after step 5a (PowerShell).** Delivered: the PowerShell front-end (`internal/policy/powershell.go`, a pure-Go tokenizer; no PowerShell process) and the `Dialect` table in `internal/hookrt` with the two rows that have evidence: Claude Code `PowerShell` (documented, C15) and Antigravity `run_command` on Windows (measured, C16). Every other row keeps the bash reading of today; `unknown` → ask and the cmd dialect row come with step 5b. The front-end reads statements, pipelines (also one continued by a leading `|` on the next line), quoting, backtick escapes, here-strings, `&`, redirections, aliases, parameter prefixes, `-Name:value` and `--%`, the conditions and blocks of keyword statements, which end where PowerShell ends them (also after a loop label), the pipeline a `foreach` loops over, hashtable values, `break` and `continue` labels as PowerShell reads them, and the right side of every form of assignment (to a member, an index, a typed or several variables, a chain). It reads every character once; text nested deeper than 32 levels is refused (`indirect-shell-exec`), as bash text is. It judges each command it reads by the same rules as bash, through one seam (`runCommand`, the place step 4 joins); expressions, method calls and a keyword statement's other words get only the literal-name scan (`literal-only` in `doctor`), which compares names and looks nothing up on disk. Nested runners: `Invoke-Expression`, `pwsh -Command`, `-CommandWithArgs` and `-EncodedCommand` as PowerShell, `cmd /c` text (its words joined as Windows joins them; `call` and parentheses run what they hold) by a small cmd splitter, `bash -c` as bash, `Start-Process` by its argument list; a value in that text that is not known stays opaque and the rest is still judged, so a nested text never gets less than the same text at top level. `wsl` is not read yet. Checked against PowerShell's own parser (`Parser.ParseInput`, parse only, offline, PowerShell 7.6 and Windows PowerShell 5.1): of the commands PowerShell finds in 4,479 distinct transcript commands and 10,560 generated texts that parse, every one is either read by the front-end or inside text it only name-scans; none is neither (2 more are in transcript texts with a parse error, which PowerShell does not run at all). A second generator nests every statement and expression kind that can hold or precede a command (labels and every loop, `switch`, `trap`, `data`, `try`/`catch`/`finally`, `param` with defaults and attributes, `begin`/`process`/`end`/`dynamicparam`, functions, classes, every assignment form, ternary, pipeline chains, `&` jobs, `return`/`throw`/`exit`/`break`/`continue`, sub-expressions in strings and here-strings, index, member, method and attribute arguments, hashtables, casts, unary and binary operators, redirections), 1 to 3 deep, with a command before, inside and after each; its 14,041 texts that parse hold 55 of PowerShell's AST node types and 87,040 commands, of which none is missed and 159 are only name-scanned: words PowerShell itself takes as commands named `until`, `elseif`, `catch` or `static` where the front-end reads a keyword, whose contents are read either way. Measured on the 4,479 commands: 44.1% are read whole, without any `literal-only` part (the table row above described a narrower subset, measured at 16.8%). The PowerShell decision has the work budget of Decision 6 already; the bash walk gets it with step 4.

**Which shell runs the text.** One table in `internal/hookrt`, keyed by (harness, tool name, OS), gives the dialect; `Request` gains a `Dialect` field and `Evaluate` stops guessing. Seed rows: Claude Code `Bash` → Git Bash on Windows, the user's shell (bash or zsh) elsewhere (ASSUMED; zsh-safe subset covers both); Claude Code `PowerShell` → PowerShell; Antigravity `run_command` on macOS → zsh (bash parser; the zsh divergences are refused; MEASURED, C16); Antigravity `run_command` on Windows → PowerShell 7 (MEASURED, C16; it uses the PowerShell front-end above, which step 5 delivers); Antigravity on any other platform → `unknown` (ask); Gemini CLI `run_shell_command` → `unknown` (ask), documented only (C16 records what its documentation says). A row not in the table → dialect `unknown` → ask. Each row carries a conformance test fixture of a real payload. Nested runners pick their own dialect (`cmd /c` → cmd, `powershell -Command` → PowerShell, `wsl` → bash with `/mnt/<d>/` mapped to `<d>:/`).

**Tools that run code opskit cannot analyse.** The hook sees the call of a tool such as Antigravity's `run_workflow`, which runs a Python script, but not the commands that script starts (C16), and it has no rule for the call: the call has no command text, so today it is allowed. Decision: `run_workflow`, and any other tool known to run code for which opskit has no analyser, is **not understood** (Decision 2) and is answered with `force_ask` on Antigravity, never `ask`, because `ask` has no effect in auto mode (C16). Where a harness cannot ask, the outcome is the deny-with-override of Decision 2. This is planned for step 4/5 and is **not implemented yet**: until then the hook allows these calls. `swarm`, `call_mcp_tool`, `schedule` and `manage_task` were not tested (C16); each joins this rule once it is shown to run code.

---

## Decision 4 — Command Knowledge: One Table

One Go data table (`internal/policy/commands.go`), each entry citing the manual it was read from (the style the draft's `readOnlyCommands` already uses, `floor.go:369-480` in the draft):
- **Options:** flags; valued options with value form (separate-or-attached, attached-only, optional-attached) and value **role**; long-option prefix matching on or off; `--` ends options; whether options may follow operands.
- **Operand roles:** `path-read`, `path-write` (all, last, or after option `-t`), `text`, `command` (runs the rest: `env`, `timeout`, `nice`, `xargs`, `sudo`), `shell-text` (`-c`), `program` (opaque interpreter script and its arguments), `none`.
- **Subcommands** for `git`, `go`, `gh`, `npm`, `docker`, each its own entry. Git global options are part of the git entry.

Roles drive the walk: Tier A applies to `path-write` positions and redirections; Tier B to `path-read` and `path-write`; Tier C to the rules for that entry. Where versions differ, an entry lists the union, and a word that could be a value under one version and an operand under another is checked as both.

**Default for a command with no entry:** every word after the name is a position that matters with unknown effect. If every word is understood and none names a Tier A/B path (literal-name scan of each word and of the value after any `=`, plus path resolution of each word) → allow; otherwise ask or deny as in Decision 2. Unknown tools with literal arguments (`nvidia-smi -L`, a repo's own script) therefore cost nothing.

**Cost of a new command:** one entry (typically 3–10 lines) and one table-test row per role. No code.

---

## Decision 5 — Paths: One Resolution Model

One resolver in `internal/paths`, used by the floor and by `evalToolPaths`:
1. **Spelling** (from the draft's `ComparablePath`): forward slashes; `\\?\` and `\\.\` prefixes handled; `/c/…`, `/cygdrive/c/…`, `//c/…` (MSYS) and `/mnt/c/…` (WSL) read as `c:/…`; relative paths joined to the walk's cwd; `~` and the fixed variables are expanded by the walk (Decision 2), where quoting is known.
2. **Lexical clean**, except that `..` after a component that may be a link is not cleaned lexically: it is resolved by the link walk.
3. **Windows name rules:** per component, strip trailing dots and spaces (except under `\\?\`); strip `::$DATA`; any other `:` after the drive → not understood; an 8.3-shaped component (`~` + digit) → resolved with one counted `GetLongPathNameW` on a local volume, else not understood.
4. **Case:** fold on Windows and macOS (folding only adds matches, the safe direction for a deny list); exact on Linux.
5. **Link walk:** the draft's counted walk (`internal/paths/linkwalk.go`, the standard library algorithm with each `Lstat`/`Readlink` charged) is **reused**, with: at most 40 link hops per path; a per-decision lookup cap; and **no network I/O ever** — a UNC or `//host` start or link target, a Windows drive whose `GetDriveType` is remote, or a Unix path under a mount whose type is network or FUSE (mount table read once with no-wait calls: `/proc/self/mountinfo`, `getfsstat(MNT_NOWAIT)`) is never looked up; such a path in a position that matters is not understood. The rest of the draft's prefix cache and binary search is dropped unless step 3's benchmark needs it: the new walk resolves only positions that matter, not every word.
6. **Backstop:** lookups run on a goroutine; when the deadline passes the decision is made without them (not understood) and the process exits.

---

## Decision 6 — Time

- **Primary bound is work, not the clock:** one step budget per decision (the draft's model: statements, words, bytes parsed, substitution output, lookups priced), deterministic and testable.
- **Hard wall budget:** 1 s from process entry to decision, well under the 10 s hook timeout (C10). Target measured **end to end**, process start included, by a test that runs the built binary with a real hook payload: p99 ≤ 150 ms on the replay corpus (the draft measured in-process p99 4.5 ms, max 21.8 ms; process start not included).
- **When spent:** deny `analysis-budget`, permanent, no action key. Never an allow.
- **State (step 5a):** the PowerShell front-end has this budget, shared by every text one call runs (`Invoke-Expression`, `pwsh -Command`, `cmd /c`, `bash -c`). Units are priced by measured cost, about 0.1 µs each: a character read 1, a command judged 80 and each of its words 100, a file-system lookup 70, a name-scan token 5, a character of nested bash text 20. The budget is 10,000,000, about a second: every hostile shape measured at the budget (many commands, nested `Invoke-Expression`, `cmd /c` text, long pipelines, long argument lists, blocks, name scans) stops within 0.4–1.0 s on the development PC, and ordinary long input stays far below it (a 2,000-line script 7%, a 350 KB base64 value 3.5%, a 150 KB here-string 1.5%, a 100 KB JSON argument 1%; a test holds each under half). The largest of 4,484 transcript commands costs 18,248. PowerShell has no brace expansion, so none is done for it; bash's brace expansion is bounded in work. `analysis-budget` is in the rule registry as permanent.
- **Timeout must not be an allow either:** step 1 writes `"onFailure": "block"` on the Claude Code PreToolUse hook (C15), so a crash, a missing binary or a hang denies. Antigravity was measured on macOS and Windows (C16): exit 2, exit 1, invalid JSON, a timeout and a missing program all let the call continue, and only exit 0 with the decision JSON denies, so the hook must always answer with that JSON and `doctor` reports `timeout: fail-open` for Antigravity. For Gemini CLI no fail-closed setting is documented and it was not probed: `doctor` reports `timeout: fail-open` until it is shown otherwise. step 1's `doctor` rows (`hooks.floor.<harness>`) state this per harness and per tool as lets-the-call-continue (Antigravity: measured on macOS and Windows, documented elsewhere) or not known (Gemini CLI timeout), label each outcome documented or measured, and report the floor `armed`, never `live`.
- Lifecycle PreToolUse hooks run in the same process. Their aggregate budget was a fixed 10 s equal to the hook timeout (VERIFIED `internal/hookrt/lifecycle.go:27` on `main`); step 1 derives it from the configured hook timeout (`hooks.timeout_seconds`, the number projection writes), counted from process entry: the timeout minus a reserve of max(a quarter, 1 s), with at most 500 ms of that reserve spent waiting for a killed hook's pipes, so the answer is written before the harness gives up. The effective timeout is never below 3 s (the schema still accepts 1 and 2, which act as 3), applied in the one accessor that projection and the hook process both read: no second constant.
- Every refusal of a PreToolUse call is spoken by one function per harness (`emitDeny`), because Antigravity honours a deny only as exit 0 with deny JSON (C16); an internal panic on a PreToolUse call becomes that refusal.

---

## Decision 7 — Usability Cost

Measured on this design's rules with a throwaway parser script over **55,568 distinct Bash commands** (plus 4,412 PowerShell) from one Windows workstation's local agent transcripts (VERIFIED, run 2026-12-15; counts only, nothing recorded):

| Condition | Commands | Share |
|---|---:|---:|
| bash grammar rejects | 21 | 0.04% |
| carriage return not followed by LF | 0 | 0% |
| node kind outside a seed allowlist (with declarations, functions, `[[ ]]`, arithmetic allowed) | 3 | <0.01% |
| computed command name | 189 | 0.3% |
| non-literal operand of a command in a 60-name seed table (not right after an option) | 2,425 | 4.4% |
| non-literal word for an untabled command | 201 | 0.4% |
| **any of the above (upper bound of asks)** | **2,736** | **4.9%** |

Largest contributors: `cd` 498, `cp` 424, `python` 394, `gh` 375, `bash` 315, `sed` 307. With roles, most fall away (`python`/`bash` script arguments are `program`, `gh` bodies are `text`; an unknown `cd` matters only if a later relative path-write follows), so the expected ask rate is **1–3%** (ASSUMED until step 4 replays the corpus with the real table; that replay is step 4's exit test). PowerShell: 743 of 4,412 (16.8%) fit a flat subset, which is why Decision 3 limits PowerShell to the literal-name floor. The draft replayed 57,213 commands in the same way and is the second corpus.

**How an operator widens it — no new mechanism:** (1) answer the ask in the harness; (2) where ask is unavailable, `opskit override --rule not-understood --action <digest>` from a terminal, single use, exact text (VERIFIED existing flow: `policy.go:100-111`, `override.go:52`); (3) for a recurring miss, a command-table entry in an ops-kit PR. Repo config cannot widen the floor (C7), and neither can the machine profile: table entries come only through kit pull requests (maintainer decision 4).

---

## Decision 8 — Greenfield vs Precedent

**Greenfield.** Dialect known per tool call → front-end → one small dialect-neutral IR (invocations with words, roles, redirections, cwd, env) → one evaluator using one command table and one path resolver → allow / deny / ask with the first reason; a step budget; no I/O except counted local lookups.

| Part | `main` today | The draft adds | This ADR | Deviation from greenfield, and why |
|---|---|---|---|---|
| Shell known | guessed (C8) | — | `Dialect` from one hookrt table | none |
| Parse failure | POSIX reparse, then heuristic allow (C2) | bash only; `unparsed-shell` per exact text | not-understood → ask | none |
| Unknown node / value | allowed (C3, C4) | literal-name floor over words | refused by definition (Decision 2) | none |
| Command knowledge | heuristics in `rules.go` (C5) | read-only allowlist with option grammars | one role table seeded from the draft + `rules.go` | IR keeps mvdan's tree for bash as the front-end's internal form: rewriting it buys nothing |
| PowerShell | parsed as bash | parsed as bash, then refused | subset + literal-name floor | **yes**: no Go parser; a full one is not worth its size now (maintainer decision 2) |
| Paths | `EvalSymlinks`, unbounded (C13) | `ComparablePath`, counted link walk, prefix cache | one resolver, link walk reused, no network | prefix cache dropped (not needed when only positions that matter are resolved) |
| Bounds | depth 32, wrapper depth 8 | step budget, size caps, 5 s clock | step budget + 1 s clock + `onFailure: block` | none |
| Overrides | first finding wins | all-or-nothing commit, one formatter | unchanged from the draft (extracted as its own step) | none: separate concern |

### Alternatives considered

1. **Keep patching.** Rejected: four rounds, each review found the same class; with allow-on-unknown every gap is a hole, and the class has no end. Under this ADR a missed case is a wrong *ask*, not a bypass.
2. **Allowlist only** (run only listed commands). Rejected: 364 distinct command names in the corpus and 22% of commands use one outside a 60-name table; it duplicates harness permission lists and blocks every repo's own scripts. The default entry (Decision 4) keeps unknown-but-literal commands cheap instead.
3. **Rely on each harness's permission system.** Rejected as the floor: rules differ per harness (a silo, against principle 1), most match command prefixes and share the same parsing problem, none protects ops-kit's own files, and some harnesses have none. It stays complementary.
4. **Sandbox the command instead of analysing it.** Rejected for now: no uniform cross-OS sandbox (Linux namespaces/Landlock, a deprecated macOS `sandbox-exec`, Windows AppContainer), and Tier A files belong to the same user. Worth revisiting later via a harness's input rewriting (Claude Code `updatedInput`) to run commands under an `opskit` wrapper; out of scope here.

---

## Decision 9 — Migration

**Deleted:** `ast.go` (all of it, incl. POSIX reparse and `looksPotentiallyHazardous`/`looksDangerousArgs`), the per-command heuristics in `rules.go` that the table replaces, rule IDs `unparsed-shell` and `indirect-shell-exec`, `paths.EvalExistingPrefix` on the policy path. **Kept:** `Evaluate`'s contract, the rule registry, the override mechanism, the Tier C rules re-expressed against the table.

**Required tests:** the draft's `testdata/benign_commands.txt` (349 lines) and `testdata/tamper_forms.txt` (223 lines), every reviewer string listed in Context, and every item in the draft's "Known, not changed here" (e.g. `echo ${a:-$(rm -rf /)}` must not allow; `git log --pretty -- <protected>` must allow), each with an expected allow/deny/ask. Corpus lines are made generic when taken: personal-looking paths in the draft's corpora become placeholders, so the `internal/denylist` gate holds.

| Step | Content | Exit test | Size (rough, incl. tests) |
|---|---|---|---|
| 1 | Hook honesty: `onFailure: "block"` on Claude Code's PreToolUse policy hook; `doctor` per harness and per tool (`hooks.floor.<harness>`: hooked or not, what a failed hook does, documented or measured, binary resolves), from one `HookFloor` table next to the adapters that also builds each projected matcher; lifecycle budget derived from the hook timeout; refusals spoken per harness (C16) | projection goldens per harness; `onFailure` only on the policy hook; a slow lifecycle hook is refused inside the timeout; doctor rows per harness incl. unhooked PowerShell and a missing binary | ~900 |
| 2 | Override half of the draft extracted as is (all-or-nothing commit, `OverrideInstruction`) | the draft's override tests | ~1,200 (already written) |
| 3 | Path resolver: spelling, Windows rules, reused counted link walk, no network, mount check, goroutine backstop | the draft's paths tests + network-link and `..`-after-link tests; reviewer's 21 s case < 100 ms | ~800 |
| 4 | Bash/zsh analyser: byte gate, front-end, refusing walk, command table, `not-understood`, `analysis-budget`; deletes `ast.go` | all required tests; corpus replay ask rate reported in the step; end-to-end p99 ≤ 150 ms | ~3,500 added / ~1,600 deleted |
| 5a | PowerShell front-end; the `Dialect` table with its two evidenced rows; Claude Code matcher gains `PowerShell`; `doctor` says how each tool's text is read | per-dialect tables; PowerShell corpus replay; Bash corpus replay unchanged | delivered |
| 5b | cmd front-end as a dialect of its own; `unknown` rows → ask | per-dialect tables | ~500 |

`ask` emission was planned for step 1 and moves to step 4: nothing would consume it before the analyser does. The `Dialect` table moved to step 5a, where its PowerShell rows have a consumer.

Five steps, about 7,000 lines including tests. **Order of work:** step 2 and step 3 start now, in parallel; step 1 no longer waits for a probe (maintainer decision 7); step 5a (PowerShell) was delivered before step 4, because an unhooked PowerShell tool was the largest gap in Decision 1 item 3 and the front-end feeds the existing rules through the `Dialect` seam without waiting for the new walk; step 4 follows, then step 5b. **The draft** stays unmerged until step 2 and step 4 have taken its override code and corpora, then it is closed with a pointer to this ADR.

---

## Maintainer Decisions (2026-12-15/16)

1. **Not understood:** ask where the harness can ask, otherwise deny with a one-time override for the exact text (Decision 2).
2. **PowerShell:** subset parser, plus the literal-name scan outside the subset, reported as `literal-only` (Decision 3).
3. **Claude Code hook:** `"onFailure": "block"`, with `doctor` checking the binary is on the hook's PATH (Decision 6, C15).
4. **Command-table entries:** through kit pull requests only; no profile or repo extension (Decision 4, 7).
5. **Budget:** 1 s hard from process entry; p99 150 ms end to end (Decision 6).
6. **Secret reads through an unknown value:** ask; if the step 4 replay shows more than 1%, downgrade and return to the maintainers.
7. **Gemini CLI and Antigravity (2026-12-16).** Antigravity CLI 1.5.32 was probed on macOS (C16): `PreToolUse`, `run_command`, command at `toolCall.args.CommandLine`, run as `zsh -c <text>`; hooks run through `sh` with the workspace's `.agents` folder as working directory; a deny blocks only as exit 0 with the decision JSON; exit 2, exit 1, invalid JSON, a timeout and a missing program all let the call continue. Its macOS row is therefore zsh (bash parser, zsh divergences refused) and `doctor` reports `timeout: fail-open`. Antigravity on Windows was probed later the same day (CLI 1.5.32; C16): its row is PowerShell 7, and the same fail-open results hold. Gemini CLI: the maintainers decided not to probe it for now, so it stays `unknown` (ask) and `timeout: fail-open`, documented only. step 1 no longer waits for the probe.
8. **zsh:** parse as bash and refuse the zsh divergences; `LangZsh` is not used (Decision 3).

---

## Amendment (2026-12-17): Step 4 Outcome

**Status of this amendment: Accepted by the maintainer, 2026-12-17.** It records what was measured and what was decided from it.

**Three designs were built and measured** against one corpus of about 60,000 bash commands from real agent sessions (replayed privately, then deleted; none of it is in this repository):

1. **The full refusing walk** of Decision 2 (not merged): about 3,000 new production lines. It asked on 4.8% of commands with every `cd` target taken to exist, and on 25.9% with real existence checks. A review found further ways for a value to become code that the walk did not yet refuse.
2. **A smaller walk** with the full command table and roles (not merged): 3,601 new production lines against a limit of 2,400, and asks on 11.2% of commands (17.8% with real directories) against a limit of 4%. Decision 7's estimate of 1–3% does not hold.
3. **Today's reading with small fixes** (this amendment's pull request): 243 added production lines in existing files. Replayed on the commit that carries this amendment against d7dadf4, on the corpus rebuilt on 2026-12-17 (56,666 distinct commands), it turns 4 allowed commands into denies and 127 false denies into allows (120 PowerShell texts started from bash, 7 long `&&` chains counted as nesting). Each new deny was checked: two set `core.hooksPath`, one reads the real trust ledgers through a wildcard, and one pipes a download through a later stage into an interpreter, which today's rule already refuses when the download is the first stage.

**Why the full reading was not adopted.** At the measured ask rate an agent would stop for a person about 37 times on a median active day, and 288 times on a busy one (90th percentile); people approve what they are asked to approve too often for that to be a safety gain. The walk is also several thousand lines of security code that must track how bash and zsh read text, which a small project cannot keep honest. The floor stays what SECURITY.md says it is: a check for plainly written mistakes and planted commands, not a sandbox.

**Fixes in step 4** (each with a test that fails without it):

- Every `pwsh` or `powershell` command started from bash is read by the PowerShell front-end with PowerShell's own command-line rules (`-Command`, `-EncodedCommand`, `powershell`'s positional text), not parsed as bash; a word of its text that cannot be read in advance makes it `indirect-shell-exec`, as for `bash -c`, because PowerShell joins every word into code. Text that bash refused only because it could not parse it is now read as the PowerShell tool reads it, so what that tool only name-scans (limit 6) is only name-scanned here too; this is accepted.
- The two sides of `&&`, `||` and `|` are the same level: a long chain is not nesting. Real nesting keeps the 32-level limit.
- A wildcard read in the data directory counts as reading the guard files. The guard-file name a wildcard matches no longer depends on map order. (A fix that let a wildcard after `cd` through where its directory has another name was built and removed: it needed two rounds of repair for spellings of the data directory and saved 15 false denies in 59,000 commands.)
- Setting git's `core.hooksPath` (`git config`, `git -c`, `GIT_CONFIG_KEY_*`) is refused (`git-no-verify`); the message tells a person to run it themselves, or to use `opskit git-gate install`.
- Settings that make git run a program (`core.pager`, `core.sshCommand`, `core.editor`, `sequence.editor`, `diff.external`, `pager.*`, and a `!` alias or credential helper), and the variables that make git, `less` or the shell run a program (`GIT_SSH_COMMAND`, `GIT_PAGER`, `EDITOR`, `PAGER`, `LESSOPEN`, `PROMPT_COMMAND` and similar), are judged as the command they hold. The program hands the value to a shell, so a value that cannot be read in advance is `indirect-shell-exec`; a variable kept with a literal default (`EDITOR="${EDITOR:-vi}"`) is read as that default.
- A download in a stage of a pipeline followed by a shell in a later stage is `pipe-to-shell`; before, only the first stage counted. A pipeline is read once, in time linear in its length; a stage in parentheses or braces is not looked into.
- zsh's `noglob`, `nocorrect`, `-` and `repeat` are read as wrappers of the command that follows.
- `${!name}`, where the variable it points through holds an index, has that index judged as the command bash runs.

**What today's reading does not see**, beyond SECURITY.md limits 1 to 9:

- A program variable, or a git setting given through the environment, set in one call and used by a later one, or set through `env`; zsh's array forms of `PATH`.
- Other git settings that make git run a program, such as a file-system monitor, a signing program, content filters, diff text converters and per-site credential helpers, and settings given with `--config-env` or exported earlier in the same text: they are not judged.
- Text a shell or PowerShell reads from a pipe when no download feeds it.
- Other places where bash evaluates a variable's value as arithmetic, and zsh's own subscript and modifier forms.
- A read whose place depends on an earlier `cd` in the same command, and an archive that packs the whole data directory.
- Code run by an interpreter, a container's mounted folders, and links (as SECURITY.md already says).

An owner who needs more than this should run the agent in a sandbox or a container with least-privilege credentials, as SECURITY.md advises.

**Step 4 ends with these fixes.** Decision 2's walk, Decision 7's ask budget and Decision 9's step 4 row are withdrawn, and with them the rule `not-understood`; `ast.go`, `unparsed-shell` and `indirect-shell-exec` stay; step 5b (cmd front-end) is unchanged.
