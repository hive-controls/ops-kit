# ops-kit (`opskit`)

**`ops-kit`** is a vendor-neutral, single-binary Go kernel (`opskit`) that delivers consistent rules, skills, MCP tooling, AST-enforced safety guardrails, cross-session memory, and push-wake coordination across coding harnesses and operating systems (**macOS, Linux, Windows**).

- **Zero Bash in runtime hot paths** (pure Go `1.26.12`, single static binary, pure-Go `modernc.org/sqlite`, `mvdan.cc/sh/v3/syntax` shell AST)
- **Zero committed git symlinks** and **zero plaintext secrets on disk** (`equip.yaml` stores secret references only)
- **Surgical, comment-preserving config patching** (JSON, JSONC via `hujson`, YAML `Node`, content-owned TOML) backed by SHA-256 compare-and-swap (CAS) + `0600` backups
- **Standalone offline-first**, with optional pairing to an always-on **Cockpit** HTTP/SSE server for cross-machine coordination

---

## Quickstart

**1. Get the binary.** The installers verify the SHA-256 of the archive against `checksums.txt` and need no Go toolchain.

- macOS / Linux ([`install.sh`](install.sh), installs to `~/.local/bin/opskit`):

  ```bash
  curl -fsSL https://raw.githubusercontent.com/hive-controls/ops-kit/main/install.sh | sh
  ```

- Windows PowerShell ([`install.ps1`](install.ps1), installs to `%LOCALAPPDATA%\ops-kit\bin\opskit.exe`):

  ```powershell
  irm https://raw.githubusercontent.com/hive-controls/ops-kit/main/install.ps1 | iex
  ```

**What you need first.** The installers need no Go toolchain and no Git. macOS and Linux need `curl` and `tar`; Windows needs PowerShell 5.1 or newer, which comes with Windows. Step 2 needs **Git** installed and on your `PATH`: `opskit enroll` asks `git` for the repository's name and `opskit git-gate install` sets a git hook.

**Keep the install folder on your `PATH`.** The installers never change your shell profile or the Windows registry, so `opskit` may be "not found" in a new terminal (on a new Mac account, `~/.local/bin` is not on `PATH` yet). Add the folder once, then open a new terminal. If you set `OPSKIT_INSTALL_DIR`, use that folder instead of the default.

- PowerShell (adds `%LOCALAPPDATA%\ops-kit\bin` to your user `PATH`):

  ```powershell
  [Environment]::SetEnvironmentVariable('Path', "$env:LOCALAPPDATA\ops-kit\bin;" + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')
  ```

- zsh (the macOS default shell):

  ```bash
  echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
  ```

- bash (use `~/.bash_profile` instead of `~/.bashrc` on macOS):

  ```bash
  echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
  ```

**The downloads are not signed.** The release files are not code-signed or notarized. The installers check the archive's SHA-256 against `checksums.txt` from the same release, which catches a damaged or incomplete download; it does not prove who published the file. Releases from v0.2.0 on also carry a build attestation, which you can check for any file you downloaded (needs the [GitHub CLI](https://cli.github.com/)):

```bash
gh attestation verify <file> --repo hive-controls/ops-kit
```

It proves that this repository's release workflow built the file; it does not make Windows or macOS trust the binary. If you download an archive with a browser instead, macOS or Windows may still warn that it comes from an unidentified publisher; the installers do not go through the browser. They check the SHA-256 only, not the attestation.

Set `OPSKIT_VERSION` to a release tag to install that version instead of the latest. Set `GITHUB_TOKEN` or `GH_TOKEN` (both installers also try `gh auth token` when the GitHub CLI is installed) if GitHub rate-limits anonymous requests from your network; the installers do not need a token otherwise. The archives are also on the [releases page](https://github.com/hive-controls/ops-kit/releases).

Or install from source, with Go `1.26.12` or newer:

```bash
go install github.com/hive-controls/ops-kit/cmd/opskit@latest   # into $(go env GOBIN), by default $(go env GOPATH)/bin
```

**2. Set up a repository.** Run these from the repository root. `opskit sync` writes to the configs of the harnesses installed on this machine; add `--dry-run` to `opskit sync` first to preview it.

```bash
opskit enroll --profile standard   # writes .opskit.yaml; run this first
opskit adopt --scope repo          # plan only: discover existing AI strata, broken hooks, linters & suggested packs
opskit adopt --apply --sync        # consolidate & reversibly quarantine approved items, then sync harness configs
opskit git-gate install            # arm the local git hooks
opskit doctor --board              # verify health
```

For a repository with nothing to adopt (or for non-interactive CI setup), replace the two `adopt` lines with `opskit sync`. Without `opskit enroll`, `opskit doctor` reports the repository as not enrolled.

**3. Check your changes** (contributors; see [CONTRIBUTING.md](CONTRIBUTING.md) for what this needs installed):

```bash
make check
```

---

## Remove opskit

There is no `opskit uninstall`. Do these steps in this order. The hooks that opskit adds to your harnesses and to your repositories run `opskit` by name, so if you delete the program first, Claude Code blocks every hooked tool call and `git commit` fails in a repository where you ran `opskit git-gate install`, until you remove those entries by hand.

1. **Turn the harness hooks off.** In `profile.yaml` (folder in the table below) set the following, then run `opskit sync`. It removes the hook entries opskit added to the harness configs, such as `~/.claude/settings.json`, and leaves your own hooks alone. `opskit doctor` (the `hooks.wiring` line) says if any are left; `opskit sync --force` removes an entry you edited by hand and keeps a backup.

   ```yaml
   hooks:
     enabled: false
   ```

2. **Take opskit's hooks out of each repository where you ran `opskit git-gate install`.** From the repository root, remove the three scripts `.githooks/pre-commit`, `.githooks/commit-msg` and `.githooks/pre-push` and run `git config --unset core.hooksPath`. If `opskit git-gate install` set one of your own hooks aside as `.githooks/<name>.legacy`, rename it back. Then `rmdir .githooks` deletes the folder if nothing is left in it (it refuses if there are still files). If you committed the scripts, commit their removal. You can also delete `.opskit.yaml` and the `.opskit/` folder, which holds `kit.lock`, the list of files opskit generated in that repository.
3. **Stop the background service,** if you ever ran `opskit daemon install`: `opskit daemon uninstall`. `opskit daemon status` shows whether one is installed.
4. **Delete the program, then the folders.**

| | macOS and Linux | Windows |
|---|---|---|
| Program | `~/.local/bin/opskit` (or the folder in `OPSKIT_INSTALL_DIR`) | `%LOCALAPPDATA%\ops-kit\bin\opskit.exe` |
| Settings (`profile.yaml`, `equip.yaml`) | `~/.config/ops-kit` (`$XDG_CONFIG_HOME/ops-kit` if set) | `%APPDATA%\ops-kit` |
| Data (memory, messages, daemon files, backups, the machine `kit.lock`) | `~/.local/share/ops-kit` (`$XDG_DATA_HOME/ops-kit` if set) | `%LOCALAPPDATA%\ops-kit` |
| One-time override tokens, if you ever made one | `~/.opskit` | `%USERPROFILE%\.opskit` |
| Background service | macOS: `~/Library/LaunchAgents/com.hive-controls.opskit-daemon.plist`; Linux: `~/.config/systemd/user/opskit-daemon.service` | Task Scheduler task `opskit-daemon` |

On Windows the program sits inside the data folder, so deleting `%LOCALAPPDATA%\ops-kit` removes the program too. Stop `opskit daemon` first (step 3): Windows will not delete a program that is running. If you set `OPSKIT_CONFIG_DIR` or `OPSKIT_DATA_DIR`, those folders replace the ones in the table.

`opskit sync` also wrote rules, skills and MCP entries into the configs of the harnesses on this machine. They are plain files; the data folder's `kit.lock` lists them. Delete the ones you do not want.

**Check that nothing is left.** In a new terminal:

- `opskit` is not found (`command -v opskit` on macOS and Linux, `Get-Command opskit` in PowerShell).
- No `opskit` entry is left in the harness configs, for example `grep opskit ~/.claude/settings.json` (PowerShell: `Select-String opskit $env:USERPROFILE\.claude\settings.json`) prints nothing.
- The service is gone: `launchctl list | grep opskit` (macOS), `systemctl --user list-unit-files | grep opskit` (Linux) or `schtasks /Query /TN opskit-daemon` (Windows, which answers that the task cannot be found).
- In a repository you took the hooks out of, `git config --get core.hooksPath` prints nothing.

---

## Supported Harnesses

| Harness | Rules & Skills | MCP Wiring | Native Hook Sync | Wake Delivery |
|---|---|---|---|---|
| **Claude Code** | `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`, `.claude/skills/`, `~/.claude/skills/` | `~/.claude.json`, `.mcp.json` | `~/.claude/settings.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`) | Daemon (`ExecDriver`) + local wait |
| **Gemini CLI** | `AGENTS.md`, `AGENTS.override.md` (`context.fileName`), `.gemini/skills/`, `~/.gemini/skills/` | `~/.gemini/settings.json`, `.gemini/settings.json` | `~/.gemini/settings.json` (`BeforeTool`, `AfterTool`, `SessionStart`) | Daemon + local wait |
| **Antigravity** | `AGENTS.md`, `.agents/rules/opskit.md`, `.agents/skills/`, `~/.agents/skills/` | `~/.gemini/config/mcp_config.json` | `<repo>/.agents/hooks.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`) | Daemon + local wait |
| **Codex CLI** | `AGENTS.md`, `AGENTS.override.md`, `.codex/skills/`, `~/.codex/skills/` | `~/.codex/config.toml`, `.codex/config.toml` | Diagnostic / experimental | Daemon (`ExecDriver`) + local wait |
| **OpenCode** | `AGENTS.md`, `AGENTS.override.md`, `.opencode/skills/`, `~/.config/opencode/skills/` | `~/.config/opencode/opencode.jsonc`, `opencode.jsonc` | Diagnostic / experimental | Daemon (`ExecDriver`) + local wait |
| **Hermes** | `AGENTS.md`, profile `SOUL.md`, skills | Profile `config.yaml` | Diagnostic / experimental | Direct CLI wake |
| **Kimi** | `AGENTS.md`, `AGENTS.override.md`, `.agents/skills/`, `~/.agents/skills/` | `~/.kimi-code/mcp.json`, `.kimi-code/mcp.json` | Diagnostic / experimental | Daemon (`ExecDriver`) + local wait |
| **Grok** | `AGENTS.md`, `AGENTS.override.md`, skills | `~/.grok/config.toml` | Diagnostic / experimental | Daemon (`ExecDriver`) + local wait |
| **T3 Code** | Detection & readiness | Delegates to active provider CLI | Diagnostic / readiness | Direct `t3 thread send` |

**What the policy floor is.** `opskit hook` catches agent mistakes and plain injected commands before the harness runs them. It is not a sandbox. A repository's own `.opskit.yaml` can ask to switch most of its rules off, which takes effect only once a person approves it in their own terminal (`opskit git-gate trust --policy`, which shows what each setting switches off). That terminal check, like the one on `opskit override`, stops an agent's plain shell call but not a program that opens a console or pseudo-terminal of its own. For shell commands the secret-file check covers only a fixed list of reader commands. [SECURITY.md](SECURITY.md) lists every limit.

**What a failed hook does.** `opskit doctor` states it per harness (`hooks.floor.<harness>`): which tools reach the `PreToolUse` hook and whether a hook that crashes, cannot start or times out blocks the call, lets it continue, or is not known (labelled documented or measured). Claude Code's projected `PreToolUse` hook carries `"onFailure": "block"`, so a failure blocks; its `PowerShell` tool is hooked too, and `doctor` says how its text is read (every rule on what opskit's PowerShell reader parses, only protected file and secret names for the rest; text too large to read within its work budget is refused). Gemini CLI and Antigravity have no fail-closed setting. The floor is reported `armed` for all three, never `live`: that word is kept for what was verified just now, and the failure outcomes are documented (Antigravity: measured on macOS and Windows), not measured here. Because the hook runs `opskit` by name, remove the hooks before removing the binary: set `hooks.enabled: false` in `profile.yaml` and run `opskit sync` (it removes the entries `kit.lock` records and leaves your own hooks alone; a hand-edited opskit entry is reported and kept unless you pass `--force`). With the binary gone first, Claude Code blocks every hooked tool call until the `opskit` entries are deleted from `~/.claude/settings.json` by hand. The full order is in [Remove opskit](#remove-opskit).

---

## CLI Overview

| Command | Purpose |
|---|---|
| `opskit adopt` | Discover, consolidate, and reversibly quarantine existing AI strata (`--json`, `--out-plan`, `--apply`, `--restore`) |
| `opskit enroll` | Initialize `<repo>/.opskit.yaml` (`solo`, `standard`, `team`) |
| `opskit profile` | Initialize or update machine-global `profile.yaml` (`set-mcp --env-ref KEY=REF`, `set-harness`) |
| `opskit cockpit` | Point this machine at a Cockpit server (`connect`), show the connection (`status`), or remove it (`disconnect`); writes only token references, see [Cockpit](#cockpit-optional) |
| `opskit equip` | Manage secret references (`env:`, `bws:`, `keychain:`, `credman:`, `file:`) and verify availability |
| `opskit exec-env` | Resolve secret refs strictly into child-process memory and exec a command |
| `opskit sync` | 3-way heal-vs-protect reconciliation across installed harnesses (`--dry-run`, `--check`, `--force`) |
| `opskit mcp` | Run multiplexed JSON-RPC 2.0 stdio MCP server (or `--proxy -- <cmd>` policy proxy) |
| `opskit bus` | Send or inspect Bus v2 coordination messages (`send`, `inbox [--cursor]`, `get`) |
| `opskit memory` | Search or read curated memory entries (`search`, `show`; `--fleet` adds or reads from the Cockpit) |
| `opskit room` | Rooms on a Cockpit: `list`, `read` and `requests` show them and move no read cursor; `room owner <action>` runs the owner's actions (create, send, pause, close, decide requests, …) for a person at their own terminal, with the admin token; each shows what it will do and asks the person to type `yes`. Agents use the `room_*` MCP tools |
| `opskit outbox` | Bus messages and memory entries going to the Cockpit: `list` shows the rows it refused for good (status and reason), `list --pending` the rows still waiting to be sent, `requeue <id>... \| --all` sends refused rows again |
| `opskit hook <harness> <event>` | Evaluate harness lifecycle events through the Go shell AST guardrail engine |
| `opskit override` | Mint a single-use, rule/action-bound human-TTY override token (`~/.opskit/override.<nonce>.json`; `--ttl` default 10m, maximum 1h; tokens minted by an older binary with more than an hour left are rejected and must be re-minted) |
| `opskit approvals` | Phone approval ([ADR-0008](docs/adr/0008-remote-approval-queue.md)), off until a person enrols a phone and lists rules, and offered only for Antigravity's `run_command` on Windows: `on` sets it up in one command (it asks which rules a phone may approve, by number or name, then enrols a phone) and `off` switches it off and keeps the phone, for a person at their own terminal; underneath, `trust` (`--off`) and `enroll`; also `status`, `list`, `show <id>`, `deny <id>`, `wait <id>`, `test`, `revoke`. [SECURITY.md](SECURITY.md#phone-approval-off-until-a-phone-is-enrolled-and-rules-are-listed) says what must be in place |
| `opskit git-gate` | Install and run `.githooks/{pre-commit,commit-msg,pre-push}` checks (staged blobs; pre-push also scans every new commit, ref and tag it publishes). `scan-commits --range A..B` and `scan-text` run the same scans for CI (`--json`). |
| `opskit context` | Emit a fast orientation bundle (`--delta` / `--full`, `--json`) |
| `opskit daemon` / `wait` | Manage background Cockpit SSE push-wake service (`run`, `install`, `uninstall`, `restart`, `status`) |
| `opskit docs` | Lint doc frontmatter & `[[wikilinks]]`, generate `llms.txt`, scaffold, or run catchup audits |
| `opskit fleet` | Manage private fleet overlay repositories (`init`, `status`, `join`, `update`, `trust`); `fleet nodes` lists the machines a Cockpit knows |
| `opskit local` | Scaffold a repo-local (`.opskit/local-*`) or `--fleet` rule/skill/agent and sync across harnesses |
| `opskit pack` | List or inspect available embedded, overlay, and local packs (`list`, `show`, `--json`) |
| `opskit upgrade` | Check for or apply checksum-verified self-upgrades from published releases (`--check`, `--dry-run`, `--pre`, `--version`, `--yes`, `--json`) |
| `opskit doctor` | Run budget, schema, denylist, canary, harness, hook, git-gate, docs, and drift checks (`--board`, `--ci`, `--json`) |

**The background service on Windows.** `opskit daemon install` adds a login task for the current user, named by its SID, so no administrator rights are needed. If Task Scheduler refuses the task, install exits non-zero and changes nothing; its copy in the data directory is replaced only after the task is registered. The task starts the daemon through the system console host in headless mode (`conhost.exe --headless`), so no window opens and there is nothing to close by accident. Stopping the task stops the daemon, and the log goes to `daemon.log` in the data directory. A task has no environment of its own, so it names the data and config folders it was installed with as `daemon run --data-dir DIR --config-dir DIR`, where macOS and Linux set `OPSKIT_DATA_DIR` and `OPSKIT_CONFIG_DIR`. A task that names no data folder serves the default one, and `opskit daemon status` says its data directory is unknown. A task installed by an older opskit starts `opskit.exe` directly: it opens a console window, and closing that window stops the daemon. `opskit doctor` and `opskit daemon status` say so; replace it with `opskit daemon install`, then `opskit daemon restart`. The same goes for a task file from opskit 0.1.0, whose logon trigger names no user: only an administrator could register it, so without one the registered task may be an older one.

### `--json` envelope

Every command that accepts `--json` prints one document ([`schema/cli-envelope.schema.json`](schema/cli-envelope.schema.json)):

```json
{"envelope":1,"kind":"sync.plan","ok":true,"data":{},"warnings":[],"error":null}
```

`kind` is `<verb>.<sub>` (the full list is the `jsonSurfaces` table in `cmd/opskit/envelope.go`). `data` is the command's own payload, unchanged; a payload's `version` / `schema_version` stays inside it (`adopt.plan` data is [`schema/adopt-plan.schema.json`](schema/adopt-plan.schema.json)). `ok` is true exactly when the exit code is 0. On failure `ok` is `false`, the exit code is non-zero, `error` is `{"code","message","hint"}`, and `data` holds the partial payload when the command printed one (for example a sync drift plan) and is `null` otherwise. `error.code` is the machine contract; `error.message` and `error.hint` are human text, may contain local paths, and must not be parsed. Consumers must check `envelope` and `kind` and fail on values they do not know.

Guarantee: once a registered `--json` surface is reached and `--json` is given as a flag before any positional argument, exactly one envelope is printed. These print usage or human output and no envelope: a group command with no or an unknown subcommand (exit 2), a malformed boolean such as `--json=maybe` (exit 2), `daemon run --json` without `--check`, and `--json` after a positional argument (the flag parser treats it as an ordinary argument, so the command runs in human mode). A `usage` failure before the command knows its mode reports the surface's default kind.

---

## Configuration Model

- **`<repo>/.opskit.yaml`** ([`schema/opskit.schema.json`](schema/opskit.schema.json)): Repository profile, optional `public_repo: true` (adds `.opskit/kit.lock` and generated rule/skill files to `.git/info/exclude`; `opskit sync` then refuses to write text from a private source, such as an overlay, a config-folder pack or an untracked `.opskit/local-*` file, into a repository file git would publish: one git tracks, one git does not report ignored (a `.gitignore` negation, for example), or one opskit cannot keep out of git (`projection: committed`, no `.git` yet, a link on the way, a submodule): plan row `refuse_private`, exit 1; every part of the file's path must be stored on disk under exactly the name git is asked about, checked again right before the write, and machine-scope files that lie inside the repository (found by the file system's identity, not by spelling, and a machine file that is a symbolic link as the file it leads to) are judged too, but only by a sync of that repository itself: [SECURITY.md](SECURITY.md#what-the-public-repository-guard-does-not-promise) lists what it does not promise; `opskit enroll --public-repo` also writes `projection: local`, so rules go to untracked local files), repo-scoped `packs` (`ui-verify`, `planning`, `async-dispatch`, `providers`, `decide`, `ci-light`, `ci-full`, `react`, `go`, `typescript`, `python`, `rust`, `swift`, `luau`, `tauri`, `electron`, `design-review`, `design-sprint`, `orchestration-advanced`), `policy`, `docs`, and repo `mcps` (projected across Claude, Codex, Gemini, OpenCode, and Kimi).
- **`<repo>/.opskit/local-rules/*.md`**, **`<repo>/.opskit/local-skills/*/SKILL.md`**, & **`<repo>/.opskit/local-agents/*.md`**: Optional single-repo markdown rule, skill, and subagent extensions synced solely within that repository.
- **`<config-dir>/profile.yaml`** ([`schema/profile.schema.json`](schema/profile.schema.json)): Enabled harnesses, user MCP catalog, optional `overlays` (`opskit fleet init`), global `packs`, `external_skills`, `disabled_core_rules`, `disabled_core_skills`, `preserve_paths`, `hooks`, `daemon`, and `cockpit` fleet URLs/secret refs.
- **`<overlay>/providers.yaml`** / **`<config-dir>/providers.yaml`** ([`schema/providers.schema.json`](schema/providers.schema.json)): Optional provider/model catalog powering capability-gated `ops_providers`, `ops_assign`, and `ops_decide` MCP tools using secret refs only.
- **`<config-dir>/fleet-index.yaml`** / **`<data-dir>/fleet-index.json`**: Optional operator-defined and daemon-cached Fleet Index inventory surfaced concisely via `opskit context` and hydrated via `ops_fleet(detail=true)`.
- **`<config-dir>/equip.yaml`** ([`schema/equip.schema.json`](schema/equip.schema.json)): Secret references (`bws:`, `keychain:`, `credman:`, `env:`, `file:`) — plaintext secrets are rejected by schema.

Paths follow platform conventions via `os.UserHomeDir()`: `~/.config/ops-kit` and `~/.local/share/ops-kit` on macOS/Linux (`XDG_CONFIG_HOME` / `XDG_DATA_HOME`), and `%APPDATA%\ops-kit` / `%LOCALAPPDATA%\ops-kit` on Windows.

---

## Credential Hosting Tiers (`equip.yaml`)

`opskit` never writes plaintext secrets into harness configs, LaunchAgent plists, systemd units, or `equip.yaml`. Choose the secret-reference backend that fits your machine topology:

| Tier | Scheme | Recommended For | Notes |
|---|---|---|---|
| **Fleet / Multi-Machine** | `bws:<uuid>` | Multiple machines & teams | Single source of truth in Bitwarden Secrets Manager with central rotation. Requires `bws` CLI + `BWS_ACCESS_TOKEN`. |
| **Single Machine (Zero Extra CLI)** | `keychain:<service>[/<account>]` (macOS) / `credman:<target>` (Windows) | Solo desktop setups | Encrypted by the OS login vault; works offline and inside background daemons and GUI-launched MCP hosts. |
| **Headless Linux / WSL2** | `file:<path>#<KEY>` | Servers & WSL2 without an unlocked desktop keyring | Enforces `0600` owner-only permissions and rejects symlinks. |
| **CI / Containers** | `env.<VAR>` | Ephemeral runners & interactive shells | Simple, zero vault setup; shell exports do **not** propagate into macOS LaunchAgents or GUI-launched MCP hosts. |

### Using Bitwarden (`bws:<uuid>`) with Background Daemons & GUI Harnesses

Because macOS LaunchAgents, Linux `systemd --user`, Windows Task Scheduler, and GUI-launched MCP hosts do not inherit interactive shell exports (`~/.zshrc`), store **only** your `BWS_ACCESS_TOKEN` in your OS vault (or a `0600` file on headless Linux) and point `equip.yaml` at it:

```bash
# macOS: store BWS_ACCESS_TOKEN in login Keychain (ACL grants /usr/bin/security non-interactive reads)
security add-generic-password -a "$USER" -s "opskit-bws-access-token" -T /usr/bin/security -U -w

# Wire the bootstrap ref + Bitwarden secret UUIDs in equip.yaml
opskit equip secret BWS_ACCESS_TOKEN "keychain:opskit-bws-access-token/$USER"
opskit equip secret OPSKIT_COCKPIT_READ_TOKEN "bws:<read-uuid>"
opskit equip secret OPSKIT_COCKPIT_INGEST_TOKEN "bws:<ingest-uuid>"
opskit equip check
```

`opskit` resolves `BWS_ACCESS_TOKEN` strictly into the `bws` child process's memory (allowing only `keychain:`, `credman:`, or `file:` bootstrap refs to prevent recursion) and automatically probes `~/.local/bin/bws`, `/opt/homebrew/bin/bws`, and `/usr/local/bin/bws` when GUI hosts run with a minimal `PATH`.

---

## Cockpit (optional)

A Cockpit server gives a fleet one bus, shared memory search and a machine board; without it everything stays local. The Cockpit server lives in a separate repository, [`ops-cockpit`](https://github.com/hive-controls/ops-cockpit); this repository holds the client, the wire contract (`cockpitapi/`), the conformance suite, and `webauthn/`, the standard-library passkey parsing and signature check that the approval verifier uses. A workstation needs the server's address, its own machine id on the server, and **this machine's own** token, issued for that id. The read token is optional: without one, `opskit` reads with the machine token, but only when reads and writes go to the same address (scheme, host and port), as they do after `opskit cockpit connect`. No admin token on a workstation.

`opskit cockpit connect` writes these into `profile.yaml`. It takes a *reference* to each token (`env.NAME`, `file:PATH#KEY`, `keychain:NAME`, `credman:NAME` or `bws:ID`), never the token itself, and refuses a value that is not one:

```bash
opskit cockpit connect --url https://cockpit.example --machine-id workstation \
  --machine-token-ref "bws:<this-machine-token-uuid>" --read-token-ref "bws:<read-uuid>"
opskit daemon restart   # the daemon reads profile.yaml and equip.yaml once, at start
```

Before it writes, it checks that the references resolve, that the server answers with a contract this `opskit` supports, and that the machine token is bound to that machine id: the server accepts it for that id and refuses it for another. A token issued for another id (`403`), an admin token, and a token issued without a machine id are all refused, and the command says which. The check sends a document the contract says a server must refuse, so nothing is stored; if a server stores it anyway, the command says so. `--dry-run` shows the change and writes nothing; `--no-check` writes without contacting the server, for setting up offline. Plain `http` is accepted only for a loopback address unless you add `--allow-http`. It keeps every comment and every other key in `profile.yaml`, writes through the same compare-and-swap write and backup as the other `profile` commands, and changes nothing when run again with the same values. `opskit cockpit status` says where this machine points, which token reference is in force and from where, which token reads use, and how far the connection works (the same checks as `opskit doctor`). It always exits 0: `opskit doctor --ci` is the gate. `opskit cockpit disconnect` removes the keys again.

It writes `cockpit_url` (one origin; the wake stream URL is derived from it), `cockpit.machine_id`, `cockpit.ingest_token_ref` and, when given, `cockpit.read_token_ref`; it removes `cockpit.api_url`, `cockpit.ingest_url` and `cockpit.stream_url`, which would override `cockpit_url`. The token references can live in `equip.yaml` instead (`opskit equip secret OPSKIT_COCKPIT_INGEST_TOKEN <ref>`); a reference in `profile.yaml` takes precedence.

A changed `cockpit` setting, label or token reference only takes effect after `opskit daemon restart`.

Check it with `opskit doctor`: `daemon.service` (live only with a daemon running for *this* data directory), `cockpit.handshake` (live only when verified now), `cockpit.node_push`, `cockpit.stream` and `cockpit.delivery`. `opskit outbox list` shows rows the Cockpit refused and `opskit outbox list --pending` rows still waiting to be sent. Memory writes and bus claim/complete are MCP tools today (`write_memory`, `bus_manage`); there is no CLI verb for them yet.

The design, route contract and capability rules are in [ADR-0007](docs/adr/0007-cockpit-v2-control-plane.md).

Rooms let agent sessions work together with the owner. How to run one (you lead, an agent leads, or you start every session) is in [Rooms: three ways of working](docs/guides/rooms-ways-of-working.md).

---

## Documentation

- [Architectural Vision & Code-Review Charter](docs/north-star/review-charter.md)
- [Architecture & Invariants](docs/north-star/architecture.md)
- [Private Fleet Overlay Guide](docs/guides/private-overlay.md)
- [Rooms: three ways of working](docs/guides/rooms-ways-of-working.md)
- [Public Roadmap](docs/north-star/roadmap.md)
- Architectural Decision Records:
  - [ADR-0001: v1 Foundation Decisions](docs/adr/0001-v1-foundation-decisions.md)
  - [ADR-0002: Phase 2 Data Plane, MCP & Cockpit Decisions](docs/adr/0002-phase2-data-mcp-cockpit-decisions.md)
  - [ADR-0003: Phase 3 Shell AST Hooks, Git-Gate & MCP Proxy](docs/adr/0003-phase3-ast-hooks-gitgate-proxy-migrate.md)
  - [ADR-0004: Generic Adoption & Consolidation Infrastructure, Git-Gate Chaining & Daemon Secret Bootstrap](docs/adr/0004-generic-adoption-and-hook-ergonomics.md)
  - [ADR-0005: Product Distribution, High-Trust Self-Updater, Fleet Overlay Lifecycle, Multi-Repo Projection & Unified One-Offs](docs/adr/0005-distribution-updater-fleet-lifecycle.md)
  - [ADR-0006: Agents as Pack Content & Universal Subagent Projection](docs/adr/0006-agents-as-pack-content.md)
  - [ADR-0007: Cockpit V2 Control Plane](docs/adr/0007-cockpit-v2-control-plane.md) (Accepted)
  - [ADR-0008: Remote Approval Queue](docs/adr/0008-remote-approval-queue.md) (Proposed)
  - [ADR-0009: Policy Floor Shell Analysis](docs/adr/0009-policy-floor-shell-analysis.md) (Accepted; delivered in steps, not complete)
