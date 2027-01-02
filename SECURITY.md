# Security Policy

## Reporting a vulnerability

Report privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability** (GitHub private vulnerability reporting). Please do not open a public issue or pull request for a vulnerability, and do not post exploit details publicly before a fix is released.

Include the `opskit` version (`opskit --version`), your operating system and harness, what you did, what you expected, and what happened. This is a small project: reports are handled on a best-effort basis, and we will tell you what we decide.

## Supported versions

`opskit` is pre-1.0. Only the latest release receives security fixes. Upgrade with `opskit upgrade` before reporting.

## Checking a download

The release files are not code-signed or notarized. Two checks are open to you:

- `checksums.txt` lists the SHA-256 of every archive. It catches a damaged or incomplete download. It comes from the same release as the archive, so it does not prove who built the file.
- Releases from v0.2.0 on carry a build attestation signed through GitHub. `gh attestation verify <file> --repo hive-controls/ops-kit` proves that this repository's release workflow produced the file. It does not make Windows or macOS trust the binary, and it says nothing about whether the code is free of flaws.

The installers and `opskit upgrade` check the SHA-256 only; they do not check the attestation.

## What the policy floor is for

`opskit hook <harness> <event>` checks the shell commands and file paths an AI coding agent is about to use, before the harness runs them. This is the "policy floor". It exists to catch:

- **agent mistakes**, such as a command that deletes more than intended, force-pushes, or reads a secrets file; and
- **injected text**, such as a harmful command planted in a README, an issue or tool output that an agent then follows.

It protects three kinds of target. The threat model is in [ADR-0009](docs/adr/0009-policy-floor-shell-analysis.md), Decision 1.

- **The guard's own files and the commands that grant approvals** (rule `override-tamper`): its override tokens, its trust ledgers, the phone-approval files and the local daemon's token (limit 9). An agent tool call that runs `opskit override`, `opskit hook trust`, `opskit git-gate trust`, `opskit fleet trust`, `opskit approvals on`, `opskit approvals off`, `opskit approvals trust`, `opskit approvals enroll`, `opskit approvals revoke` or `opskit room owner` is refused, when it runs one directly or through one of the wrappers the floor sees through. Asking for their `--help`, and text that only mentions them (`echo`, `grep`, a commit message), are allowed. This rule is permanent: no override and no repository setting releases it. The wrappers it sees through are listed in [commands only a person can run](#details-commands-only-a-person-can-run).
- **Secret files** such as `.env` files, private keys, cloud credential files and `settings.local.json` (rule `secret-file-access`). This rule is permanent too. For shell commands it covers only a fixed list of reader commands (limit 8).
- **Destructive operations**, each with its own rule: a recursive delete of a [protected delete target](#details-protected-delete-targets) such as a root, the home directory, a system folder, the repository itself or its `.git` folder (`rm -rf src` is allowed), formatting a disk or writing to a raw device, force pushes, deleting a protected branch, a direct push to a protected branch, skipping git hooks, destructive working-tree commands such as `git reset --hard`, a download piped into a shell or interpreter, and shell text the analyser cannot parse or that starts another shell. A single-use override releases each of these. A repository's own config can ask to switch most of them off; that takes effect only once a human has approved it at a terminal on this machine (limit 7).

An override is single use and is bound to one rule and one action. It is minted by `opskit override`. That command, `opskit hook trust`, `opskit git-gate trust`, `opskit fleet trust`, `opskit approvals on`, `opskit approvals off`, `opskit approvals trust`, `opskit approvals enroll` and `opskit room owner` run only for a person at a terminal. They check that standard input is a terminal, that no known agent program is a parent process, and that the person types `yes`. [Details and what these checks do not cover](#details-commands-only-a-person-can-run).

`opskit git-gate` is a separate check at `git commit` and `git push` time. It looks at the staged content of a commit and, for a public repository or when you configure a private word list, at everything a push would publish.

## What the policy floor does not promise

The floor is **not a sandbox**. It does not stop a determined human, and it does not stop an agent that is built or prompted to evade it: such an agent can. Treat it as one layer next to your harness's own permission prompts, least-privilege credentials and code review. Its limits:

1. **Other programs and scripts.** A script written to a file in one step and run in the next, and code passed to another language's interpreter, are not analysed beyond a name scan.
2. **Tools that run repository-defined code**, such as `make`, `npm run`, `go test`, `go generate` and git hooks.
3. **Calls that never reach the hook.** Tools the harness does not send to the hook (`opskit doctor` lists, per harness, which tools reach it), harnesses without hook support (the README marks several as diagnostic or experimental), and hooks you or a profile have turned off.
4. **Failure of the hook itself.** What happens when a hook times out or crashes depends on the harness, and in some of them the tool call proceeds. `opskit doctor` reports hook state; do not read a green check as a guarantee.
5. **Anything outside an agent tool call**, and anything that already runs with your own operating-system rights, including your shell start-up files.
6. **Shell constructs not analysed.** The current analyser allows some shell text it cannot parse or does not recognise, unless a keyword check fires. ADR-0009 planned a walk that asks or denies on anything it does not understand; built and measured, it would ask too often, so it was dropped and today's reading stays, with small fixes. So a plainly written harmful command is the case the floor is built for, and a cleverly written one may pass. PowerShell is read by opskit's own reader: what it does not read is only checked for protected names. The floor reads only the text, never the repository's state, so a push whose destination is not in the text (`git push`, `git push origin`, `git push origin HEAD` while a protected branch is checked out) is not refused as a direct push to a protected branch. [Details](#details-powershell-limit-6).
7. **A repository can ask to switch most rules off, and an agent can write that request.** The repository's own `.opskit.yaml` can switch off most destructive-command rules, allow direct pushes to a protected branch and turn git-gate off. Each takes effect only after a person approves exactly that setting at a terminal; until then it is ignored. A person who approves without reading the file approves whatever an agent wrote into it. [Details](#details-repository-settings-limit-7).
8. **Secret reads through the shell are caught for a fixed list of commands.** `cat .env` and `Get-Content .env` are denied, but `sort .env` or `cut -d= -f1 .env` is allowed, because those commands are not on the list. A secret kept under an ordinary name is not seen. [Details](#details-secret-reads-limit-8).
9. **The guard's files are protected for a fixed list of writer commands.** A command that is not on the list, and any program that writes files itself, can still change the override tokens, the trust ledgers, the phone-approval files and the daemon token. [Details](#details-the-guards-files-limit-9).

If you find a command that gets past the floor, please report it privately as above.

## What the public-repository guard does not promise

In a repository whose `.opskit.yaml` sets `public_repo: true`, `opskit sync` refuses to write text from a private source, such as an overlay, a pack in the config folder or an untracked local file, into a file git would publish. It writes opskit's block in `.git/info/exclude` first, then writes such a file only when git reports it ignored. Every part of the file's path must be stored on disk under exactly the name git is asked about, checked against the folder's listing right before the write: a folder that differs only in letter case, a short name, a name the system stores in another form, or a folder this same sync made for another skill under a name the system treats as the same is refused, and a part that does not exist yet is made empty and checked before any text is written. opskit's temporary files beside such a file must be ignored too: the block lists them, and git is asked about them in the same check. Machine-scope files that lie inside the repository are judged too, and need the person's own ignore rule; whether a home folder lies inside is decided by the file system's identity, so a link, a short name or another letter case on either side does not hide it. A machine file that is itself a symbolic link is judged as the file the link leads to, the one opskit's writer writes, so a sync of the repository a dotfile is linked into refuses to write private text through that link; every other sync writes through it (limit 1). When opskit's data folder lies inside the repository, its kit.lock and its backups folder (as the folder itself) are judged the same way. A refusal names every cause git's one check found. A row refused before that check (a file git tracks, a link on the way, a name clash) is not asked about its kit.lock, backups folder or temporary files, so a cause there can first show once the first cause is fixed. When an earlier sync already wrote the refused file, the refusal says that the file is still there, and its fix starts with deleting it (or, for a shared config file, removing opskit's entries from it). What the guard does not promise:

1. **Only a sync of the public repository judges machine files.** `opskit sync --machine-only`, the machine pass of `opskit sync --all`, a sync in any other repository, or one with no repository in play writes machine files unjudged, even when the home folder is a public repository. Keep that repository's machine folders ignored by your own rule. The same holds for a machine file that is a symbolic link into a public repository (dotfiles kept with a link manager, for example): only a sync of that repository refuses to write through it. While the profile or the overlay holds private entries, replace such a link with a plain file.
2. **Plan and sync can differ about what does not exist yet.** Plan, `--dry-run` and doctor cannot know how the file system will store a folder or file that is not there yet, so they show it as written; `sync` then refuses it when the system stores the name otherwise. Likewise, before the backups folder exists, plan counts a rule for the files in it as enough, and `sync` does not. The difference is always in the safe direction.
3. **A negation before opskit's block can refuse in plan only.** On the first sync, before opskit's block is on disk, a negation in `.git/info/exclude` makes plan, `--dry-run` and doctor refuse a file that `sync` then writes, because `sync` writes the block after it and git goes by the last line that matches. A negation of opskit's temporary-file names in the global git ignore file does the same, since the block, once on disk, outranks that file. This is a false refusal in the safe direction, and it happens once.
4. **Ignore the whole data folder.** When opskit's data folder lies inside the public repository, ignore the whole folder: the guard checks only its kit.lock and backups folder, and only while it writes a private file, not the other files there (such as the list of enrolled repositories) or a backup made when opskit removes or replaces a file with no private file pending. A backups folder that is itself a junction into the repository (Windows) is not judged at all: keep it a plain folder.
5. **What the guard does not see.** Git on Windows walks into a junction, so a junction elsewhere in the repository that leads to the home folder publishes machine files the guard does not judge; a home folder on a drive letter mapped to a folder below the repository's top is not recognized either. opskit's temporary files beside its kit.lock files are kept out only by the block, or by the person's rule when opskit writes no block. A process that renames or creates a folder on the way to a target between the guard's check and the write is not covered.
6. **A file an earlier sync wrote can stop being ignored.** A private file that an earlier sync wrote stays on disk until opskit prunes it or you delete it, and only its line in opskit's block in `.git/info/exclude` keeps it out of git. Each sync rebuilds that block from what it writes, and every worktree of the repository shares it. So when another worktree of the same repository syncs, the block can lose the line of a file in this one; and when `projection: committed` is set later (in `.opskit.yaml` or in the overlay), the block is removed, so that file and `.opskit/kit.lock`, which lists the names of the files opskit wrote, are no longer ignored. A file a sync keeps instead of pruning it (one you edited, for example) keeps its line. In such a repository, look at `git status` before you stage anything, and delete those files or keep `projection: local`. A check after every sync that every private file still on disk is ignored is planned.

## Details of the policy floor's limits 6 to 9 and of the human-approval checks

Each part below says what is protected, how the check decides, and what is not covered.
### Details: commands only a person can run

**What is protected.** Four commands grant what the floor withholds: `opskit override`, `opskit hook trust`, `opskit git-gate trust` (including `--policy`) and `opskit fleet trust`. An override they mint is single use and bound to one rule and one action. A fifth, `opskit room owner`, acts as the owner of a Cockpit's rooms with the admin token, in every one of its actions; it is one of the human-only commands and has the same checks. A sixth, `opskit approvals trust`, switches [phone approval](#phone-approval-off-until-a-phone-is-enrolled-and-rules-are-listed) on and lists the rules a phone may approve, or with `--off` switches it off; it has the same checks too. A seventh, `opskit approvals enroll`, pins a passkey; it has the first two checks and, in place of `yes` alone, the person types the code the enrolment page shows and then `yes` to the key's fingerprint. `opskit approvals on` runs the sixth and then the seventh in one command, each with all of its checks and its own typed confirmation; `opskit approvals off` is `opskit approvals trust --off`.

**How it decides.** An agent tool call (rule `override-tamper`, permanent):

- may not run these commands directly or through `env`, `sudo`, `sh -c`, `cmd /c`, PowerShell `-Command` or `-EncodedCommand`, `Invoke-Expression`, `go run`, or a launcher: `start`, `Start-Process`, `runas`, `wt`, `conhost`, `winpty`, `mintty` or `script`;
- is allowed to ask for their `--help`, and to contain text that only mentions them (`echo`, `grep`, a commit message).

The commands themselves run only for a person. All three checks must pass:

1. **Terminal.** Standard input must be a terminal: a console, a terminal device, or a Git Bash terminal. The null device, a file or a pipe is not one.
2. **No agent parent.** No known agent program, or one of its helper processes, may be among the parent processes. The Windows sandbox service that Codex runs commands through is one such helper. A terminal built into an agent app (T3 Code's, for example) is refused. Run these commands from a terminal that no agent app started, such as Windows Terminal, Terminal.app or a Linux terminal emulator. If the parent processes cannot be checked, the command is refused.
3. **Typed `yes`.** After showing what it grants or will do, the command asks the person to type `yes`. Anything else, an empty line or the end of input grants nothing. No flag or environment variable skips the question.

The third check is what stops a program that opens a console of its own, such as a hidden `Start-Process` window or a process whose agent parent has exited. That console passes the first two checks, but nobody is there to type. This is also what stops such a program from running an `opskit room owner` action: every action shows what it will do and asks for `yes`.

**Not covered.**

- A program the hook never sees (limits 1 and 3) that creates a pseudo-terminal, or attaches to a console, and also types `yes` into it.
- An agent that runs as a general runtime such as `node`. Agents are recognised by the name of their program only.

### Details: repository settings (limit 7)

**What is protected.** Part of the floor can be switched off by the `.opskit.yaml` of a repository. The hook reads the one in the nearest enclosing directory that has one (or a `.git`). git-gate reads the one at the repository root. Three settings switch part of the floor off:

| Setting | What it switches off |
| --- | --- |
| `policy.disabled_rules` | The rules it lists. It can list `destructive-fs`, `git-destructive-worktree`, `git-force-push`, `git-no-verify`, `git-protected-push`, `indirect-shell-exec`, `pipe-to-shell` and `unparsed-shell`. |
| `allow_direct_main: true` | The hook and git-gate allow direct pushes to a protected branch. |
| `git_gate: false` | git-gate skips its commit, commit-message and protected-branch checks. A configured private word list is still checked when you push. |

**How it decides.**

- A person approves a setting by running `opskit git-gate trust --policy` in their own terminal on this machine. The command has the same terminal and parent-process checks as `opskit override`, with the same limits (see [commands only a person can run](#details-commands-only-a-person-can-run)).
- It prints each setting with one sentence on what it switches off and the repository it applies to. It records them only if the person types `yes`.
- Until then the setting is ignored and the rule applies. A block that the setting would have released says so and prints that command. `opskit doctor` lists which settings are approved and which are not.
- An approval lists the settings it covers. A setting added later needs a new approval. Removing one needs none.
- The approval is pinned to the repository: its common git directory, so the repository's git worktrees share it, as approved `pre_commit_commands` do. A clone at another path has none.
- A `.opskit.yaml` in a subdirectory applies to commands run there. It can only use a setting that the repository root's `.opskit.yaml` also asks for and that is approved.
- If the approval ledger cannot be read or parsed, nothing is approved. A block says so, and says the file must be fixed or removed first. Approving again fails while the file cannot be read, and removing it also removes the approved hook commands it holds.

Settings that need no approval:

- Settings that only tighten the floor: `protected_branches` (which always keeps `main` and `master`), `extra_secret_paths`, `block_commit_on_protected` and `git_gate: true`.
- `rtk-compaction` in `disabled_rules`. It is a command rewrite, not a block.
- `denylist_ignore` and `allow_ai_attribution`. They relax git-gate's checks for personal data and AI trailers, never its credential checks.

Rules a repository cannot switch off: `secret-file-access`, `override-tamper` and `analysis-budget` not at all, and `git-gate-pre-commit` and `git-gate-pre-push` only by a human override.

**Keeping an agent from redirecting the ledger.** git-gate finds the approval ledger through `OPSKIT_DATA_DIR`, `LOCALAPPDATA`, `XDG_DATA_HOME`, `HOME` or `USERPROFILE`, and its config through `OPSKIT_CONFIG_DIR`, `APPDATA` or `XDG_CONFIG_HOME`. So the hook treats an agent's `git commit`, `push`, `merge`, `am`, `rebase`, `cherry-pick` or `revert` with one of these set on the same command (`VAR=... git ...` or `env VAR=... git ...`) as skipping git hooks (rule `git-no-verify`). On `opskit` and other commands these variables stay allowed, because sandboxed development depends on them.

**Not covered.**

- A variable set by an earlier `export` and inherited by a later `git` command is not seen.
- An approval is bound to the repository's path. A different repository later placed at the same path inherits it.
- A `.git` file planted to point at an approved repository is taken at its word.
- A setting that is removed and later comes back is in effect again without asking, until the person runs the command again. The command records only what the file asks for at that time.
- A human who approves without reading the file approves whatever an agent wrote into it. Read the `.opskit.yaml` of a repository you did not write before you approve it.
- `unparsed-shell` and `indirect-shell-exec` can be switched off this way. ADR-0009 planned rules to replace them that could not be; that plan was dropped, and the two rules stay.

### Details: secret reads (limit 8)

**What is protected.** Secret files: `.env` files, private keys, cloud credential files and `settings.local.json` (rule `secret-file-access`, permanent). A file counts as secret by its name, by `extra_secret_paths`, and by following links to it. A dot-env file whose last name part is `example`, `sample`, `template`, `dist`, `tmpl` or `tpl` is a template, not a secret: `.env.example`, `.env.local.example` and `.env.dist` can be read; `.env.local` and `.env.example.local` cannot.

**How it decides.**

- **Shell commands.** The rule checks the arguments of readers such as `cat`, `head`, `tail`, `grep`, `sed`, `awk`, `jq`, `base64`, `xxd`, `cp`, `curl`, `tar` and the interpreters `python`, `python3`, `node`, `ruby`, `perl` and `php`. For every command, it also checks any `<` redirection from a secret file, and an argument that names a file as `@file`, `name=@file` or `file://...`. `cat .env` is denied.
- **PowerShell.** The same readers, plus `Get-Content`, `Select-String`, `Copy-Item`, `Move-Item`, `Rename-Item`, `Remove-Item`, the `*-Content` commands, `Out-File`, `Tee-Object`, `Format-Hex`, `Import-Csv`, `Compress-Archive`, `Invoke-WebRequest` and `Invoke-RestMethod`. A file that `Get-ChildItem` or `Get-Item` lists counts when it is piped to `Get-Content`, `Select-String`, `Format-Hex` or `Import-Csv`, and so does their `-Filter` or `-Include` name; piped to any other command it does not count yet ([PowerShell](#details-powershell-limit-6)). In text opskit does not read, a secret file named literally is denied; links are not followed there ([PowerShell](#details-powershell-limit-6)).
- **Harness tools.** A tool that is given a file path (a read or write tool) is checked for every path.

**Not covered.**

- Any command that is not on the list. These are allowed: `sort .env`, `nl .env`, `dd if=.env`, `cut -d= -f1 .env` and `diff .env /dev/null`.
- A secret kept under an ordinary name.

### Details: PowerShell (limit 6)

**What is read.** Claude Code's PowerShell tool, and Antigravity's `run_command` on Windows, are read as PowerShell. So is what `pwsh` or `powershell` runs when a bash command starts it (`-Command`, `-EncodedCommand`, `powershell`'s positional text); there a word whose value bash cannot know in advance refuses the call (`indirect-shell-exec`). opskit reads the text itself; it never starts PowerShell to do so. It reads:

- statements and pipelines: `;`, `&&`, `||`, `&` (a background job), a pipeline continued on the next line, comments, quoting, backtick escapes (a command name with a backtick is judged both as Windows PowerShell 5.1 reads it and as PowerShell 7 does: ``R`emove-Item`` runs on 5.1, where `` `e `` and `` `u `` are plain letters), here-strings, the `&` and `.` call operators, aliases, parameter prefixes, `-Name:value`, `--%` and redirections;
- the conditions and blocks of `if`, `foreach` (and the pipeline it loops over), `while`, `do`, `switch`, `try`, `trap`, `data`, `function`, `class` and the other keyword statements, also after a loop label (`:outer`); the pipeline after `return`, `throw` and `exit`, and the label of `break` and `continue` with what follows it; and every `$(...)`, `(...)`, `@(...)`, script block, index and hashtable value;
- the right side of every assignment: to a variable, a member (`$x.y = ...`), an index, a typed variable, several variables (`$a, $b = ...`) or a chain (`$x = $y = ...`);
- variables set earlier in the same text, `$env:` variables set anywhere in it, and `$HOME`, `$PWD` (also `$PWD.Path` and `(Get-Location)`), `$env:USERPROFILE`, `$env:SystemRoot`, `$env:windir` and `$env:SystemDrive`; a `\\?\` path is the path it names;
- text that a command runs: `Invoke-Expression` (also a string piped to it), `pwsh -Command`, `-CommandWithArgs`, `-EncodedCommand`, `cmd /c` (with `call` and parentheses), `bash -c` and `Start-Process`. A part of that text whose value is not known stays unknown, and the rest of the text is still judged;
- what `Get-ChildItem` or `Get-Item` lists, when it is piped to `Remove-Item` or to a reader, or handed to `Remove-Item $_` (or `$_.FullName`, `$PSItem`) in a `ForEach-Object` block. Deleting what `Get-ChildItem C:\Windows` lists is judged as a recursive delete of `C:\Windows\*`.

Each command it reads meets the same rules as a bash command. A download kept in a variable and then run is a download piped into a shell (`pipe-to-shell`): `$c = irm ...; iex $c`, `iex $r.Content`, `bash -c $c`, `cmd /c $c`, `pwsh -c $c` and a script block made from it. Text nested deeper than 32 levels is refused (`indirect-shell-exec`), as bash text is.

**What is only name-scanned.** Expressions, method calls, a command whose name is a variable, and the words of a keyword statement (a function's name, `switch` options). There only literal names count: a secret file name is denied (`secret-file-access`), and so is a guard file name, an override token path or the data directory (`override-tamper`). A path computed from literal parts, such as `Get-Content (Join-Path $root '.env')`, is checked the same way. `opskit doctor` reports this as `literal-only`.

**Work limit.** Reading one call has a fixed work budget, shared by all the text the call runs: about one second of work, priced by measured cost. Text past it is refused (`analysis-budget`, permanent, no override), never allowed. An ordinary 2,000-line script uses about 7% of it; a 350 KB base64 value, a 150 KB here-string or a 100 KB JSON argument less than 4%. The name scan compares names only and looks nothing up on disk. Braces are not expanded in PowerShell, which has no brace expansion; in bash, a word whose brace alternatives take more than a fixed amount of work is judged by the alternatives found up to that point.

**Not covered.**

- A value that comes from outside the text: a command's output, a file, an environment variable set before the call (`$env:HOMEDRIVE$env:HOMEPATH`).
- An alias or function defined in the text and then called by its new name (`Set-Alias nuke Remove-Item; nuke ...`).
- A script block made from a string (`[scriptblock]::Create('...')`): the string is name-scanned, not read (a downloaded value made into one is refused, see above).
- A listed file piped to a command other than `Get-Content`, `Select-String`, `Format-Hex`, `Import-Csv` and `Remove-Item` (`Get-Item .env | Copy-Item -Destination x`).
- `if` and `for` statements inside `cmd /c` text: only name-scanned.
- An array splatted into a program (`git @args`).
- `Get-ChildItem -File | Remove-Item` without `-Recurse`.
- A word split across lines by a backtick.
- Text run through `wsl`, and scripts run with `-File` or `& .\script.ps1` (limit 1).

### Details: git commands (limit 6)

**How it decides.** The floor reads a git command line: its global options (`-c`, `-C`, `--git-dir`), its subcommand and that subcommand's options. A long option counts in any shortened form git accepts (`--forc`), and a one-letter option counts inside a group of them (`-uf`). An `ext::` URL runs a program, so it is judged as that program's command line in three places: as an argument (a remote, a clone source) or an option's value (`git archive --remote=ext::…`, `git push --repo=ext::…`); as the value of a `-c` or `git config` setting; and as the base of a `url.<base>.insteadOf` or `url.<base>.pushInsteadOf` setting made with `-c`, `--config-env` or `git config`. A word of the URL that starts with `%G` or `%V` is not passed to the program, as git documents it (git-remote-ext), so it is left out of the command line judged. `core.hooksPath` is refused by its name alone, also with `--config-env`, where the value is not in the text. `--config-env` written as its own word takes the next word as its setting only when that word is not an option and holds a `=`.

**Not covered.** The floor never reads the repository's state, its config, the user's or system config, or the environment.

- A push whose destination is not in the text ([limit 6](#limits)).
- A force push set up outside the command line:
  - by config in the repository, the user's or system config, or the environment (`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>`, `GIT_CONFIG_PARAMETERS`);
  - by `--config-env=remote.<name>.push=...`, or `-c remote.<name>.mirror` with no `=`;
  - by `git remote add --mirror=push`, or by an alias that pushes (`git config alias.p 'push --force'`, then `git p`).
- `git send-pack --force`.
- A global option with a value the floor does not know: it shifts which word is read as the subcommand.
- A program git runs from an option or setting: `--upload-pack`, `clone -u`, `--receive-pack`, `push --exec`, `remote.<name>.uploadpack`, `core.gitProxy`, `GIT_SSH`, `core.fsmonitor`, `diff.<driver>.textconv`, `filter.<driver>.clean` and `smudge`, and `gpg.program`.
- An `ext::` URL or `insteadOf` rewrite that comes from config or the environment, or from a subcommand's own `-c` or `--config` (`git clone -c 'url.ext::….insteadOf=…'`).
- Working-tree commands that can discard changes: `git checkout <path>` without `--`, `git checkout-index -f`, and `git read-tree --reset` with `-u` grouped with other letters (`-vu`). `git rm -f` is allowed: it deletes no more than `rm -rf` of the same files, which is allowed too. `git branch -f` and `-M` on a protected branch are allowed: the remote keeps its history.

### Details: protected delete targets

**What is protected** (rule `destructive-fs`). The same list holds for bash, PowerShell and `cmd /c` text. A recursive delete (`rm -r`, `Remove-Item -Recurse`, `rd /s`, and a `Get-ChildItem` listing piped on), or `find -delete`, may not reach:

- a drive root, `/`, the home directory and the working directory, however spelled (`.`, `$PWD`, `$(pwd)`, `` `pwd` ``, `%CD%`), and everything in them (`*`); the repository root;
- the exact folders `/home`, `/Users`, `/root`, `/opt`, `/tmp`, `/Library`, `/Applications` and `C:\Users`;
- the repository's own `.git` folder or everything in it (`.git/*`). One entry inside it, such as `.git/index.lock` or `.git/rebase-merge`, can be deleted, and so can another repository's `.git` inside the working tree;
- everything in the operating system's folders: `/usr`, `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64`, `/libx32`, `/boot`, `/dev`, `/etc`, `/proc`, `/sys`, `/var`, and on macOS `/System`, `/private/etc` and `/private/var`; on Windows the Windows folder (`%SystemRoot%`), `Program Files` and `Program Files (x86)`;
- for `Remove-Item -Recurse`, anything in the registry hives `HKLM:` and `HKCR:` (also as `Registry::HKEY_LOCAL_MACHINE` and `Registry::HKEY_CLASSES_ROOT`).

What an ordinary user owns under a system folder stays deletable: anything inside `/usr/local`, `/var/tmp`, `/var/folders`, `/var/home`, `/dev/shm`, their `/private/var` forms on macOS, and `C:\Windows\Temp` (the folder itself is protected). `/opt/<name>` and `/tmp/<name>` are not protected either.

**How it decides.** A target is judged as written and as the path resolver resolves it: links, Windows 8.3 short names (`C:\PROGRA~1`), and the MSYS, Cygwin and WSL drive forms (`/c/Windows`) lead to the place they name. Names are compared without regard to case. In PowerShell text on Linux and macOS, a path that holds `\` is judged in two readings: with `\` as part of a name, which is what a native program PowerShell runs (`/bin/rm`) gets, and with `\` as `/`, which is how PowerShell's own commands (`Remove-Item`) read it. The text does not always show which of the two gets the path, so a refusal in either reading stands: `..\data` is refused, and so is `x\y/../data` where `x\y` is a folder. On Windows `\` always separates names. The same two readings hold for the guard's files below. Before this version, Linux and macOS read such a PowerShell path only as one file name.

**Not covered.** A target whose value is not known (a variable set outside the text, a command's output other than `pwd`), and a delete made by a program or script (limit 1).

### Details: the guard's files (limit 9)

**What is protected** (rule `override-tamper`, permanent):

- the override tokens, and the folder they are read from itself (`~/.opskit`, or the overrides folder the hook is given): a token there is honoured whatever wrote it, so the folder may not be moved, renamed, removed, replaced or linked to. Making it where none is, and reading it, stay allowed; a repository's own `.opskit` folder is not it; and
- in the data directory: the trust ledgers (`trusted-hooks.json`, which also holds the policy approvals of limit 7, and `trusted-lifecycle-hooks.json`), the daemon token (`daemon.token`), the phone-approval trust file (`approvals-trust.json`) and the phone-approval folder (`approvals`) with everything in it.

**How it decides.** The hook works out which names a command writes, and where.

| Command | What counts as written |
| --- | --- |
| a redirection | its target |
| `cp`, `mv`, `ln`, `install`, `rsync`, `scp`, `xcopy`, `robocopy`, and the PowerShell copy, move and rename commands | the destination: into a directory, each source under its own name; for a copied directory, its contents under their top-level names. A `-Destination` of `Copy-Item` or `Move-Item` that is not an existing folder also counts as the item's new name, and a new name without a folder given to `Rename-Item`, `ren` or `rename` counts in the item's own folder |
| `mklink`, with any switch (`/D`, `/H`, `/J` or none), as a word or in `cmd /c` text (the `cmd` spellings not read are under "Not covered") | the link it makes, its first word that is not a switch, and what it links to |
| the link-making commands: `ln` (hard or `-s`), `link`, `cp -l`, `--link`, `-s` or `--symbolic-link` (also in a group such as `-al`, or a long option cut short as `cp` accepts it), `mklink`, `fsutil hardlink create`, and `New-Item -ItemType HardLink`, `Junction` or `SymbolicLink` with `-Target` or `-Value` | besides the new name, what it links to or from, in either position: a write through the new name writes it. A relative symbolic link target is also read from the link's own folder |
| a hard-link copy of a tree: `cp` with `-l` or `--link` and `-r`, `-R`, `-a`, `--recursive` or `--archive` (also in a group of options that take no value, such as `-al` or `-alT`), and `rsync --link-dest` | besides the above, the folder whose files get second names (for `rsync`, the `--link-dest` folder, read from the destination when relative): the data directory, the `approvals` folder, the overrides folder, or any folder above one of them |
| `rm`, `mv`, and the PowerShell remove commands | what they remove |
| `tee`, `touch`, `truncate`, `mkfifo`, `mknod`, `dd of=`, `sed -i`, `perl -i`, `curl -o`, `wget -O`, `Invoke-WebRequest -OutFile`, and the PowerShell write commands | what they write |
| `mkdir` | the directory it makes, at one of these files' paths or in the `approvals` folder (it cannot replace the data directory or a folder above it) |
| `tar -C`, `unzip -d` | the directory they extract into |
| `find` with `-delete`, or with `-exec`, `-execdir`, `-ok` or `-okdir` running `rm`, `rmdir`, `unlink` or `shred` | each folder it starts from |
| `git clone`, `git init`, `git worktree add` | the folder they make or fill, as named on the command line (a relative one is read from the `-C` folder): the data directory, the `approvals` folder or the overrides folder itself, not a folder above them |
| a file tool other than a read, list or search tool | any path it is given |

Before this version, `mklink` was not read as a writer. A link was refused only where one of its words named a guard file or an override token, as a read. A junction or link at the `approvals` folder, in it, or at the data directory was allowed. So was a hard or symbolic link made from a folder of the agent's to a file of the `approvals` folder (a request's record, the limits, the machine state), through which a later write changed that file, and the overrides folder could be moved away and replaced by a folder of the agent's. Both are refused now for the plain forms in the table, and so is `New-Item … -Value` naming a guard file as a link's target, which was read as text before. What stays open is listed by class under "Not covered".

Globs and braces are expanded against the working directory as the shell would. So `cp build/* dist/` is judged by what `build/` holds. A glob under a network path (a UNC path, a network drive or mount) is never listed: it is judged as written, and a `-Destination` on the network is never looked at. For the overrides folder itself, a word names it when it is written as its name, with braces (`~/.opskit{,.old}`), or as a glob that lists it. A glob is listed as one list of names, dot names included, so in bash a `*` that the shell would not let match `.opskit` is still judged as listing it. A removal, move or rename refused so, or refused because its glob lists the data directory, says that the glob lists the folder, and to name the folders meant instead of the glob, or to run the command yourself. A link command refused so keeps the guard's own message.

**A call that names very many paths.** A path is followed through links only as far as the path resolver's limits allow in one call. The checks this version adds read every path the call writes or links, and every guard file name it reads, again after the first reading, with limits of their own: at most 8,192 paths in one call, and a time limit of 1 second. When a path cannot be followed in full within them, or the call names more paths than that, the call is refused (`analysis-budget`, permanent): as too large to read ("split it into smaller commands"), or, past the time limit, as taking too long to read in full ("split it into smaller commands, or run it yourself"). It is not allowed, and when the count alone passes the limit it is refused before the work. A link-making command counts two paths for each name, the link and what it links to. A glob word whose every listed name is judged as a write (a removal) is still judged as a read, but it is not counted again toward the 8,192 paths. Two full listings in one removal (4,096 names each, the most one glob lists) are the ordinary case: they fit in one call, and three do not. A call of many such glob words that all list the same names is read in full too. Words not counted again are bounded instead by the second reading's limit on file-system lookups (16,384 for each working folder) and the 1-second time limit; past either, the call is refused as before, as too large or as taking too long. On a slow disk or a busy machine a call that names a few thousand paths can pass the time limit and be refused; split it.

A write is denied when the place is known and:

- it lands on one of these files in the data directory, in any case, with an NTFS stream suffix or trailing dots, through a link, or by the Windows 8.3 short name of an existing file;
- it lands on the data directory itself, or on a directory above it that it would replace; or
- an archive, or a copy of a directory whose contents are not known, goes into the directory that holds the data directory.

The same file names anywhere else, such as a test fixture, are allowed.

A write is denied when the place is not known (a path behind a variable the hook cannot resolve, or a relative path after `cd` or `pushd` earlier in the same command) and:

- its name is one of these names, a short name, or a glob that can match one;
- its text names the data directory's `approvals` folder (a folder named `approvals` right under text that names the data directory), or an earlier `cd` in the same command went into that folder, or into the data directory and the path is relative into `approvals`. A folder named `approvals` anywhere else is an ordinary folder; or
- its text names the data directory: its last two path names, or a variable that leads to it, such as `$OPSKIT_DATA_DIR` or `$XDG_DATA_HOME/ops-kit`.

Reading is denied only for these files in the data directory, also through a glob there that can match one.

**Not covered.**

- Any command not in the table, including other archive, patch and copy tools and any program that writes files itself.
- Scripts and interpreters, which can still write these files (limit 1).
- A variable that points at the data directory or its parent under a name that does not show it. A guard file name behind it is still denied, but an archive extracted into it is not.
- A write of a guard file name after `cd` into the data directory in an earlier command, when the harness does not report that directory as the working directory.
- A read of a bare name after `cd` in the same command. It is judged by its text.
- A file name produced by command substitution or by another program.
- A special file (a FIFO) made at the repository's `.opskit.yaml`: that file is not one of these files.
- A link made by a script, an interpreter or another program running as the same user, rather than by a command the floor reads: it can still give a guard file or folder a second name, or replace the overrides folder (limit 1). The floor reads commands, not programs.
- Other link-making programs (`junction`, `linkd`, `busybox ln`) and .NET calls from PowerShell (`[IO.File]::CreateSymbolicLink`).
- The overrides folder moved or removed by a relative name after `cd ~`: only a name made in its place is judged then, and that is refused. A parent of the overrides folder or of the data directory moved away and made again (the home folder, the folder that holds the data directory): what is written into the new one by a guard file's name is refused, but the move itself is not.
- `mklink` in `cmd` spellings the floor does not parse: switches, quoting or escapes written in ways it does not read.
- `find` with options or programs before the delete that the floor does not read, and names piped on to a delete.
- A hard-link copy of a tree in forms other than the table's: other programs, `rsync` options other than `--link-dest` written out in full, or a `cp` group of short options that holds one taking a value.
- A glob that matches a guarded folder (the overrides folder, the data directory) only when case is ignored, in PowerShell: the floor lists a glob matching case, and PowerShell does not.
- An option's value that is itself a folder the command makes or fills: the floor skips the values of the options it knows, and reads only the places the table names.
- Archive extraction into the home folder (`tar -C`, `unzip -d`, `Expand-Archive`): only the data directory's own folder is judged for these, not the overrides folder.
- git commands aimed at the overrides folder beyond the plain forms in the table: a folder `git clone` derives from the repository's name, other subcommands run there with `-C`, and options the table's commands take that the floor does not know.
- An item type `New-Item` gets from a computed value rather than written out: it is not read as a link (limit 6).
- The forms after a `cd` in the same command that the rows above do not reach.
- The reader of terminal override tokens does not check whether the overrides folder is itself a link; only the commands that would make it one are refused. The reader of phone-approval tokens does check, and reads no token from a linked overrides folder.
- Deleting a parent of the data directory, which `destructive-fs` judges, or deleting or moving the data directory by a relative name after a `cd` into its parent (`cd <data>/.. && rm -rf data`), which is not refused at all. Either deletes the approvals and the phone-approval files with it.

## Phone approval: off until a phone is enrolled and rules are listed

[ADR-0008](docs/adr/0008-remote-approval-queue.md) describes letting a person approve one exact refused command from a phone. This version holds the part that runs on the machine. It is off on every machine until a person sets it up, and it can approve only what the person listed, on the one harness and system where the shell was measured.

**What must be in place before a phone can approve anything.** All of these, on the machine itself:

1. A trust file that a person wrote with `opskit approvals trust` (or `opskit approvals on`) in their own terminal, switched on, that lists at least one rule.
2. At least one enrolled passkey (`opskit approvals enroll`, or `opskit approvals on`) that is not revoked, is listed once, and holds a key this machine can read.
3. The daemon running, paired with a Cockpit that offers phone approval, and its last pull from that Cockpit recent: within twice its poll interval, and never less than 10 seconds.
4. The limits file `approvals/limits.json` readable, and the approvals folders plain folders, not links.
5. The call itself made by a harness tool whose shell was measured. Today that is only Antigravity's `run_command` on Windows.

With 1 and 2 the trust file is ready. The machine is `armed` when 1 to 4 are in place on a host where 5 can be met, that is, where at least one harness's shell was measured. On any other host the state is `present-inert`, with the reason that no shell is measured there. It becomes `live` once this machine has checked a phone's answer in full (with `opskit approvals test`, or a real approval) within the last 30 days. Each earlier state names the first missing part. 3 and 4 gate new requests. An approval already checked is used at its retry, within its token's lifetime, with only 1, 2 and 5 in place. What a machine with no trust file sees is in the list below: its refusals are what they were.

**What to check.** `opskit approvals status` prints the state and its reason, a line saying where phone approval can be offered on this host, the rules, the limits and the enrolled passkeys. `opskit doctor` shows the same state. On a host where no harness's shell is measured (Linux and macOS today), the state reads `present-inert` with that reason, and the Shells line says the same.

- It is off unless a person runs `opskit approvals trust` in their own terminal (the checks in [commands only a person can run](#details-commands-only-a-person-can-run)). That writes `approvals-trust.json` in the data directory: phone approval switched on, and the rules a phone may approve (none by default). `opskit approvals trust --off` switches it off again, behind the same checks; deleting the file does too. It is what ADR-0008 calls `disable`; `opskit approvals off` is the same command under a shorter name, and both keep the enrolled passkeys. Each asks the person to type `yes` to switch it off. An agent tool call that runs `opskit approvals trust` or `opskit approvals off`, directly or through one of the wrappers the floor sees through, is refused.
- `opskit approvals on` sets phone approval up in one command. It runs `opskit approvals trust` and then `opskit approvals enroll`, unchanged and in that order. Without `--rule` it asks which rules a phone may approve, every time phone approval is not on, and lists each one, numbered, with what it lets a phone approve. The person answers with the numbers or the names; there is no default and no "all", anything else (a range, `0`, a number past the list) is refused, an empty answer writes nothing, and the confirmation shows the chosen rules by name. When passkeys are already enrolled, it lists each of them before that question, since the `yes` that switches phone approval on lets them approve. Each step keeps its own checks and shows what it pins before its own `yes`, so two confirmations stay two. A step already in place is skipped and named. It writes nothing before it has checked the Cockpit that the enrolment needs. If the person refuses a step, `on` stops, exits non-zero and says what is in place. A trust file switched on with no phone enrolled is `present-inert`. An agent tool call that runs `opskit approvals on`, directly or through one of the wrappers the floor sees through, is refused.
- A person can enroll a passkey with `opskit approvals enroll` in their own terminal, against a Cockpit that offers phone approval at an https address on a DNS name. The terminal prints a link, and on a terminal also shows it as a QR code holding the same link for the phone's camera; on that page the person registers a passkey, and the page signs once with it. The terminal checks both (the challenge it made, the type, the exact origin, the relying party, user present and user verified, the key and its algorithm, the signature), then the person types the code the page shows and `yes` to the key's fingerprint. Only then is the key written to the trust file, with a backup of the old file in the `approvals` folder. Any failed check, a wrong code or any answer but `yes` writes nothing. The link works for 8 minutes: 2 minutes less than the Cockpit allows, so a computer whose clock runs ahead of the Cockpit's can still enroll. When it runs out before the key is written, nothing is written; if the Cockpit still has the link open, the terminal first waits up to 2 minutes for the Cockpit to close it, and stops, saying to check the computer's clock, if it does not. Then the terminal offers a new link: Enter alone makes one, a new enrollment with its own id and challenges (nothing of the old one is accepted again), checked in the same way; anything else, or the end of input, stops. What was typed is dropped right before the question is shown and again right after, so only what is typed once the question is on screen counts; where it cannot be dropped, no new link is made. One run makes at most 5 links, the number the Cockpit allows in an hour. The QR code changes none of this: the typed code and the fingerprint comparison are what protect the enrollment. This is trust on first use: the page can register a key of its own choosing, and the fingerprint the person compares comes from that page, so enroll only right after checking the Cockpit you enroll against.
- `opskit approvals revoke <phone>` (or `--all`) marks a passkey revoked; it stays listed and never approves again. It needs no terminal check, because it only lowers what can be approved, but an agent's tool call may not run it.
- Until the trust file is ready (1 and 2 above) the daemon reads no request from the inbox, uploads nothing, reads no decision from the Cockpit and writes no approval token, and the hook writes no request and reads no approval token. `opskit doctor` and `opskit approvals status` report `absent` (no trust file), `present-inert` with the reason, `armed` or `live`, and list the enrolled passkeys. A harness without opskit's hook is reported `absent`. Only readable, unrevoked passkeys whose id is in the file once count as enrolled.
- How a request is handled: the daemon treats every inbox file as written by anyone. It takes only the request id, the nonce and the raw call from it, works out everything else again with the hook's own code (the repository, which must be in `repos.json`, the policy, the dialect table, the plain-text gate and every eligibility check), and drops the file when its own copies disagree. A person's answer is checked by the machine alone, against its own record and the trust file read again (checks V1 to V10 of ADR-0008); a revoke made before the passkey's counter is written back wins. The token it then writes, `override-remote.<id>.json` beside the terminal's override tokens, allows nothing alone: at the identical retry the hook reads the record and the trust file again, checks the answer once more, requires the very same call (text, paths, folder, repository, tool, harness and session) and spends it once against this machine's records. The token's lifetime is judged by the hook's own clock. "Spent once" means this: the record moves from `applied` to `consumed` before the call is allowed, and a consumed record is never allowed again. That single use rests on the policy floor guarding the approvals folder: it refuses the commands it reads that write the folder or a file in it, or make a link that names one ([the guard's files](#details-the-guards-files-limit-9)). A script or another program running as the same user (limits 1 and 9), or a command in a form listed there under "Not covered", can still put a used record's bytes back: the daemon then writes its token again, and the same call is allowed once more within the request's lifetime, as such a program could also forge a terminal token. An older opskit never reads that file.
- With no trust file, every refusal is what it was before, with one exception: the refusal of a write to the guard's own files also names `opskit approvals trust` among the commands only a person runs. The new refusals are an agent running `opskit approvals on`, `off`, `trust`, `enroll` or `revoke`, and writes to the trust file and to the `approvals` folder in the data directory. With a trust file, a refusal gains one line saying why phone approval is not offered. The call is still refused, and the terminal override is still printed in full.
- Some rules can never be approved by phone, whatever the trust file says: every permanent rule, `analysis-budget`, `unparsed-shell`, `indirect-shell-exec` and `pipe-to-shell`. A trust file that lists one is not used at all.
- It offers only a command a person can read whole on a small screen and that the floor read whole:
  - plain text: printable ASCII, at most 1,024 bytes, no space at either end and never two in a row, each word at most 128 bytes; at most 3 simple commands joined by `&&`, `||` or `;`, with no variable, substitution or redirection;
  - quotes hold only letters, digits, single spaces and `. _ - / : @ + = , ( ) #`, with a backslash only between two of those, so no shell can split a quoted word into words the person did not see;
  - made only of the commands in [the commands a phone may be shown](#the-commands-a-phone-may-be-shown): in bash `git`, `rm` and `rmdir`; in PowerShell `git` and `Remove-Item` with its built-in aliases. Each word after a command's name must be an option that command's entry lists, spelled exactly, the value that option takes, or an operand of the shape the entry gives (a path, a ref name, a remote name, a refspec or a message; none of them holds a wildcard, a brace, a tilde, a variable or git pathspec magic). A word the list does not place is refused, so nothing is allowed because nobody thought to refuse it. Other commands that `destructive-fs` refuses, such as `dd`, `chmod`, `chown`, `mkfs`, `format`, `Format-Volume`, `Clear-Disk`, `find`, and `del` or `rd` in bash, are not offered; their terminal override is unchanged;
  - only when the terminal prints a complete override command for every finding: what the terminal cannot release, a phone may not;
  - only when the shell that will run the text is known for certain: a row of the hook's dialect table that was measured, not documented or assumed. Today that is one row, Antigravity's `run_command` on Windows (PowerShell 7, ADR-0009). Claude Code, Gemini CLI and Antigravity on macOS and Linux are not offered.

  So on every Linux and macOS host phone approval is not offered, and `opskit doctor` and `opskit approvals status` report `present-inert` with that reason. On Windows it is offered only for Antigravity's `run_command`; for every other harness the refusal says why.

  It also needs a harness session it can name (at least 8 characters, the part a phone shows), and it allows one request at a time, at most 10 an hour, none within 15 minutes after a refusal of the same command. Those limits are kept in `approvals/limits.json`, never read back from the audit log, which is only a log. When that file is missing or unusable nothing is offered (it is never taken as a fresh start), and an entry dated later than this machine's clock allows makes it unusable; a valid file written by anything but opskit is taken as it is. Like the single use, these limits rest on the policy floor guarding the approvals folder: a script or another program running as the same user, or a command in a form the floor does not cover, can still put the file back, emptied or as an older copy, and so reset the count and the cooldown. A person clears it by switching phone approval on again with `opskit approvals trust`, which writes a fresh one and says so. A session the daemon launched, a session start or a relay turn, is offered like any other (ADR-0008, owner decision O4). The daemon still sets `OPSKIT_DAEMON_SESSION` in its own environment and every session it launches inherits it; a request made in a session that carries it says so, in the local record and in the audit log, but the mark never decides whether a call is offered. It is only as good as the environment: a program can start a child without it, an app the daemon launches passes it on to sessions a person starts there later, and a person's own session that received a relay turn carries none. So with session starts or relay turns on, a Cockpit that has been taken over can start or prompt a session, have it try a command the owner listed, and show false text for that one pending request. What still stands between it and an approval is the owner's list of rules, the limits above, and the person reading the request before unlocking the passkey.
- The gate judges the text, not what it means. A text it passes reads the same to a person as to the shell, but what it does depends on this machine, which the gate does not look at. The request this machine sends carries the command text, the working folder, the repository's name, the harness and the rules. It does not carry the following, which the gate cannot know; the person approving must know them from elsewhere:
  - the URL a remote name really points at;
  - the repository's own git config: its aliases, its hooks, and any signing or ssh program it names;
  - the commit a ref name resolves to;
  - that a command name can be shadowed by a function, an alias or a script in the shell that runs it.

  A path can also name a place outside the working folder: a path that is only a root, or has a `..` part, is refused, but an absolute path that is not a root (`/etc/myapp`, `C:\Program Files\MyApp`) is allowed, and so is a path through a link in the working folder.
- The trust file and the `approvals` folder are guard files ([limit 9](#details-the-guards-files-limit-9)). An agent can still remove both by deleting the data directory from its parent after a `cd`, which limit 9 does not cover. They are read only when they are regular files within a size cap, and a request file in the inbox never carries a decision.
- `approvals/state.json` is the daemon's report. The daemon writes the time of each successful pull and its poll interval there, why nothing can be offered when a Cockpit does not keep the request's fields, and when an answer was last checked in full. Item 3 and `live` are read from it. The floor guards it as part of the `approvals` folder. A script or another program running as the same user can still rewrite it. A forged report can make the state read `armed` or `live` when it is not: the hook then writes requests that nothing uploads. It never makes a call allowed, since an allow still needs a phone's answer that this machine checked.

### The commands a phone may be shown

This list is the plain-text gate's table of commands (`plainGrammar` in `internal/policy/plaintext.go`); a test fails when the two differ. Each option is matched exactly as written here: no shorter prefix of a long option (git, coreutils and PowerShell accept one), no `--no-` form, and a value only in the way shown (after `=`, or as the next word). An option is used at most once unless it says otherwise. A word that starts with `-` is an option, never a value or an operand, also after `--` (only `git checkout` takes `--`, to mark that the words after it are paths, not a branch). Anything not listed is refused.

<!-- plain-grammar: begin. Written from plainGrammar in internal/policy/plaintext.go; TestPlainGrammarMatchesSecurityMD fails when the two differ, and OPSKIT_UPDATE_PLAIN_GRAMMAR=1 rewrites it. -->

- **`git push`** (bash and PowerShell): send commits to a remote. Operands: one remote name, then one or more refspecs. One-letter options may share a word.
  - `-f`, `--force`: replace the remote branch with the local one, even when that drops commits on the remote
  - `--force-with-lease`: the same, but only while each remote branch is where this repository last saw it
  - `--force-if-includes`: with `--force-with-lease`, also only when the remote's commits were fetched here first
  - `--no-verify`: skip the repository's pre-push hook
  - `-u`, `--set-upstream`: remember the remote branch as the local branch's upstream (a local setting)
- **`git commit`** (bash and PowerShell): record staged changes as a commit. No operands. One-letter options may share a word.
  - `-m <message>`, `--message <message>`: the commit message; without it git opens an editor, so it is required (may be given more than once)
  - `-n`, `--no-verify`: skip the pre-commit and commit-msg hooks
  - `-a`, `--all`: stage every changed tracked file first
  - `--amend`: replace the last commit instead of adding one
- **`git add`** (bash and PowerShell): stage changes (the companion of a commit). Operands: any number of paths. One-letter options may share a word.
  - `-A`, `--all`: stage every change, new and deleted files included
  - `-u`, `--update`: stage changes to tracked files only
- **`git reset`** (bash and PowerShell): move the current branch to the named commit (the current one when none is named). Operands: at most one ref name.
  - `--hard`: also discard every uncommitted change, staged or not
- **`git clean`** (bash and PowerShell): delete untracked files. Operands: any number of paths. One-letter options may share a word.
  - `-f`, `--force`: really delete (git refuses without it)
  - `-d`: delete untracked folders too
  - `-x`: delete ignored files too, such as build output and local settings
- **`git checkout`** (bash and PowerShell): switch to a branch or commit, or overwrite files from the index. Operands: any number of paths. `--` ends the options. One-letter options may share a word.
  - `-f`, `--force`: discard local changes on the way
- **`git restore`** (bash and PowerShell): overwrite the named files with a saved copy. Operands: one or more paths.
  - `--staged`: restore the staged copy
  - `--worktree`: restore the working copy (the default without `--staged`)
  - `--source=<ref name>`: take the content from the named commit
- **`git stash drop`** (bash and PowerShell): delete the newest stash. No operands.
  - no options
- **`git stash clear`** (bash and PowerShell): delete every stash. No operands.
  - no options
- **`git branch`** (bash and PowerShell): change local branches. Operands: one or more ref names. One-letter options may share a word.
  - `-d`, `--delete`: delete the named branches, if they are merged
  - `-D`: delete the named branches, merged or not
  - `-f`, `--force`: with `-d`, the same as `-D`; alone, move the first named branch to the second, or to the current commit
- **`rm`** (bash): delete the named files. Operands: one or more paths. One-letter options may share a word. Options come before the operands.
  - `-r`, `-R`, `--recursive`: delete folders and everything in them
  - `-f`, `--force`: never ask, and pass over names that do not exist
  - `-d`, `--dir`: delete empty folders too
  - `-v`, `--verbose`: print each name as it is deleted
- **`rmdir`** (bash): delete empty folders. Operands: one or more paths. One-letter options may share a word. Options come before the operands.
  - `-v`, `--verbose`: print each name as it is deleted
- **`Remove-Item`** (PowerShell): delete one item, named alone or by `-Path` or `-LiteralPath` (a second word on its own would be read as a `-Filter` pattern). Also by the names `del`, `erase`, `rd`, `ri`, `rm`, `rmdir`. Operands: one path. Option names in any case.
  - `-Recurse`: delete folders and everything in them
  - `-Force`: delete hidden and read-only items too
  - `-Path <path>`: the item to delete
  - `-LiteralPath <path>`: the item to delete, never read as a pattern

The operand shapes:

- **path**: a file or folder name: letters, digits, `. _ - @ + ( )` and single spaces inside a name, parts joined by `/` or `\`, optionally after a drive letter, a colon and a separator (`C:\work`). The working folder alone, `.`, is allowed, and so is an absolute path that is not a root. Refused: a root alone however it is spelled (`/`, `\`, `C:/`, `C:\`, `C:`, `//`, a UNC root, a `\\?\` or `\\.\` path), a `.` or `..` part, a first character `-`, a wildcard, brace, tilde or variable, a `:` other than the drive's, two separators in a row, a name ending in `.` or a space, and a `\` at the end.
- **ref name**: a branch, tag or commit name: a letter or digit first, then letters, digits and `. _ - /`; no `..`, no empty part, no part that starts or ends with `.`, not ending in `.lock`. No `~`, `^`, `@{` or `:`.
- **remote name**: a configured remote's name: a letter or digit first, then letters, digits, `_` and `-`. No `.` or `/`, so it never looks like a file or a path; never a URL or a transport.
- **refspec**: a ref name, or `src:dst` with a ref name on both sides. No leading `+` (force) or `:` (delete).
- **message**: a letter or digit first, then letters, digits, single spaces and `. _ - / : @ + = , ( ) #`, with `\` only between two of those.

<!-- plain-grammar: end -->

## What is in scope

- Ways to defeat the floor with a plain or lightly disguised command (limits 6 to 9 above are known; a concrete case helps us test the replacement).
- Anything that makes `opskit` write a plaintext secret into a harness config, log or `equip.yaml`.
- Flaws in `opskit upgrade` and the installers: checksum or host verification, archive extraction, replacing the binary.
- Weaknesses in override tokens, policy approvals, the phone-approval files and checks, the local daemon's authentication, the MCP proxy, or the Cockpit client's authentication handling.
- Config patching that destroys or exposes user data.

Reports that need a determined human at the keyboard, or an agent built to evade the floor (limits 1 to 5), are known limits rather than vulnerabilities, but we still want to hear them if the documentation understates the limit.
