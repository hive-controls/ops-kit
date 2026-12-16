# Security Policy

## Reporting a vulnerability

Report privately through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability** (GitHub private vulnerability reporting). Please do not open a public issue or pull request for a vulnerability, and do not post exploit details publicly before a fix is released.

Include the `opskit` version (`opskit --version`), your operating system and harness, what you did, what you expected, and what happened. This is a small project: reports are handled on a best-effort basis, and we will tell you what we decide.

## Supported versions

`opskit` is pre-1.0. Only the latest release receives security fixes. Upgrade with `opskit upgrade` before reporting. (No release has been published yet; until one is, build from the latest `main`.)

## What the policy floor is for

`opskit hook <harness> <event>` checks the shell commands and file paths an AI coding agent is about to use, before the harness runs them. This is the "policy floor". It exists to catch:

- **agent mistakes**, such as a command that deletes more than intended, force-pushes, or reads a secrets file; and
- **injected text**, such as a harmful command planted in a README, an issue or tool output that an agent then follows.

It protects three kinds of target. The threat model is in [ADR-0009](docs/adr/0009-policy-floor-shell-analysis.md), Decision 1.

- **The guard's own override tokens, and the commands that grant approvals** (rule `override-tamper`). An agent tool call may not run `opskit override`, `opskit hook trust`, `opskit git-gate trust` or `opskit fleet trust`, directly or through `env`, `sudo`, `sh -c`, `cmd /c`, PowerShell `-Command`, a launcher (`start`, `Start-Process`, `runas`, `wt`, `conhost`, `winpty`, `mintty`, `script`) or `go run`; asking for their `--help` and text that only mentions them (`echo`, `grep`, a commit message) are allowed. This rule is permanent: no override and no repository setting releases it.
- **Secret files** such as `.env` files, private keys, cloud credential files and `settings.local.json` (rule `secret-file-access`). This rule is permanent too. For shell commands it covers only a fixed list of reader commands (limit 8).
- **Destructive operations**, each with its own rule: a recursive delete of a root, home or system directory or of the repository itself (`rm -rf src` is allowed), formatting a disk or writing to a raw device, force pushes, deleting a protected branch, a direct push to a protected branch, skipping git hooks, destructive working-tree commands such as `git reset --hard`, a download piped into a shell or interpreter, and shell text the analyser cannot parse or that starts another shell. A single-use override releases each of these. A repository's own config can also switch most of them off (limit 7).

An override is single use and is bound to one rule and one action. It is minted by `opskit override`. That command, `opskit hook trust`, `opskit git-gate trust` and `opskit fleet trust` run only for a person at a terminal, checked three ways. Their standard input must be a terminal (a console, a terminal device, or a Git Bash terminal; the null device, a file or a pipe is not one). No known agent program, or one of its helper processes such as the Windows sandbox service Codex runs commands through, may be among their parent processes, so a terminal built into an agent app (T3 Code's, for example) is refused: run them from a terminal that no agent app started, such as Windows Terminal, Terminal.app or a Linux terminal emulator. And after showing what it grants, each asks the person to type `yes`; anything else, an empty line or the end of input grants nothing, and no flag or environment variable skips the question. The question is what stops a program that opens a console of its own, such as a hidden `Start-Process` window or a process whose agent parent has exited: the console passes the first two checks, but nobody is there to type. What stays open is a program the hook never sees (limits 1 and 3) that creates a pseudo-terminal, or attaches to a console, and also types `yes` into it. Agents are recognised by the name of their program only, so an agent that runs as a general runtime such as `node` is not recognised as one.

`opskit git-gate` is a separate check at `git commit` and `git push` time. It looks at the staged content of a commit and, for a public repository or when you configure a private word list, at everything a push would publish.

## What the policy floor does not promise

The floor is **not a sandbox**. It does not stop a determined human, and it does not stop an agent that is built or prompted to evade it: such an agent can. Treat it as one layer next to your harness's own permission prompts, least-privilege credentials and code review. Its limits:

1. **Other programs and scripts.** A script written to a file in one step and run in the next, and code passed to another language's interpreter, are not analysed beyond a name scan.
2. **Tools that run repository-defined code**, such as `make`, `npm run`, `go test`, `go generate` and git hooks.
3. **Calls that never reach the hook.** Tools the harness does not send to the hook (for example Claude Code's PowerShell tool today), harnesses without hook support (the README marks several as diagnostic or experimental), and hooks you or a profile have turned off.
4. **Failure of the hook itself.** What happens when a hook times out or crashes depends on the harness, and in some of them the tool call proceeds. `opskit doctor` reports hook state; do not read a green check as a guarantee.
5. **Anything outside an agent tool call**, and anything that already runs with your own operating-system rights, including your shell start-up files.
6. **Shell constructs not analysed yet.** The current analyser allows some shell text it cannot parse or does not recognise, unless a keyword check fires. ADR-0009 replaces this with a walk that asks or denies on anything it does not understand; that work is being delivered in steps and is not complete. Until it is, a plainly written harmful command is the case the floor is built for, and a cleverly written one may pass.
7. **A repository can switch most rules off, and an agent can write that file.** The hook reads its policy from the `.opskit.yaml` in the nearest enclosing directory that has one (or a `.git`). The setting `policy.disabled_rules` in that file turns rules off. Nothing in the floor protects the file, a `.opskit.yaml` in a subdirectory applies to commands run there, and a cloned repository can ship one. With `disabled_rules: [destructive-fs]`, `rm -rf /` is allowed. These rules can be disabled: `destructive-fs`, `git-destructive-worktree`, `git-force-push`, `git-no-verify`, `git-protected-push`, `indirect-shell-exec`, `pipe-to-shell` and `unparsed-shell`, and also `rtk-compaction` (a command rewrite, not a block). These cannot: `secret-file-access` and `override-tamper` (permanent), and `git-gate-pre-commit` and `git-gate-pre-push` (a human override can release them, but repository config cannot switch them off). `allow_direct_main: true` in the same file also lets the hook allow direct pushes to a protected branch. `opskit doctor` warns about entries that have no effect (a permanent rule or a git-gate rule); it does not report which rules are really switched off, and it does not stop an agent from editing the file. Read the `.opskit.yaml` of a repository you did not write, and of any change an agent proposes. ADR-0009 makes the rules that replace `unparsed-shell` and `indirect-shell-exec` not disableable, and [ADR-0008](docs/adr/0008-remote-approval-queue.md) plans to pin changes to this file to a human at a terminal; neither is built yet, and the other rules stay disableable.
8. **Secret reads through the shell are caught for a fixed list of commands.** For shell commands, `secret-file-access` checks the arguments of readers such as `cat`, `head`, `tail`, `grep`, `sed`, `awk`, `jq`, `base64`, `xxd`, `cp`, `curl`, `tar` and the common interpreters, and any `<` redirection from a secret file. `cat .env` is denied. `sort .env`, `nl .env`, `dd if=.env`, `cut -d= -f1 .env` and `diff .env /dev/null` are allowed, because those commands are not on the list. A harness tool that is given a file path (a read or write tool) is checked for every path. A secret file is recognised by its name, by `extra_secret_paths`, and by following links to it; a secret kept under an ordinary name is not seen.
9. **The guard's other files are not protected yet.** The floor protects the override-token files. The trust ledgers (`trusted-hooks.json`, `trusted-lifecycle-hooks.json`) and the daemon token are not in its protected-path table, so a shell command or file tool can change them. ADR-0009 lists them as targets; they are not delivered.

If you find a command that gets past the floor, please report it privately as above.

## What is in scope

- Ways to defeat the floor with a plain or lightly disguised command (limits 6 to 9 above are known; a concrete case helps us test the replacement).
- Anything that makes `opskit` write a plaintext secret into a harness config, log or `equip.yaml`.
- Flaws in `opskit upgrade` and the installers: checksum or host verification, archive extraction, replacing the binary.
- Weaknesses in override tokens, the local daemon's authentication, the MCP proxy, or the Cockpit client's authentication handling.
- Config patching that destroys or exposes user data.

Reports that need a determined human at the keyboard, or an agent built to evade the floor (limits 1 to 5), are known limits rather than vulnerabilities, but we still want to hear them if the documentation understates the limit.
