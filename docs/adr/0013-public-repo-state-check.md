# ADR-0013: Public-Repository State Check — Private Files Stay Ignored After Every Sync

- **Status:** Accepted (2026-12-23). Nothing in this ADR is built yet. Slice 1 is built next, after pull request #69 merges.
- **Date:** 2026-12-23. On this date the owner chose a check after every sync over more case-by-case fixes, accepted this ADR, and decided items O1–O5 (Decision record).
- **Scope:** How opskit keeps its private files out of what git would publish *after* a sync has written them:
  - what opskit records about each file it writes;
  - how the block in `.git/info/exclude` keeps a line while its file exists;
  - how machine files are judged in the repository that really holds them;
  - the check that ends every sync, and the second check at commit time;
  - what a person reads and types when a check fails;
  - the slices that build it.

  It extends the public-repository guard (`internal/syncer/publicguard*.go`), the kit.lock ledger (`schema/kit-lock.schema.json`, [ADR-0001](0001-v1-foundation-decisions.md) Decision 4) and `opskit git-gate`.
- **Relates to:** [SECURITY.md](../../SECURITY.md), "What the public-repository guard does not promise".

Claims are marked **VERIFIED** (read in the code, or run on this design's base) or **ASSUMED** (inferred, not observed). Line numbers refer to pull request #69 (`fix/public-guard-disk-names`, head `7a59873`); they drift as slices land.

**Terms, once.**
- **Private source:** a source the guard does not count as public: an overlay, a pack in the config folder, an untracked local file, this machine's MCP servers. An unknown source counts as private.
- **Private file:** a file opskit itself wrote with text from a private source. It is opskit's own copy, never something a person means to put in a pull request.
- **Private word list:** the privacy gate's `private_terms_file`. git-gate judges it at commit, at push and in CI, and its fix is to change the word or to override the gate. This ADR is about private files only; it neither uses nor changes the word list.
- **Work tree:** a checked-out folder of a repository. One repository can have several (`git worktree add`), and they share one `.git/info/exclude`.
- **Public work tree:** a work tree of a repository opskit recognizes as public (Decision 4).
- **Block:** opskit's `# ops-kit (public_repo)` section of `.git/info/exclude`.

---

## Context

### What the guard does today (VERIFIED)

With `public_repo: true`, a sync plans every row. For each one, `publicGuard.judge` decides two things:
- whether the row carries text from a private source (`privateSources`, `publicguard.go:471`);
- whether git could publish the file it writes.

`Apply` then works in this order:
1. it writes the block (`engine.go:131`);
2. it asks one batched `git check-ignore` about the private targets that are left (`confirm`, `publicguard.go:284`);
3. it checks each path part (`place`) and writes.

The block is built from this plan's repository rows (`engine.go:523`) and the stale rows of an adapter that is not installed (`:567`), and from nothing else. Under `projection: committed` the block is removed (`:277`). There is no guard at all unless the repository in play is public (`publicguard.go:112`).

So the guard asks "may this sync write this file?". It never asks "is every private file already on disk still kept out of git?".

### Two kinds of gap

Three reviews in a row each found an ordinary way to publication:

1. **The guard judged a different file from the one written:** a name the file system stores otherwise, a case twin, a link at the target, a home folder under another spelling. Pull request #69 closes the known cases at the writer's seam (`atomicfile.ResolveWriteTarget`).
2. **A later sync changes what git ignores for files it does not write.** The block is rebuilt from the current plan only, so a line can disappear while its private file stays on disk. That happens through:
   - another work tree (the work trees share the block);
   - a prune held back because the person edited the file;
   - a harness switched off;
   - `projection: committed` set later.

   Machine files have the same problem: one that lies in a public work tree is judged only by a sync *of that repository*.

The owner replaced case-by-case fixes with one state invariant. Pull request #69 still ships one special case first (the line is kept when a prune is held back). Slice 1's term 2 (Decision 3) replaces it, so the two do not compete.

### Inventory: what this design reuses (VERIFIED)

| Piece | Where | Used for |
|---|---|---|
| kit.lock entries (`sha256`, `mode`, `adapter`, `managed_keys`, `updated_at`); `version: 1`; `additionalProperties: false` | `schema/kit-lock.schema.json` | the record of what opskit wrote; two new fields |
| `FileLedgerStore.Load` / `Save`, schema-checked both ways | `ledger.go:27`, `:76` | reading every work tree's ledger, and the machine ledger in git-gate |
| A protected prune and a CAS conflict keep the ledger entry; an entry leaves only with its file | `engine.go:164`, `:206-243`, `:634` | the ledger as a full record |
| `repos.Git`: `Index` and `CheckIgnore`, one process each, bounded; every failure counts as published | `repos/tracked.go` | every git question of the sync; no new git command |
| `publicGuard`: `judge`, `ask`, `locate`, `insideDir`, `place`, `walk`, `privateSources`, `refusalTexts`, `RefusalLines` | `publicguard*.go` | the closing check and its texts |
| `harness.Origin*` codes (`overlay`, `config-pack`, `local`, `external`, `repo-config`) | `harness/adapter.go:60-65` | the source kinds stored in kit.lock |
| `EnsureRepoExcludes`, `excludeLine` (anchored, escaped) | `exclude.go` | the block; only its input changes |
| `repos.ResolveGitCommonDir`, pure Go | `repos/gitdir.go` | finding the other work trees |
| `WriteAtomic` with CAS; `RemoveAtomic` with backups | `atomicfile.go` | CAS on the exclude write; `--remove-private` |
| `internal/filelock` (released when the process ends) | used today by approvals and the daemon | the sync locks |
| `refuse_private`, `sync_refused`, `--all` status `refused` | `types.go`; `cmd/opskit/sync.go:216-227`, `:532` | the closing check's failures; no new action kind |
| git-gate pre-commit: staged paths from one `git diff --cached --name-status --no-renames -z`; a refusal when the word list cannot be loaded | `gitgate/gitgate.go:114-131`, `:522` | the commit-time check (Decision 6) |
| git-gate pre-push and CI: `rev-list --objects` gives each pushed blob's path | `gitgate/rangescan.go:200` | the same check at push |
| `opskit git-gate trust`: human-only (a terminal, no agent parent, a typed `yes`); the floor refuses it to agents (`override-tamper`); approvals per repository in the trust ledger | `cmd/opskit/gitgate.go:42`, `:239`; `gitgate/trust.go:36` | the handover of a file to the person |
| doctor `sync.drift` and `gitgate.hooks`, with mechanism states | `doctor/checks.go:97`; `doctor/gitgate_check.go:30` | the new doctor checks |

Measured on this Windows PC, under load, with Git for Windows 2.53 (VERIFIED):
- `git check-ignore`: 44–47 ms for 2 paths, 60 ms for 50;
- `git ls-files`: 37 ms.

Also VERIFIED in a scratch repository: git reports a tracked file as matching no rule, even when an exclude line names it, and a `.gitignore` negation outranks `.git/info/exclude`.

---

## Decision 1 — The invariant, and where it is enforced

**Invariant.** *When `opskit sync` ends, every private file recorded by a kit.lock or by this sync's plan that exists in a public work tree is not in that work tree's index and is ignored there by a positive rule; so is every declared folder (Decision 3) there. If one is not, the sync exits 1 with a refusal naming it.*

A reviewer tests it with a real repository. After any sequence of syncs and ordinary changes, `git status --porcelain --ignored` shows `!!` for every recorded private file, or the last sync exited 1 naming the ones that do not.

**Where.** A closing step of `Engine.Apply`, after the last write. Every caller that writes goes through it: `opskit sync` in every mode, each pass of `--all`, `opskit local add`, `opskit adopt --sync`, and the sync a fleet change runs. `Plan`, `--dry-run`, `--check` and doctor predict it. No flag turns it off, and `--force` does not pass it. Decision 6 adds a second line at commit time.

Rejected:
- more per-write patches: each one closes a single trigger;
- a check in doctor only: it reports after the fact;
- a commit-time hook *instead of* the sync check: a hook can be absent or skipped, and it does not keep the copies ignored for `git add -A`.

## Decision 2 — What opskit records about each file

**Fields.** Two optional fields per kit.lock entry, set from `privateSources` for every row the guard classifies:
- `private` (boolean);
- `sources`, written only when `private` is true: an array of source codes. The codes are the existing `harness.Origin*` strings (`overlay`, `config-pack`, `local`, `external`, `repo-config`), plus `machine-mcp`, `include` and `unknown`.

Where they are written:
- **Repository rows**, only in a public work tree. No new git process: the guard already has the index it needs.
- **Machine rows**, in every sync. They are judged from the bundle alone, with no git. A machine document that would need a repository's index to count as public counts as private.
- **A repository that is not public** gets neither field, so a committed kit.lock there stays byte for byte as it is.

`lockEntryEquivalent` compares both fields, so the first sync after an upgrade records them once.

**Reading an entry.**

| `private` | Untracked in a public work tree | Tracked in a public work tree |
|---|---|---|
| `true` | must be ignored | refused: git tracks a private file |
| `false` | no check | no check |
| absent (an older version wrote it) | must be ignored (counts as private) | no check |

**Why an absent field is not "private" for a tracked file.** Most existing rows with public text are tracked files (`AGENTS.md`, the `CLAUDE.md` pointer). git reports a tracked file as matching no ignore rule, so treating unknown as private would refuse every one of them, and no ignore line could fix a tracked file anyway. Since the guard exists, a write from a private source into a tracked file is refused before it happens. A row the plan still emits gets its fields in the same sync, so the unknown set shrinks to rows no plan emits any more.

**When a ledger loses an entry.** It does so only:
- with the file itself;
- when the person deletes kit.lock;
- when kit.lock cannot be read.

For the last two cases, the block's kept lines are the second record (Decision 3). A file named by a kept line with no ledger entry counts as unknown.

**A person who publishes such a file on purpose** runs one human-only command, which the refusals print: `opskit git-gate trust --publish <file>`. It uses the consent that `git-gate trust` already has: the three human checks, the floor's refusal to agent calls, and a record per repository in the trust ledger. While the approval stands, opskit treats the file as the person's:
- it stops writing the file;
- it drops the ledger entry and leaves the file as it is;
- the file's line leaves the block;
- neither check asks about it again.

`preserve_paths` alone releases nothing. It can come from `.opskit.yaml` or from the overlay (`overlay.go:454`), and an agent can write either silently. A preserved path is still not written, as today, but it keeps its record and its checks.

Rejected for the handover:
- `preserve_paths`: no consent;
- `--force`: it overwrites edits;
- a new human-only verb: `git-gate trust` is already on the floor's list.

**Older versions (O2).** The fields are optional, and `version` stays `1`. An older opskit fails its schema check on them and stops before writing anything (VERIFIED by reading: `ledger.go:43`; `engine.go:398-416`). The owner accepted this on 2026-12-23: upgrade every machine first, and do not downgrade.

Rejected for the record:
- a separate register of private files: a second record that drifts from the ledger when a sync is interrupted;
- deriving privacy from the current plan: that is the knowledge that gets lost;
- searching file text: the guard decides by structure;
- `version: 2`: older versions fail just the same;
- labels in plain words instead of codes: wording changes.

Source kinds were first rejected as labels. They are kept as codes for O5's list: the rows a person most needs to see are the ones no plan emits any more, and only a stored code can name their source.

## Decision 3 — The block: no line is dropped while its file exists

**Built from.** The fixed lines as today (`.opskit/kit.lock`, the local-authored folders, `.opskit-tmp-*`), plus the union of:

1. this plan's repository rows;
2. every key of this work tree's ledger;
3. every key of every other work tree's ledger. They are found through `<common>/worktrees/*/gitdir`; the main work tree is the folder above a common folder named `.git`;
4. every path line of the block on disk whose file exists in some work tree;
5. **declared lines** (below), and the lines Decision 5 adds for machine files.

A path line leaves the block only when every work tree is known and none holds its file. If a work tree cannot be found (a bare repository, a separate git folder) or its ledger cannot be read, its lines stay, and the output carries a warning.

Term 2 covers the held-back prune and the harness switched off. Term 3 covers another work tree. Term 4 covers a lost ledger, and on the first sync after an upgrade it repairs a block that an older version shrank. None of the terms needs the `private` field.

**Cost, and when the bytes change.**
- Term 3: one kit.lock read per other work tree (30 work trees, 30 reads), and no git.
- Term 4: a `stat` only for a line no ledger records, which is normally none.

The block's bytes change only when a line is added or dropped. A line is added when a row is planned for the first time in any work tree (a new skill, agent or rules file), or by the repair after an upgrade. A line is dropped when no work tree holds its file any more. Lines are paths relative to the work tree, so a re-sync, or a new work tree with the same plan, writes the same bytes.

**Declared lines.** These are folders opskit is told to keep out of git even though it does not write their contents. The first one is the planned work folder `opskit-workspace/` (a later slice, Decision 11). A declared line is written as the folder itself (anchored, ending in `/`). It is never dropped while the folder exists in any work tree, under any `projection`, and also not after the declaration is taken away. It is not a ledger entry.

**`projection: committed`.** With `public_repo: true`, the block is no longer removed while any work tree holds a private file (`private: true`, or unknown and untracked) or a file named by a kept line. It shrinks to those lines, `.opskit/kit.lock` while they exist, and the declared lines. Whether the block exists depends on whether a line is needed, not on the projection alone. The plan's private rows are refused, as today. The owner's standing decision holds: `public_repo: true` with `projection` unset keeps its refusal.

Rejected:
- removing the block under `committed` anyway (today): it publishes the private files and the kit.lock that names them;
- refusing the whole sync under `committed`: no safety gain;
- a union of ledgers only: it misses a ledger that was lost or cannot be read;
- a block per work tree: git reads one exclude file per repository.

## Decision 4 — Machine files are judged where the file really lies, from every sync

Every sync that plans machine rows judges each one against the work tree that holds the file the writer writes. That includes the default sync, `--machine-only`, the machine pass of `--all`, and a sync in any repository or in none.

1. Resolve the target with `atomicfile.ResolveWriteTarget`, the writer's own function.
2. Walk up from the resolved file, following links and junctions as `insideDir` does, to the first folder that holds a `.git`. The answers are kept per folder. If no such folder exists, no work tree holds the file and nothing is asked.
3. That work tree is **public** when its `.opskit.yaml` says `public_repo: true`, or when this machine's `repos.json` records it as public. An overlay cannot declare `public_repo`: the `repo.yaml` schema has no such key and refuses unknown keys (VERIFIED, `schema/repo-override.schema.json`).
4. A machine row in a public work tree is judged by that work tree's guard and covered by its closing check. Decision 5 adds its ignore line.

**Cost.** `stat` calls only (ASSUMED a few ms for 200 rows; slice 3 counts them). git runs only in a public work tree the sync actually reaches. An ordinary setup reaches none.

Rejected:
- `.opskit.yaml` only: misses a root that this machine recorded as public;
- `repos.json` only: a dotfiles repository is often never enrolled;
- `git rev-parse` per folder: one process for what a `stat` answers;
- treating every repository as public: not honest about what opskit knows.

## Decision 5 — The closing check, and repair before removal

**Which files.** For each public work tree the sync touched (the one in play, each one a machine row resolved into, and each other work tree whose shared exclude file this sync rewrote):
- every ledger entry with an existing file, read by Decision 2's table;
- every private row of this plan whose file exists, including a refused row whose file an earlier sync wrote;
- the files named by kept lines that no ledger records;
- opskit's temporary files beside those files;
- every declared folder, asked as the folder itself.

Each name is first checked against its folder's listing (`walk`, with no git). Then one `git check-ignore` runs in that work tree, using the index the guard already loaded.

**Other work trees.** One `check-ignore` each, over their `private: true` files and with no `Index`. Their unknown entries are left to their own sync.

Rejected for the scope:
- checking every work tree on every sync: about 1.5–2 s with 30 work trees, for a state the retention rule already keeps;
- never checking them: the retention rule would go unmeasured.

The check is its own process after the last write. Folding it into the check before writing is rejected: its correctness would rest on an argument instead of a measurement.

**git processes per sync.**

| Setup | Today | With this design |
|---|---|---|
| a private repository, home in no public work tree | 0 | 0 |
| a public repository, nothing private | 0–1 | the same (the first sync after an upgrade may add 1 + 1) |
| a public repository with 50 private files | 2 | 3 |
| the same, the block changed, 2 other work trees with private files | 2 | 5 |
| the same, 30 work trees, on the sync that adds or drops a line | 2 | 32 (about 1.5–2 s); every other sync 3 |
| `--all`, 10 repositories, 3 of them public with private files | 6 | 9 |

Tests assert the number of calls through `repos.Git`, never time. A git that does not answer counts as published.

**Repair first: what the same sync fixes without a person.** Each of these keeps or adds an ignore line and removes nothing:
- a dropped or missing block line (Decision 3);
- the block kept under `committed`;
- the ignore line of an untracked private machine file in a public work tree (decided here).

For that machine file, opskit adds the file's anchored line to that repository's block, under that repository's lock, before the write. Its term 4 keeps the line while the file exists. Reasons:
- the line removes nothing;
- it lives in `.git`, which git never publishes;
- it names one file;
- the person's own rules still decide, so a negation still refuses.

Today's rule that the block never lists machine files goes. Rejected: asking the person to edit `.git/info/exclude` (a file inside git a non-developer should not need), or adding a broad pattern line (it hides more than opskit's files).

**What remains is reported.** Those cases are: a rule of the person's that un-ignores the file, a tracked private file, a declared folder that is not ignored, a name stored otherwise, and git not answering. Each becomes a `refuse_private` row. The sync prints them grouped and exits 1 with `sync_refused`.

The exit reports a state and undoes nothing. Every write of that sync is kept, and a second run with nothing changed reports the same refusals. Under `--all`, the other repositories are synced as usual, and the run ends with `sync_failed` (`sync.go:532`). A refusal never says "nothing was written" when the file exists.

Each refusal leads with the repair. Removal comes only as the last sentence:

- *A rule un-ignores a private file:*
  > refused: .claude/skills/notes/SKILL.md is opskit's private copy of a skill from the overlay, and git would publish it now in this public repository (public_repo: true): the rule at line 1 of .gitignore tells git not to ignore it. Fix: remove or narrow that rule (line 1 of .gitignore); then run `opskit sync`. If you want to keep the rule, run `opskit sync --remove-private` in your own terminal instead: it takes out only opskit's copy, the skill in the overlay is untouched, and `opskit sync` writes it again once git ignores that path.
- *A tracked private file:*
  > refused: git tracks dot/codex/config.toml in the public repository at ~/dotfiles (public_repo: true), and it holds opskit's private copy of this machine's MCP servers, written through the link ~/.codex/config.toml; your next commit would publish it. Fix: in that repository run `git restore dot/codex/config.toml`, then replace the link ~/.codex/config.toml with a plain file and run `opskit sync`. If you mean to publish this file, run `opskit git-gate trust --publish dot/codex/config.toml` in your own terminal instead.
- *`projection: committed`, with private files from an earlier sync:*
  > refused: projection: committed tells opskit not to keep .claude/skills/notes/SKILL.md out of git in this public repository (public_repo: true), and it would hold text from the overlay, so nothing was written. Private files an earlier sync wrote stay out of git until they are gone. Fix: set projection: local in .opskit.yaml; then run `opskit sync`. If you want committed, run `opskit sync --remove-private` in your own terminal: it takes out only opskit's copies, the overlay is untouched, and they come back if you switch to local.
- *A declared folder that is not ignored* (nothing is offered for removal: its contents are people's and agents' work):
  > refused: opskit-workspace/ is the work folder opskit keeps out of git, but git would publish it in this public repository (public_repo: true): the rule at line 3 of .gitignore tells git not to ignore it. Fix: remove or narrow that rule; then run `opskit sync`.
- *git did not answer:* today's `kindGitSilent` text.

**Removal: only when a person types it (O4).** `opskit sync --remove-private` is human-only, with the same three checks as `git-gate trust`. It lists the files and asks for `yes`, and the floor refuses it to an agent's tool call (`override-tamper`). It removes a file only when all of these hold:
- opskit wrote the file (a ledger, a planned private row, or a kept line names it), or it is an opskit temporary file;
- the file is not tracked, and it is not reached through a link;
- the sync lock is held;
- if the file was edited, it is first backed up into `<data>/backups`, and only when that folder is in no public work tree; otherwise the file stays.

opskit removes nothing at any other time, its own temporary files included (the `.opskit-tmp-*` line keeps them ignored).

Rejected: removing unedited files automatically, which goes against the owner's rule (O4); text only, which means many steps for a person who is not a developer.

**Syncs nobody watches.** The kit has no automatic caller of `Engine.Apply` (VERIFIED by grep). Every caller runs because a person or an agent ran a command. `upgrade` runs only `sync --dry-run`, and the daemon never syncs. A sync still runs unwatched in two ways:
- an agent's tool call at session start; two agents starting in two work trees at once is the ordinary case;
- a repository's own `session_start` lifecycle hook. A failing one is a warning, and the session starts (`hookrt/lifecycle.go:409-411`).

Neither a refusal nor `sync_busy` may break a session start or a hook, and neither does: both are a normal exit 1 with a reason. To reach a person who never saw it, the closing check records its result per root in `repos.json` (`state_check`). The session-start context then names the repository and `opskit doctor`, and `sync.public_state` reports the result until a later sync clears it.

## Decision 6 — A second line at commit time (O3)

The owner decided on 2026-12-23 that publication happens at `git add`, commit and push, so that is where a person expects protection. The sync check alone would report a file staged on purpose, or exposed by a rule changed between syncs, only at the next sync. So `opskit git-gate` checks too.

**Pre-commit.** In a repository whose `.opskit.yaml` says `public_repo: true`, the gate refuses a commit that stages either of these:
- a path a ledger records as `private: true`;
- a path with an absent field that the commit adds (status `A`, so it was untracked before).

A file handed over with `git-gate trust --publish` is skipped.

What it reads:
- this work tree's `.opskit/kit.lock`;
- the machine ledger, for entries whose resolved file lies in this work tree (`stat` only);
- the trust ledger.

It reuses the staged paths and their status letters from the gate's existing `git diff --cached --name-status --no-renames -z` (`gitgate.go:522`). So it adds **no git process**.

> git-gate pre-commit blocked .claude/skills/notes/SKILL.md: it is opskit's private copy of a skill from the overlay, and this repository is public. Fix: unstage it with `git restore --staged .claude/skills/notes/SKILL.md`. If you mean to publish it, run `opskit git-gate trust --publish .claude/skills/notes/SKILL.md` in your own terminal first.

There is no override token: the handover is the one way through.

**A ledger that cannot be read** blocks the commit, which fails closed. The text says that git-gate cannot tell which staged files are opskit's private copies, and that `opskit sync` reports what is wrong. This follows the gate's own precedent: an unusable word list refuses (`gitgate.go:128-131`). A commit in a public repository is the publication step, so failing open there would undo the point. A missing ledger is empty, not an error.

**Pre-push** compares the paths of the pushed blobs against the same ledgers. The scan's `rev-list --objects` already yields those paths (`rangescan.go:200`), so it adds no process. **CI cannot do this.** A public repository's kit.lock is never committed (the block keeps it out), and a CI runner has no machine ledger. CI keeps the private word list only.

**What this line is not.** It exists only where the hooks are installed. It sees paths, not content, so a private file renamed or copied under another name passes it (the word list still applies). It does not replace the sync check, which keeps the files ignored for `git add -A`.

Doctor's `gitgate.private_files` reports:

| State | When |
|---|---|
| `absent` | the repository is not public, or the hooks are not installed |
| `present-inert` | installed, but a ledger cannot be read or the hooks path is not opskit's |
| `armed` | installed in a public repository with no private files recorded |
| `live` | installed, with private files recorded: the gate refuses each if staged |

## Decision 7 — The writer checks the path the guard judged

The closing check catches a file written under another name only after the fact. As the last slice, `atomicfile.WriteOptions` gains an expected resolved target: a value, not a callback, because `atomicfile` must not know the syncer. The engine passes it for a private row. `WriteAtomic` refuses when its own `ResolveWriteTarget` result is not that file. The comparison uses the folder's identity and the exact leaf name, never spelling.

The check adds no git process and costs other writers nothing. It does not replace `walk` (plan must predict without writing) or `place` (the write must create and check parts). Rejected: deferring it to a later ADR.

## Decision 8 — What `--check`, `--dry-run` and doctor report

**Plan modes.** `Plan`, `--dry-run` and `--check` ask the closing check's questions against the disk. A recorded file that the rendered block would name counts as covered unless a negation decides, the same leniency `ask(predict)` uses today. `--check` exits 1 on a predicted refusal. Plan may differ from the sync only in the safe direction.

**Doctor `sync.public_state`**, read-only:
- `absent`: no public work tree is involved.
- `present-inert`: one is involved, but git, a ledger or the exclude file fails. Status fail, with the cause.
- `armed`: one is involved, with no private files recorded.
- `live`: the check ran now and every private file is untracked and ignored. Status pass.

A file git would publish now, and a refusal recorded in `repos.json`, are status fail with the refusal's text.

**The visible list (O5).** For each repository, `sync.public_state` lists the files recorded as opskit's private files: the path, the scope and the source kind (overlay, config-folder pack, local files, this machine's MCP servers, external, unknown). It shows names only, never content. Its JSON form is `details.private_files`, with one object per file:

```json
{"work_tree": "<root>", "path": "<slash path>", "scope": "repo|machine", "sources": ["overlay"], "state": "ignored|not_ignored|tracked"}
```

So a Cockpit screen can show the same list later, in a later slice that is not in this ADR.

`sync.drift` keeps its meaning; its text "nothing was written there" changes where the refused file exists.

## Decision 9 — SECURITY.md afterwards

Once the slices land, the public-repository section promises Decision 1's invariant and Decision 6's commit check, and its limits shrink to:

1. **Another process during a sync:** a program that renames a folder or changes ignore rules between opskit's checks and its writes.
2. **What a person does with git where the hooks are absent or skipped** (`--no-verify`, `git add -f` and a commit): the next sync or `opskit doctor` reports it.
3. **Renamed or copied content:** the commit check sees paths, not text.
4. **Repositories opskit cannot recognize as public:** no `public_repo: true` in the `.opskit.yaml` and no public entry in `repos.json`. This includes a file the repository reaches through a junction inside it, and a home folder on a drive letter mapped into a repository.
5. **A record removed by hand:** a kit.lock deleted and the block line removed.
6. **Plan and sync can differ** about what does not exist yet (today's limits 2 and 3), only in the safe direction.
7. **The data folder inside the repository:** ignore the whole folder (today's limit 4).

Today's limit 1 goes: machine files are no longer judged only by a sync of their repository.

## Decision 10 — Failure and concurrency

- **Two syncs at once.** Every writing sync takes two `internal/filelock` locks, in this order:
  1. one in the data folder;
  2. one per repository, `opskit-sync.lock` in the common git folder.

  It holds them from planning to the closing check. A second sync waits up to a bound (a named constant the slice sets; tests inject zero and assert the state). Then it exits 1 with `sync_busy`, having written nothing. The locks end with the process, and plan modes take none.

  Rejected: CAS alone, which detects a lost update but cannot order two syncs; no lock, which is today's lost update.
- **The exclude file changed under opskit:** the block write uses CAS (`ExpectedSHA256` of the bytes read). A change stops the sync before any file is written.
- **An interrupted sync:** the block is written first, and both kit.lock files are saved after the loop even after an error (VERIFIED, `engine.go:259-272`). A file written but not yet recorded keeps its line (term 4), and the next plan emits its row again.
- **An exclude file that cannot be read or written:** planning fails before any write, and the closing check fails closed.
- **Windows:** junctions are followed (`ModeIrregular`, `os.Readlink`). Letter case and 8.3 names are decided by `os.SameFile`. Git writes worktree `gitdir` paths with forward slashes (VERIFIED); they are cleaned before use.
- **macOS:** `/private/var` and `/var` are one folder by identity. Case and Unicode forms are covered by today's `walk` rules.
- **Linux:** case-sensitive. Nothing here depends on the system beyond what the walk handles.

## Decision 11 — Delivery

Each slice is one pull request with its own independent review. Every test:
- builds real repositories (`git init`, `git worktree add`);
- asserts what git reports (`git status --porcelain --ignored`, `git add -A --dry-run`) and the number of calls through `repos.Git`;
- never times anything;
- includes a negative control: the test fails with the slice's check removed.

| Slice | What | Proof | Ships alone |
|---|---|---|---|
| 1 | Block terms 1–4; machine ignore lines left to slice 3; the locks with `sync_busy`; CAS on the exclude write | one test per trigger (a second work tree, a held-back prune, a harness switched off), a lost ledger, the repair of an older block, a held lock refuses | yes, with no schema change |
| 2 | `private` and `sources`; the closing check for the work tree in play; the texts in their repair-first order; `committed` keeps the lines; `state_check` in `repos.json` | fields recorded right; unknown tracked is not refused, unknown untracked is; a later negation is refused with the new text; `committed` set in `.opskit.yaml` and in an overlay keeps the files and kit.lock ignored | after 1 |
| 3 | Machine files from every sync, and their added ignore line | a linked dotfile synced from another repository, `--machine-only`, `--all` and no repository is kept ignored or refused; links into a private repository ask no git | after 2 |
| 4 | Commit and push check (Decision 6), with doctor `gitgate.private_files` | staging a private file is blocked with no extra git process (counted); an unknown tracked file is not blocked; an unreadable ledger blocks; a handed-over file passes; pre-push catches a commit made without the hook | after 2 |
| 5 | `--remove-private` (human-only) and `git-gate trust --publish` | an agent tool call of either is refused by the floor; each removal condition holds; `preserve_paths` alone releases nothing | after 2 |
| 6 | Plan prediction; doctor `sync.public_state` with its list and JSON | each state reached; `--check` exits 1 before the sync would; the list shows names and source kinds, never content | after 2 |
| 7 | The writer's expected target (Decision 7) | a redirected target is refused; other writers are unchanged | any time |

The text of SECURITY.md, the README and the architecture note changes in the slice that makes each sentence true.

**Later, not in this ADR:**
- **The declared work folder** (`opskit-workspace/` and its subfolders) builds on slices 1 and 2. It decides whether repositories that are not public check the folder too. So that it stays small, this design must not:
  - make ledger entries for files opskit did not write;
  - list or classify the folder's files;
  - let a prune or `--remove-private` touch the folder;
  - tie the block to the projection alone.
- **The Cockpit's screen** for the list in Decision 8.

**Release notes must say:**
- upgrade every machine first, and do not downgrade: an older opskit cannot read the new kit.lock;
- a sync can exit 1 for a file an earlier sync wrote, and each refusal starts with its repair;
- a commit that stages one of opskit's private files is blocked in a public repository;
- syncs of one repository run one at a time, and `sync_busy` means "run it again".

**Not built:**
- a text scanner (the word list covers text);
- a second register of private files;
- a watcher between syncs;
- the commit check instead of the sync check;
- removal without a person;
- other ways to mark a repository public;
- per-harness exceptions.

---

## Decision record (owner, 2026-12-23)

- **O1:** the ADR is accepted, and slice 1 follows pull request #69.
- **O2:** no downgrade: optional fields, `version: 1`. Rejected: a separate file.
- **O3:** a commit-time check as well as the sync check. Rejected: the sync check alone.
- **O4:** repair first, and removal only when a person types it. Rejected: automatic removal.
- **O5:** doctor shows a list of the private files with their source kinds. Rejected: the list without stored kinds.

Engineering rulings, same date:
- other work trees are checked only when the block changed;
- the closing check is its own process;
- two locks in a fixed order, with CAS on the exclude write;
- the writer check is the last slice;
- a work tree is public when its `.opskit.yaml` or `repos.json` says so.

## Greenfield against precedent

The clean greenfield answer would be that opskit never writes a private file inside a work tree. The harnesses do not allow it: several read skills, rules and settings only from fixed places in the repository. The chosen answer is a state invariant over what opskit wrote, checked by git after every sync and again at commit.

It keeps what local precedent does well:
- git decides what is ignored;
- one batched `check-ignore`;
- the block in `.git/info/exclude`;
- the ledger as the record of what opskit owns;
- the gate's staged-path scan.

It changes what precedent got wrong: what the block is built from, and when the check runs.

## Consequences

- One sentence a reviewer can test replaces a growing list of triggers.
- kit.lock gains two optional fields, and older versions cannot read the new files.
- A public repository with private files costs one more git process per sync. The commit check costs none.
- Syncs of one repository run one at a time.
- A person who meets a refusal reads the repair first. Nothing is removed unless they type the command.
