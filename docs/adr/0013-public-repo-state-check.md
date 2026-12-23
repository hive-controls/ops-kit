# ADR-0013: Public-Repository State Check — Private Files Stay Ignored After Every Sync

- **Status:** Proposed. Nothing in this ADR is built yet.
- **Date:** 2026-12-23 (the owner chose "a check after every sync" over more case-by-case fixes on this date)
- **Scope:** How `opskit sync` keeps private text out of what git would publish *after* it has written it: what opskit records about each file it writes, how the ignore block in `.git/info/exclude` is built so that no line disappears while its file exists, how machine files are judged against the repository that really holds them from every sync, the check that ends every sync, what a person reads and types when it fails, and the slices that build it. It extends the public-repository guard (`internal/syncer/publicguard*.go`) and the kit.lock ledger (`schema/kit-lock.schema.json`) of [ADR-0001](0001-v1-foundation-decisions.md) Decision 4.
- **Relates to:** the guard's promises and limits in [SECURITY.md](../../SECURITY.md) ("What the public-repository guard does not promise"), and the privacy gate in `opskit git-gate` (what a push publishes), which this ADR leaves as it is.

Claims are marked **VERIFIED** (read in the code, or run on this design's base) or **ASSUMED** (inferred, not observed). Line numbers refer to the guard as it stands in pull request #69 (`fix/public-guard-disk-names`, head `7a59873`), the base this design builds on; they drift as slices land.

Terms, once: a **private source** is any source the guard does not count as public (an overlay, a pack in the config folder, an untracked local file, this machine's own MCP servers; unknown counts as private). A **private file** is a file opskit wrote with text from a private source. A **work tree** is a checked-out folder of a git repository; one repository can have several (`git worktree add`), and they share one `.git/info/exclude`. A **public work tree** is a work tree of a repository opskit recognizes as public (Decision 4). The **block** is opskit's `# ops-kit (public_repo)` section of `.git/info/exclude`.

---

## Context

### What the guard does today (VERIFIED)

With `public_repo: true`, a sync plans every row, and `publicGuard.judge` decides for each row whether its text comes from a private source (`privateSources`, `publicguard.go:471`) and whether git could publish the file it writes (tracked, a link on the way, a nested repository, a name the file system stores otherwise). `Apply` then writes the block (`engine.go:131`), asks git once about every private target that is left (`confirm`, one batched `git check-ignore`, `publicguard.go:284`), creates and checks each path part (`place`) and writes. The block is rendered from this plan's repository rows (`engine.go:523`) plus stale ledger rows of an adapter that is not installed (`engine.go:567`), and nothing else (`exclude.go:41-76`). Under `projection: committed` the block is removed whole (`engine.go:277`, `cleanupRepoExcludeBlock`). A guard exists only when the repository in play is public (`publicguard.go:112`).

So the guard's model is "judge each write of this plan". It answers "may this sync write this file?". It never asks "is every private file already on disk still kept out of git?".

### Two kinds of gap

Three independent reviews of the guard in a row each found an ordinary way for private text to reach what git would publish. They fall into two kinds:

1. **The guard judged a different file from the one written** (a name the file system stores otherwise, a case twin, a link at the target, a home folder reached under another spelling). Pull request #69 closes the known cases one by one, at the seam the writer uses (`atomicfile.ResolveWriteTarget`).
2. **A later sync changes what git ignores for files it does not write.** The block is rebuilt from the current plan only, so a line can disappear while its file stays on disk with its private text: through another work tree of the same repository (they share the block), a prune that keeps a file because the person edited it, a harness switched off, or `projection: committed` set later. The sync reports success, or a refusal that says nothing was written, and the file is now publishable. Machine files have the same problem in another form: a machine file that lies in a public work tree (a home folder that is a repository, a dotfile linked into one) is judged only by a sync *of that repository*, and every other sync writes it unjudged.

Case-by-case fixes close the second kind one trigger at a time and leave the next trigger open. The owner decided to replace them with one state invariant, checked after every sync. Pull request #69 still ships one small special case first (the exclude line is kept when a prune is held back); slice 1's term 2 (Decision 3) replaces it, so the two do not compete.

### Inventory: what this design reuses (VERIFIED)

| Piece | Where | Used for |
|---|---|---|
| kit.lock entries: `sha256`, `mode`, `adapter`, `managed_keys`, `updated_at`; `version: 1`; `additionalProperties: false` on the lock and on each entry | `schema/kit-lock.schema.json`; `formats.KitLockEntry` | the record of what opskit wrote; one new field (Decision 2) |
| `FileLedgerStore.Load` / `Save`: schema-validated on both sides | `ledger.go:27`, `:76` | reading this and other work trees' ledgers |
| The 3-way decision and the stale-entry prune; a protected prune and a CAS conflict leave the ledger entry in place; an entry leaves the ledger only when its file is removed or already gone | `engine.go:117-246`, `:548-690` | the ledger as a complete record of files opskit still owns |
| `repos.Git`: `Index` (`git ls-files --cached -v -z`) and `CheckIgnore` (`git check-ignore -v -n -z --stdin`), one process each, bounded by a timeout; every failure counts as published | `repos/tracked.go` | every git question in this design; no new git command |
| `publicGuard`: `judge`, `confirm`/`ask`, `locate`, `insideDir` (finds the root by file identity, follows links and junctions), `place`, `walk`, `privateSources`, the refusal kinds and the one text table `refusalTexts`, grouping (`RefusalLines`) | `publicguard*.go` | the closing check runs inside the same guard type and reuses its text table |
| `EnsureRepoExcludes`, `renderPublicRepoExclude`, `excludeLine` (anchored, escaped lines), the `.opskit-tmp-*` line | `exclude.go` | the block; only its input changes |
| `preserve_paths`: a matching repository row is skipped before planning, so its ledger entry is then pruned like a stale one | `engine.go:470` | unchanged; a kept, edited file stays recorded |
| `repos.ResolveGitDir` / `ResolveGitCommonDir`, pure Go | `repos/gitdir.go` | finding the other work trees (`<common>/worktrees/*/gitdir`) |
| `atomicfile.ResolveWriteTarget`, `WriteAtomic` with CAS (`CheckCAS`, `ExpectedSHA256`), `RemoveAtomic` with backups into `<data>/backups` | `atomicfile/atomicfile.go` | the exclude write gains CAS; the one-step fix removes with backup |
| `internal/filelock` (`flock` on unix, `LockFileEx` on Windows; released when the process ends) | used today by approvals and the daemon only | the sync lock (Decision 9) |
| `refuse_private` rows, exit 1 with `sync_refused`, `--check` exits 1 on a refusal, `--all` status `refused` | `types.go`, `cmd/opskit/sync.go:216-227`, `:452`, `:494` | the closing check's failures are `refuse_private` rows; no new action kind for clients |
| doctor `sync.drift` (plans in check mode, reports `live`/`armed`/`present-inert`) | `doctor/checks.go:97` | the model for the new doctor check |

Measured on the Windows PC this ADR was written on, under load: one `git check-ignore` over 2 paths took 44-47 ms, over 50 paths 60 ms; one `git ls-files --cached -v -z` took 37 ms (VERIFIED, Git for Windows 2.53). git reports a tracked file as matching no rule even when an exclude line names it, and a negation in a `.gitignore` outranks a line in `.git/info/exclude` (VERIFIED in a scratch repository).

---

## Decision 1 — The invariant, and where it is enforced

**The invariant.** *When `opskit sync` ends, every file that a kit.lock or this sync's plan records as holding private text, that exists on disk, and that lies in a public work tree, is not in that work tree's git index and is ignored there by a positive rule, and so is every declared folder (Decision 3) that exists there; if any is not, the sync exits 1 with a refusal that names it.*

A reviewer tests it with a real repository: after any sequence of syncs and ordinary changes (another work tree, a removed skill, a harness switched off, a changed projection, a person's `.gitignore`), `git status --porcelain --ignored` shows `!!` for every recorded private file, or the last sync exited 1 naming the ones that do not.

**Where.** One place: a closing step of `Engine.Apply` in `internal/syncer`, run by the same `publicGuard` type, after the last write of the sync (targets, prunes, both kit.lock files, the block). Every caller that writes goes through `Engine.Apply`: `opskit sync` in all its modes, each pass of `--all`, `opskit local add`, and the commands that sync as a step. `Plan`, `--dry-run`, `--check` and doctor predict it (Decision 7). No caller can skip it, and no flag turns it off; `--force` does not pass it.

**Rejected alternatives.**

- *More per-write checks* (keep the line of a protected prune, keep the lines of other work trees, keep the block under `committed`, each as its own patch). Each closes one trigger and leaves the next unknown one open; the three reviews show the pattern.
- *A check only in `opskit doctor`:* it reports after the fact, only when someone runs it, and does not stop the sync that caused it.
- *A pre-commit hook:* it does not know which files hold text from a private source, and it can be skipped or absent. The sync is where opskit knows what it wrote.

## Decision 2 — How opskit knows a file holds private text

**A field in kit.lock.** Each entry gains an optional boolean `private`. The guard sets it for every row it classifies: `true` when `privateSources` names a source, `false` when it names none. It is written:

- for repository rows, in a public work tree (where the guard runs today; no new git process: the index it needs is the one it already loads);
- for machine rows, in every sync. A machine row is judged by the bundle's machine documents and this machine's MCP servers only; this needs no git process. A machine document whose origin would need a repository's index to count as public counts as private (fail closed).

Repository rows in a repository that is not public get no field. That keeps a committed `.opskit/kit.lock` in a private repository (shared between machines that may run different versions) byte-for-byte as it is today.

`lockEntryEquivalent` compares the field, so the first sync of a newer version records it for every planned row and saves the ledger once.

**Reading an entry.**

| `private` | File untracked in a public work tree | File tracked in a public work tree |
|---|---|---|
| `true` | must be ignored | refusal: git tracks a file that holds private text |
| `false` | no check | no check |
| absent (an older version wrote it, or the repository was not public then) | must be ignored (counts as private) | no check |

A file the person releases (below) leaves the table: opskit no longer records it.

The absent row is how an older ledger fails closed without false refusals. Most existing rows with public text are tracked files (`AGENTS.md`, the `CLAUDE.md` pointer), and git reports a tracked file as matching no ignore rule, so "unknown means private" would refuse every one of them. No ignore line can fix a tracked file anyway. Since the guard exists, a write of private text into a tracked file is refused before it happens. Untracked rows with an absent field are the ones a later sync can expose, so they count as private. A row the plan still emits gets its field in the same sync, before the closing check reads it, so "unknown" shrinks to entries no plan emits any more.

**Files a ledger no longer records.** The ledger keeps an entry while its file exists in every ordinary flow (VERIFIED: a protected prune and a CAS conflict leave the entry; `engine.go:164`, `:634`). It loses one only when the file is removed or already gone, or when the person deletes or replaces `.opskit/kit.lock`, or when a ledger cannot be read. For those last cases the block itself is the second record: a line stays while its file exists (Decision 3), and the closing check treats a file named by a kept line, with no ledger entry, as unknown.

**A person who publishes such a file on purpose.** A person may clean a formerly private skill and commit it. Without a way out, the tracked row of the table would refuse at every sync, forever. The way out is one human-only command, which the refusal prints: `opskit git-gate trust --publish <file>`. It adds no new consent path. `opskit git-gate trust` already runs only for a person at a terminal: standard input is a terminal, no agent program is a parent, and the person types `yes`. The policy floor already refuses it to an agent tool call (rule `override-tamper`). The approval is recorded beside the approved policy settings, in the trust ledger, under the repository's identity (`internal/gitgate/trust.go:36`). While the approval stands, opskit treats the file as the person's:

- it stops writing that path;
- it drops the ledger entry without touching the file;
- the file's line leaves the block;
- the closing check never asks about it again.

The slice may rename the flag; the consent path stays.

`preserve_paths` alone does not release a recorded private file. It can come from `.opskit.yaml` or from the overlay's `repo.yaml` (`overlay.go:454`), and an agent can write either silently. A preserved path is still not written (today's behavior), but the file keeps its ledger entry, its line and its check. Rejected alternatives:

- `preserve_paths` as the release: no consent;
- `--force`: it overwrites edits, and it is not a consent;
- a new human-only verb: `git-gate trust` is already on the floor's list.

**Schema and older versions.** The field is optional, and `version` stays `1`. An older opskit that reads a ledger with the field fails its schema check (`additionalProperties: false`) and stops before writing anything: `load repo ledger: …` or `load machine ledger: …` (VERIFIED by reading `ledger.go:43` and `engine.go:398-416`). That is fail closed, but it means a machine cannot go back to an older opskit without losing its machine ledger; the release notes must say so (Decision 10).

**Rejected alternatives.**

- *Source labels instead of a boolean:* bigger, tied to the labels' wording, and not needed by any refusal.
- *A separate register in the data folder:* a second record of the same keys; it drifts from the ledger when a sync stops between the two saves.
- *Derive privacy again from the current plan:* the failure being fixed is that the plan no longer knows.
- *Search the file's text:* the guard decides by structure (`instructionSources`), and a text search is neither complete nor stable.
- *`version: 2`:* an older opskit fails just the same, with a vaguer message; each entry already says whether it is migrated.

## Decision 3 — The block: a line is never dropped while its file exists

**Built from.** The block holds, as today, the fixed lines (`.opskit/kit.lock`, the local-authored folders where they apply, `.opskit-tmp-*`), plus the union of:

1. this plan's repository rows (as today);
2. every key of this work tree's ledger;
3. every key of every other work tree's ledger, found through `<common>/worktrees/*/gitdir` (each names that work tree's `.git` file) and, for the main work tree, the folder above a common folder named `.git`;
4. every path line of the block as it is on disk whose file exists in some work tree of the repository.

A path line leaves the block only when every work tree of the repository is known and none holds a file at that path. When a work tree cannot be found or its ledger cannot be read, its keys are not dropped: every line it might need stays (term 4 with "exists" read as "cannot be ruled out"), and the sync goes on with a warning in its output. A work tree whose folder no longer exists holds no files.

**Cost, and when the block changes.** Term 3 reads one kit.lock per other work tree: file reads with a schema check, and no git process (30 work trees, 30 reads). Term 4 needs a `stat` only for a line that no ledger records, normally none; at most one per such line per work tree. The block's bytes change only when a line is added or dropped:

- added: a repository row planned for the first time in any work tree (a new skill, agent or rules file), or the repair on the first sync after an upgrade;
- dropped: no work tree holds the file any more.

Lines are paths relative to the work tree. So a re-sync, or a sync in a new work tree with the same plan, leaves the block as it is.

Term 2 already covers the protected prune and the harness switched off; term 3 covers another work tree; term 4 covers a lost ledger and repairs, on the first sync of the new version, a block an older version shrank (any file that still exists gets its line back before the closing check runs). No term needs the `private` field: the block lists every file opskit wrote, as it does today, which costs nothing and keeps the rule one sentence.

**Declared lines.** The block has a named place for a fifth kind of line: a folder opskit is told to keep out of git, though opskit does not write what is in it. The first one is a planned work folder, `opskit-workspace/` at the top of every enrolled repository, which agents and people write and which is private by definition; a later slice declares it (Decision 10). A declared line follows the same rule as a private file's line, more strictly: it is written as the folder itself (anchored, ending in `/`), and it is never dropped while the folder exists in any work tree of the repository, under any `projection`, `committed` included, and also after the declaration is taken away. So the block's presence is decided by whether any line is needed, not by the projection alone: under `committed` it shrinks to the private files' lines, `.opskit/kit.lock` while they exist, and the declared lines. A declared line is not a ledger entry and needs none.

**`projection: committed`.** With `public_repo: true` and `projection: committed`, the block is no longer removed while any work tree holds a file that a ledger records as private or unknown and untracked, or that a kept line names. It shrinks to those lines plus `.opskit/kit.lock` (which names them). Private rows of the plan are refused, as today (`kindCommitted`); their reason gains one clause and the fix the one-step command:

> refused: projection: committed tells opskit not to keep .claude/skills/notes/SKILL.md out of git in this public repository (public_repo: true). The content would include text from the overlay, so nothing was written. Files an earlier sync wrote with private text are still here; opskit keeps them out of git until they are gone. Fix: run `opskit sync --remove-private` to take them out, or set projection: local in .opskit.yaml; then run `opskit sync`.

Once no such file exists, the block is removed as `committed` asks. The owner's standing decision holds unchanged: `public_repo: true` with `projection` unset keeps its refusal and its fix line; this ADR does not change what unset means.

**Rejected alternatives.**

- *Remove the block under `committed` anyway* (today). It publishes every private file and the kit.lock that lists them.
- *Refuse the whole sync under `committed` while private files exist.* Blocks the public rows too, for no safety gain: keeping the lines is already safe.
- *Union of ledgers only*, as the third review sketched. It misses a deleted or unreadable ledger, and it cannot repair a block an older version already shrank when that work tree's ledger was lost; term 4 is a few `stat` calls.
- *A block per work tree.* git reads one `info/exclude` per repository; there is no per-work-tree exclude file to write.

## Decision 4 — Machine files: judged where the file really lies, from every sync

**From every sync.** Every sync that plans machine rows (the default, `--machine-only`, the machine pass of `--all`, a sync in any repository or in none) judges each machine row against the work tree that holds the file the writer writes:

1. Resolve the target with `atomicfile.ResolveWriteTarget` (the writer's own function), then find the work tree that holds the resolved file: walk up its folders, following a link or junction on the way as `insideDir` does today, and stop at the first folder that holds a `.git` (folder or file). Answers are kept per folder. No folder found: the file lies in no work tree, and nothing more is asked.
2. **Public** means: that work tree's checked-out `.opskit.yaml` says `public_repo: true`, or this machine's `repos.json` records that root as public. Either is enough (the registry can only add public roots, never remove one). An overlay cannot declare a repository public: its `repo.yaml` schema has no `public_repo` key and refuses unknown keys (`schema/repo-override.schema.json`). So no third source exists to miss. A work tree with neither is not recognized (Decision 8).
3. A machine row in a public work tree is judged by that work tree's guard, exactly as a machine row inside the repository in play is judged today: private text needs the person's own ignore rule there (the block never lists machine files), a tracked file or a link into the work tree refuses, and the closing check covers it.

This replaces "only a sync of the public repository judges machine files". A dotfiles repository whose files are linked into the home folder is judged by a sync in any other repository too.

**Cost.** Finding the work tree costs `stat` calls only: for 200 machine rows in about 30 folders, a few hundred `stat` calls, kept per folder (ASSUMED a few milliseconds; to be measured in slice 3 by counting calls, not by timing). git runs only in a public work tree actually reached; for an ordinary setup (home is not a repository, no dotfile links) that is zero git processes, as today.

**Rejected alternatives.**

- *`.opskit.yaml` only:* misses a root this machine recorded as public whose checked-out file no longer says so.
- *`repos.json` alone.* A dotfiles repository is often never enrolled on the machine, and the registry is written after a sync, so it can be stale.
- *Ask git where the file lies* (`git rev-parse --show-toplevel` from the file's folder). One git process per folder, for a question a few `stat` calls answer.
- *Treat every git work tree as public.* Refuses machine files in every private repository a home folder happens to be; not honest about what opskit knows.

## Decision 5 — The closing check

**Which files.** For each public work tree the sync touched (the one in play, each one a machine row resolved into, and each other work tree of a repository whose shared exclude file this sync rewrote):

- every ledger entry of that work tree (and machine entries resolved into it) whose file exists, read by the table in Decision 2;
- every private row of this plan whose file exists, whatever its action (a refused row whose file an earlier sync wrote is the case the person must hear about);
- every file named by a kept block line that no ledger records (unknown);
- opskit's own temporary files (`.opskit-tmp-` and digits) in the folders of those files, which an interrupted write can leave holding its text;
- every declared folder (Decision 3) that exists in that work tree, asked as the folder itself, the way the backups folder is asked today: a rule that ignores only the files in it is not enough, since git still reads the folder.

For each file, the name is first checked against the folder's listing (`walk`, no git): a file stored under another name than the key is a refusal too. Then one `git check-ignore` over all of them, in that work tree, using the index the guard already loaded. In another work tree (checked only because this sync rewrote the shared exclude file), the check asks only about its `private: true` files, in one `check-ignore` with no `Index`. Its unknown entries are left to that work tree's own sync, and a tracked `private: true` file there is reported as not ignored, which is a refusal anyway. Rejected: checking every work tree on every sync (one process each on every sync, about 1.5-2 s with 30 work trees, for a state the retention rule already keeps), and never checking them (the retention rule would then go unmeasured). A declared folder adds a path to that same process, never a process of its own, and its files are never listed or asked one by one; a file git tracks below it is found in the index already loaded.

**Number of git processes per sync** (a real sync; plan-only modes run the same questions without writing):

| Setup | Today (PR #69) | With this design |
|---|---|---|
| a private repository, home not in a public work tree | 0 | 0 |
| a public repository, nothing private planned or recorded | 0-1 (`Index`, when a source needs it) | the same; 0 `check-ignore` once every entry has its field (the first sync after upgrading may run 1 `Index` + 1 `check-ignore` for unknown entries) |
| a public repository with 50 private files | 1 `Index` + 1 `check-ignore` | 1 `Index` + 1 `check-ignore` (before writing) + 1 `check-ignore` (closing) = 3 |
| the same, and the sync rewrote the exclude file shared with 2 other work trees that hold private files | as above | 3 + 1 per other work tree = 5 |
| the same with 30 work trees, on the one sync that adds or drops a line | as above | 3 + 29 = 32 (about 1.5-2 s on this PC); every other sync 3 |
| `--all` over 10 repositories, 3 of them public with private files, home not in a public work tree | 6 | 9 (machine pass 0; each public pass 3) |

**Time budget.** At most one extra git process per public work tree with private files, plus one per other work tree, only on a sync that changed the shared exclude file. That happens once per new or removed file (Decision 3), not once per sync. On the PC measured above that is about 50-60 ms per process. Tests assert the number of git calls through the injected `repos.Git` (as `TestPublicGuardGitProcessCount` does today), never elapsed time. A git that does not answer within opskit's bound counts as published: the check refuses, it does not pass.

**When it fails, the text is already on disk.** Each failing file becomes a `refuse_private` row; the sync prints every refusal, grouped by cause as today, and exits 1 with `sync_refused`. The exit code reports a state and undoes nothing: every write of that sync is kept: targets, prunes, both kit.lock files, the block. A second run with nothing changed reports the same refusals and writes nothing (idempotent). Under `--all`, that repository's status is `refused`. The other repositories are synced and checked as usual, and the run ends with exit 1 and `sync_failed`, naming the failed count (`cmd/opskit/sync.go:532`). The reason never says "nothing was written" when the file exists; it says the file is there and git would publish it now. The main texts:

- *A rule un-ignores a file opskit wrote:*
  > refused: .claude/skills/notes/SKILL.md already holds private text that an earlier sync wrote, and git would publish it now in this public repository (public_repo: true): a rule at line 1 of .gitignore tells git not to ignore it. Fix: run `opskit sync --remove-private` to take the file out of the repository (a copy goes to opskit's backups folder if you edited it), or remove or narrow that rule; then run `opskit sync`.
- *A machine file in a public work tree with no rule:*
  > refused: ~/.claude/skills/notes/SKILL.md lies in the public repository at ~ (public_repo: true) as .claude/skills/notes/SKILL.md, holds private text an earlier sync wrote, and no rule keeps it out of git. Fix: run `opskit sync --remove-private` to take it out, or add the line /.claude/skills/notes/SKILL.md to that repository's .git/info/exclude; then run `opskit sync`.
- *A tracked file holds private text* (written before the guard existed, through a link, or added by the person):
  > refused: git tracks dot/codex/config.toml in the public repository at ~/dotfiles (public_repo: true), and it holds private text an earlier sync wrote through the link ~/.codex/config.toml; your next commit would publish it. Fix: in that repository run `git restore dot/codex/config.toml`, and replace the link ~/.codex/config.toml with a plain file; then run `opskit sync`. If you mean to publish this file, run `opskit git-gate trust --publish dot/codex/config.toml` in your own terminal instead.
- *A declared folder is not ignored* (no removal is offered: what is in it is the person's and the agents' work, never opskit's):
  > refused: opskit-workspace/ is the work folder opskit keeps out of git, but git would publish it in this public repository (public_repo: true): a rule at line 3 of .gitignore tells git not to ignore it. Fix: remove or narrow that rule; then run `opskit sync`.
- *git did not answer:* the existing `kindGitSilent` text and fix.

**The one-step fix: `opskit sync --remove-private`.** It runs a sync and, for every file the closing check would refuse, makes the state safe, under all of these conditions:

- the file is one opskit wrote (a ledger records it, or it is a private row of this plan, or a kept line names it and it is an opskit temporary file);
- it is not tracked, and the write target is not a link (removing through a link would remove the file the link leads to, inside the repository; that case keeps its text fix);
- the sync lock is held (Decision 9);
- unedited files (digest equal to the ledger's, or an empty placeholder) are removed: opskit can write them again from their source, so no copy is kept;
- edited files are removed with a backup into `<data>/backups`, as `--force` does for a prune, and only when that folder is not itself in a public work tree; otherwise the file stays and the refusal says to move it out of the repository by hand.

The ledger entry goes with the file, and the line goes from the block on the next sync once no work tree holds the file. A person types one command, which the refusal prints. Without the flag opskit never removes a file to fix the state, with one exception: an opskit temporary file beside a recorded private file, found while the sync lock is held, is removed in every sync; it is opskit's own leftover and never the person's content.

**Rejected alternatives.**

- *Remove unedited private files automatically, without a flag.* Shorter, but a harness loses a skill or rules file without the person asking; the person may prefer to fix the rule that un-ignored it.
- *Text only, no command.* "Delete these 12 files" is many steps for someone who is not a developer, and easy to get partly wrong.
- *Fold the closing check into the check before writing* (one `check-ignore` fewer). Its correctness would rest on the argument that nothing after it changes what git ignores; a check after the last write measures it. Three reviews found what arguments missed, so the extra process is worth its 50 ms.

**Syncs nobody watches.** The kit has no automatic caller of `Engine.Apply` (VERIFIED by grep). The callers are:

- `opskit sync` and `sync --all`;
- `opskit local add`;
- `opskit adopt --sync` (enroll);
- the sync a fleet change runs (`runPostFleetSync`).

Each runs because a person or an agent's tool call ran that command. `opskit upgrade` runs `sync --dry-run` only. The daemon runs no sync, and harness hook configs hold only `opskit hook` commands. A sync can still run unwatched in two ways:

- an agent's tool call at session start; two agents starting in two work trees of one repository at once is the ordinary case;
- a repository's own `session_start` lifecycle hook that runs `opskit sync`. Today a failing lifecycle hook is a warning on stderr, and the session starts (`internal/hookrt/lifecycle.go:409-411`).

Neither a refusal nor a busy lock may break a session start or a hook. Neither changes that behavior: both are a normal exit 1 with a printed reason. An agent reads the refusal like any other command output. A refusal still has to reach a person who never saw it. So the closing check records its result per root in `repos.json` (`state_check: ok | refused <n>`, with the time). The session-start context opskit already builds then adds one line naming the repository and `opskit doctor`, and `sync.public_state` reports it until a later sync clears it.

## Decision 6 — The first kind: the writer checks the path the guard judged

The closing check also catches a file written under another name than judged, after the fact (the name check against the listing in Decision 5). Preventing it at the write is a separate seam. The third review proposed that the writer accept only a resolved path the guard judged, and that this replace the walks in `locate` and `place`.

**Decision.** Build a narrower form, as the last slice of this ADR, shippable alone (rejected: deferring it to a later ADR, which would leave the first kind detected only after the fact): `atomicfile.WriteOptions` gains an expected resolved target (a value, not a callback). The engine passes the file the guard judged for a private row; `WriteAtomic` resolves the target with `ResolveWriteTarget` as it does now and refuses with a distinct error when the result is not that file, compared by file identity of the folder and the exact leaf name, never by spelling. The option is unset for every other writer, so it costs them nothing. It adds no git process.

It does not replace `walk` or `place`: plan, `--dry-run` and doctor must predict without writing (`walk`), and the write must create and check each missing part (`place`); they can share code but both run. A callback from `atomicfile` into the guard is rejected: `atomicfile` is shared by every writer and must not know the syncer.

## Decision 7 — What `--check`, `--dry-run` and doctor report

`Plan`, `--dry-run` and `--check` run the closing check's questions against the state on disk, with the block as it is on disk: a recorded file that is not ignored now but that the rendered block would name counts as covered unless a negation decides, the same leniency `ask(predict)` uses for repository targets today. So they show, before any write, the refusals the sync would print, and `--check` exits 1 on them. The difference stays in the safe direction: plan may refuse what the sync then writes, never the reverse.

`opskit doctor` gains a check, `sync.public_state`, run read-only:

| State | When |
|---|---|
| `absent` | no public work tree is involved: the repository is not public and no machine file resolves into a public work tree |
| `present-inert` | a public work tree is involved but the check cannot run: git is missing or refuses, a ledger or the exclude file cannot be read; status fail, with the cause |
| `armed` | a public work tree is involved and nothing private is recorded in it yet |
| `live` | the check ran now: every recorded private file is untracked and ignored; status pass |

A file git would publish now is status fail with the refusal text and the one-step fix. So is a refusal the last sync recorded in `repos.json` (Decision 5, syncs nobody watches), until a later sync clears it. The existing `sync.drift` check keeps its meaning; its message "nothing was written there" is changed where the refused file exists.

## Decision 8 — SECURITY.md afterwards

When the slices have landed, the public-repository section promises the invariant of Decision 1, and its limits shrink to:

1. **Another process during a sync.** A program that renames a folder or changes ignore rules between opskit's checks and its writes, or after the closing check, is not covered.
2. **What the person does with git.** `git add -f`, a commit of a file opskit reported, or a rule changed between syncs: opskit reports it at the next sync or `opskit doctor`, not when it happens, and cannot stop the commit.
3. **Repositories opskit cannot recognize as public.** A work tree with no `public_repo: true` in its `.opskit.yaml` and no public entry in `repos.json`. Also a public repository that reaches a file through a junction inside it (git on Windows walks into a junction; walking up from the file never meets that repository), and a home folder on a drive letter mapped into a repository.
4. **A record removed by hand.** A kit.lock deleted and the block's line removed by hand: opskit no longer knows the file.
5. **Plan and sync can differ** about what does not exist yet, and a negation can refuse in plan only (today's limits 2 and 3), always in the safe direction.
6. **The data folder inside the repository**: ignore the whole folder (today's limit 4).

Today's limit 1 ("only a sync of the public repository judges machine files") goes. The second kind of gap is no longer a limit.

## Decision 9 — Failure and concurrency

- **Two syncs at once in two work trees** (or two `--all` runs, or a sync and a machine pass). Each writing sync takes a lock with `internal/filelock`: one in the data folder for the machine ledger, and one per repository in the common git folder (`opskit-sync.lock` beside the shared `info/exclude`), always in that order, held from planning to the closing check. A second sync waits up to a bound, a named constant the slice sets (tests inject zero and assert the state, never the time). It then exits 1 with its own code, `sync_busy`, having written nothing: "another opskit sync is running in this repository; run `opskit sync` again when it has finished". Rejected: CAS on the exclude file alone (it detects a lost update, but it cannot keep two syncs from writing between each other's check and write); no lock (today's lost update). The lock ends with the process, so a crash never leaves it held. Plan-only modes take no lock.
- **The exclude file changed under opskit.** The block write gains CAS (`ExpectedSHA256` of the bytes read). A change between read and write (an editor, another tool) stops the sync before any file is written, with the existing CAS conflict text.
- **An interrupted sync.** The block is written before any file, and kit.lock files are saved after the loop even after an error (VERIFIED, `engine.go:259-272`). A kill between a write and the save leaves a file the ledger does not record; its line is in the block and stays (term 4), the next plan emits the row again, and the closing check covers a planned private row whose file exists. A temporary file left by a kill is covered by the `.opskit-tmp-*` line and removed by the next sync (Decision 5).
- **An exclude file that cannot be read or written** (locked by another program on Windows, wrong permissions): planning fails before any write, as today (`check git info/exclude: …`), and the closing check, which runs git, fails closed as "git did not answer".
- **Another work tree's ledger that cannot be read**: lines are kept (Decision 3), the closing check covers that work tree's kept lines as unknown, and the output carries a warning naming the work tree.
- **Windows.** Junctions are followed in the walk to the work tree (`ModeIrregular`, read with `os.Readlink`, as `insideDir` does). Letter case and 8.3 short names are decided by file identity (`os.SameFile`), never by spelling. Paths in `<common>/worktrees/*/gitdir` are written by git with forward slashes (VERIFIED) and are cleaned before use.
- **macOS.** Temporary folders resolve to `/private/var/...`; the walk compares folders by identity, so a resolved and an unresolved spelling of one folder are one folder. Case-insensitive APFS and Unicode forms are covered by today's `walk` rules (one composed form, the exact name in the listing).
- **Linux.** Case-sensitive; links are followed the same way. Nothing in this design depends on the system beyond what the walk already handles.
- **A bare repository or a separate git folder**: the main work tree cannot be derived from the common folder, so it is "not known", and lines are kept (Decision 3).

## Decision 10 — Delivery

Each slice is one pull request with its own independent review, since each is security-relevant. Every test builds real repositories (`git init`, `git worktree add`) with the package's hermetic fixture and asserts what git reports (`git status --porcelain --ignored`, `git add -A --dry-run`), and git call counts through `repos.Git`; none asserts elapsed time, none depends on the shell on `PATH`. Each slice's proof includes a negative control: the same test fails with the slice's check removed.

| Slice | What | Proof | Ships alone |
|---|---|---|---|
| 1 | The block keeps a line while its file exists (Decision 3, without `committed`); the sync lock with `sync_busy`; CAS on the exclude write | one test per trigger of the second kind: a second work tree, a protected prune, a harness switched off; a lost ledger; two concurrent syncs serialize (a held lock refuses, asserted by state, not time); an older block is repaired on the first sync | yes: it closes the block triggers without a schema change |
| 2 | The `private` field (schema, `formats`, `buildLockEntry`, `lockEntryEquivalent`) and the closing check for the work tree in play; the "already holds private text" texts; `committed` keeps the lines; the result recorded in `repos.json` | the field is recorded true and false correctly; an unknown tracked entry is not refused, an unknown untracked one is; a negation added after a sync is refused at the next sync with the new text; `committed` (in `.opskit.yaml` and in an overlay's `repo.yaml`) keeps the files ignored and kit.lock unpublished; a schema test that an older reader's rules refuse the field | yes, after 1 |
| 3 | Machine files judged in the work tree that holds them, from every sync (Decision 4) | a dotfile linked into a public repository, synced from another repository, from `--machine-only`, from `--all` and with no repository, is refused; the same link into a private repository and a home folder that is no repository ask no git (call count 0) | yes, after 2 |
| 4 | `opskit sync --remove-private`; removal of leftover temporary files; `opskit git-gate trust --publish` | each condition of Decision 5 (unedited removed, edited backed up, link and tracked left with their text); an agent tool call of `--publish` is refused by the floor, and a `preserve_paths` entry alone releases nothing; after it, `git status --ignored` shows nothing private and a second sync exits 0 | yes, after 2 |
| 5 | Predicting in `Plan`/`--dry-run`/`--check`; doctor `sync.public_state` with its four states | each state reached by a fixture; `--check` exits 1 before the sync would | yes, after 2 |
| 6 | The writer's expected-target check (Decision 6) | a target redirected between judging and writing is refused by the writer; every other writer is unchanged | yes, any time |

SECURITY.md, the README's `public_repo` line and the architecture note change in the slice that makes each sentence true, never ahead of it.

**A later slice, not in this ADR: the declared work folder.** It builds on slices 1 and 2: it declares `opskit-workspace/` (with its fixed subfolders) as a declared line, makes every enrolled repository keep the block for it, and decides whether repositories that are not public get the folder check too (one path in a `check-ignore`). So that it stays small, this design must not: create a ledger entry for any file opskit did not write (the ledger stays the record of opskit's writes); walk, list, hash or classify the files of a declared folder; let `--remove-private` or any prune touch a declared folder; or tie the block's presence to the projection alone. The declaration itself belongs in the configuration schema that slice adds, not in kit.lock.

**Release notes must say:** an older opskit cannot read a kit.lock this version has written (it stops with a schema error and writes nothing), so upgrade every machine first and do not downgrade; a sync can now exit 1 for a file an earlier sync wrote, and the refusal prints the one command that fixes it; syncs of one repository, and of one machine's ledger, now run one at a time (a sync that waited too long exits 1 with `sync_busy` and writes nothing); a sync in any repository may now run git in a public repository that holds a linked machine file.

**Not built:** a scanner that searches file text for private words (the privacy gate does that for pushes); a second register of private files; a watcher that checks between syncs; a git hook for this check; automatic removal without the flag; any way to mark a repository public other than its `.opskit.yaml` and `repos.json`; per-harness exceptions.

---

## Greenfield against precedent

The clean greenfield answer is that opskit never writes private text inside any git work tree: private content only in machine folders, and repository files that point to it. Then nothing would need to stay ignored. It does not fit the harnesses: several read skills, rules and settings only from fixed places inside the repository (`.claude/skills/`, `CLAUDE.local.md`, `.agents/`), so the private copies must live there. The second greenfield answer is the one chosen: a state invariant over what opskit wrote, checked by git itself after every sync. It keeps local precedent where precedent is sound (git decides what is ignored; one batched `check-ignore`; the block in `info/exclude`; the ledger as the record of what opskit owns; refusals as rows with one fix) and changes what precedent got wrong: the block's input, and the moment of the check.

## Consequences

- One sentence a reviewer can test replaces a growing list of triggers, and the second kind of gap stops being a list of limits.
- kit.lock gains one field; older versions cannot read the new files.
- A public repository with private files costs one more git process per sync, and repositories reached by linked machine files cost git processes they did not cost before.
- Syncs of one repository run one at a time.
- A person who meets the new refusal types one command, which the refusal prints.
