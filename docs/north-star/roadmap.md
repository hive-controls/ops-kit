# `ops-kit` Roadmap

This roadmap tracks shipped milestones and upcoming work for `ops-kit` and its surrounding ecosystem.

---

## Shipped Core (`main`)

- **Core Kernel & Harness Sync:** Single-binary `opskit` CLI (`sync`, `enroll`, `profile`, `equip`, `exec-env`, `fleet`, `doctor`), 4 embedded baseline rules + 8 core `SKILL.md`s (including `--review-only` two-axis parallel review, `--recent` / `--community` research modes, and `ops_assign`), with deterministic token/byte budget gates, 16 real opt-in public `packs:` (`ui-verify`, `planning`, `async-dispatch`, `providers`, `decide`, `ci-light`, `ci-full`, `react`, `go`, `typescript`, `python`, `rust`, `swift`, `luau`, `design-sprint`, `orchestration-advanced`), dynamic `overlays:` (`opskit fleet init`), repo-scoped `RepoSkills` (`.opskit/local-skills/` + repo `packs:`) & `RepoMCPs` projected across all 5 primary harnesses (`claude`, `codex`, `gemini`, `opencode`, `kimi`) plus `antigravity`, `external_skills:`, `preserve_paths:`, surgical config patchers (JSON, JSONC, YAML `Node`, TOML), dual-scope `kit.lock` reconciliation, and adapters across 9 harnesses (`claude`, `codex`, `antigravity`, `gemini`, `opencode`, `kimi`, `grok`, `hermes`, `t3`).
- **SQLite v2 Data Plane, `opskit mcp` & Push-Wake Daemon:** Pure-Go `modernc.org/sqlite` stores (`memory.db`, `messages.db`) with `promote_memory` graduation tracking, `opskit mcp` JSON-RPC 2.0 server (12 core tools including consolidated `bus_manage`, plus Cockpit-gated `room_read`/`room_post`/`room_manage` and capability-gated `ops_providers`/`ops_assign`/`ops_decide` with a core MCP token gate), schema-validated `<overlay>/providers.yaml`, generic Fleet Index injection framework (`<config-dir>/fleet-index.yaml` + daemon-cached `<data-dir>/fleet-index.json`), deterministic `opskit context`, Cockpit HTTP/SSE client, background `opskit daemon` + `opskit wait`, native wake adapters, and launchd/systemd/Task Scheduler installers.
- **AST Guardrails, `git-gate` & MCP Proxy:** `mvdan.cc/sh/v3/syntax` shell AST policy engine, process-ancestry + TTY `opskit override`, verified hook sync (`claude`, `gemini`, `antigravity`), staged-only `opskit git-gate`, stdio `opskit mcp --proxy`, and `hooks.wiring` + `gitgate.hooks` diagnostics.
- **Pure-Go Documentation Knowledge Kernel (`opskit docs`):** `opskit docs lint [--strict] [--update-baseline]` (YAML frontmatter contracts, slug uniqueness, code-fence-aware `[[wikilink]]` checker with ratchet baseline), `opskit docs llms` (idempotent `llms.txt` generator with dead-man's-switch), `opskit docs scaffold`, `opskit docs catchup --audit`, `opskit docs graph` / `opskit docs score` (derived `nodes.tsv`/`edges.tsv`/`scores.tsv` citation graph + deterministic personalized PageRank scoring), and opt-in `docs.lint` doctor check.
- **Always-On Daemon Self-Heal:** `SessionStart` hooks detect stopped or binary-drifted installed daemon services and trigger a detached, cooldown-guarded `opskit daemon restart --if-installed` without blocking startup or auto-upgrading releases.
- **Pre-release hardening:** Native 3-OS CI stabilization, GoReleaser configuration, ADR-0006 agents-as-pack-content (`design-review`, `tauri`, `electron`), and `opskit pack` CLI. No release has been published yet; see milestone 3 below.

---

## Upcoming Milestones

### 2. Companion Control Plane (`cockpit`) — Consumer-Choice Deployment
Decisions in [ADR-0007](../adr/0007-cockpit-v2-control-plane.md) (Accepted 2026-12-14); delivery track and backlog in the [Cockpit V2 Plan](cockpit-v2-plan.md).
- Deliver Cockpit V2 in the sibling repo `hive-controls/ops-cockpit` (a separate repository that is not public yet): one Go binary (CGo-free SQLite, embedded SPA) serving a network-reachable `fleet` mode (cloud VM, home server or desktop) and a loopback `local` mode. The kit gains no web server.
  - Multi-arch container image (`linux/amd64`, `linux/arm64`) and `docker compose` setup, vendor-neutral and relocatable (cloud VM/VPS, private-network host, local Docker, single-board computer).
  - Shipped Go client as the wire contract (`cockpitapi/` package, `GET /v1/meta` handshake, conformance suite in both repos' CI).
  - Fleet Board from daemon-pushed node inventory + doctor summary, live `GET /v1/fleet/index`, Bus v2, and fleet memory search (FTS5 first; client-side vector embeddings and a document-search view are deferred).
  - Simplified Rooms with operator owner actions; production cutover only after Rooms is ported.
  - Per-machine tokens (`read < machine < admin`) enrolled through `opskit fleet join`; the admin token leaves workstations.
  - **Fleet Armoury UX:** local-mode settings UI limited to allowlisted `opskit ... --json` verbs (every UI action has a CLI verb; requires hardening step 1c, the trust gates), fleet-instance settings read-only with export, and kit-first model routing (one tier vocabulary + work-type map consumed first by `ops_assign`; escalation ladders deferred).
  - **Cockpit Web Approval Queue (Remote Overrides):** human-session approval of scoped, single-use `opskit override` requests, where the approving factor is a passkey assertion verified by the local daemon; specified in [ADR-0008](../adr/0008-remote-approval-queue.md).
  - Preceded by the accepted kit hardening track: 1a override race fix, policy floor and TTL cap; 1b override scope and tamper coverage; 1c trust gates and policy pinning.

### 3. `v0.1.0` Public Release & Additional Public Packs
- **Upcoming Public Packs Roadmap:** Author additional battle-tested real public stack packs (`tauri`, `electron`, and additional frameworks) cleanly without shipping empty placeholder stubs.
- Cut cross-OS GoReleaser binaries (`darwin/{arm64,amd64}`, `linux/{amd64,arm64}`, `windows/amd64`).
- Publish Homebrew tap (`hive-controls/tap/opskit`), Scoop bucket, and winget manifests.

### 4. Phase 4 — Model Tiers, Remote Spawn, Fleet Analytics & Team Policies
- **Declarative Model Tier Matrix:** Vendor-neutral capability tiers (`xhigh` -> `xlow`) mapped dynamically onto configured user subscriptions and local/cloud providers.
- **Remote Session Spawning (`opskit spawn`):** Cross-machine session launch orchestrated over `daemon` + Cockpit without OS-specific AppleScript/terminal skills.
- **Cross-OS `fleet-stats` Analytics:** Native session and usage telemetry summary views exposed as an optional pack and Cockpit view.
- **Verified Hook Expansion & Team Governance:** Empirically verify and project native hook schemas for `codex`, `kimi`, `grok`, and `hermes`; add multi-user Cockpit auth, organization-level `.opskit.yaml` inheritance, web approval queues, and rule/skill regression evals.
