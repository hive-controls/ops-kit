# ADR-0002: Phase 2 Data Plane, Cockpit Client, Context Bundle & `opskit mcp`

- **Status:** Accepted
- **Date:** 2026-12-01
- **Reworded 2026-12-16:** the wording was made generic (a hosted control-plane server, two workstations on different operating systems, no private names or ticket ids); no decision changed.
- **Amended 2026-12-16:** `internal/migrate` and the `migrate` command (Decision 2, Decision 4) are removed from ops-kit before the public release (a maintainer decision); the old kit and an earlier private build keep them ([ADR-0003](0003-phase3-ast-hooks-gitgate-proxy-migrate.md) amendment).
- **Reader note 2026-12-16:** "v6" is the earlier, private kit that `opskit` replaced: a set of Bash scripts, Bash MCP servers and a Bash polling relay. It is not part of this repository and is not needed to use `opskit`. The Bash servers, the `opskit migrate` command and the v6 import steps named below are history; the migration code was removed before publication, and every decision is kept as written.
- **Scope:** Phase 2A & Phase 2B implementation decisions for `github.com/hive-controls/ops-kit` (`opskit`).

---

## Context

Phase 2 replaces the predecessor kit (v6)'s 7 Bash MCP servers (`memory-server.sh`, `messages-server.sh`, `gh-issues`, etc.), 401-line `/get-context` runbook, and Bash `rooms-relay.sh` polling loop with a pure-Go data plane, hosted-server client, deterministic context engine, spec-compliant JSON-RPC 2.0 MCP multiplexer, and real-time push-wake daemon across macOS, Linux, and Windows.

Three design inputs shaped this ADR after Phase 1:
1. **Live cross-machine collaboration between two workstations on different operating systems is primary:** The hosted Cockpit control-plane server (`/v1/bus/*`, `/v1/rooms/*`, `/v1/rooms/relay/{claim,done}`, `/v1/memory/*`) is the real-time multi-machine coordination authority; standalone offline SQLite is the clean fallback when Cockpit is unconfigured or unreachable.
2. **Audit of `/arc`, `/thread`, and `/sprint-planning` in v6:** `/arc` (`entries.arc_tags` + `.claude/.session-arc-tags`) overlapped directly with `entries.tags` (`tags_json`), `/thread` duplicated work-arc tracking alongside gitignored dotfiles, and `/sprint-planning` left 8/10 folders stale in v6.
3. **Wire compatibility with today's hosted server:** Today's server splits `api_url` (read) and `ingest_url` (write) hosts and tokens, while Phase 3 will reunite `cockpit` behind one unified host.

---

## Locked Decisions

### Decision 1 — Zero-Dependency Stdlib JSON-RPC 2.0 Stdio Router (`internal/mcp/rpc.go`)
- Build a compact, dependency-free JSON-RPC 2.0 stdio transport (`2024-11-05`) over `bufio.Reader` (`ReadBytes('\n')`) and serialized `encoding/json` output (`SetEscapeHTML(false)`).
- Enforces spec correctness tested against two known bugs of the old kit (v6), a large-payload bug and a Windows line-ending bug: handles arbitrarily large payloads (>32 KB / >64 KB), strips `\r\n` cleanly on Windows, emits zero bytes on notifications (including `notifications/initialized` and unknown notifications), preserves `id: 0`, returns `-32700` on parse errors, and appends a binary-mtime self-staleness notice if the binary changes on disk while running.

### Decision 2 — Two-Beat Phase 2 Delivery on `main`
- **Phase 2A (Data Plane, Cockpit Client, Context & Full MCP):**
  1. `internal/store`: Pure-Go `modernc.org/sqlite` (`WAL`, `busy_timeout=10000`, `foreign_keys=ON`) v2 `memory.db` and `messages.db`.
  2. `internal/migrate`: Read-only (`?mode=ro`), idempotent `opskit migrate --import-v6-db` importing legacy `~/.claude/{memory,messages}.db` safely without mutating source files.
  3. `internal/cockpit`: Typed HTTP client matching live server routes (`/v1/bus/*`, `/v1/rooms/*`, `/v1/rooms/relay/{claim,done}`, `/v1/memory/*`), single 401 token-refresh retry, loopback test-mode guard, and budgeted offline outbox redelivery.
  4. `internal/contextbundle`: Deterministic `opskit context` (`--delta | --full`, `--json`) shared 1:1 with `ops_context`.
  5. `internal/mcp`: Spec-compliant `opskit mcp` exposing context, memory, server-first bus, server-only rooms, `ops_tasks` (`gh issue` CLI), and `ops_fleet`, guarded by canonical path containment, secret-file denylist, and DLP redaction.
- **Phase 2B (Real-Time Push-Wake Daemon & Swap 2 Cutover):**
  - `internal/daemon` (`opskit daemon`, `opskit wait`), Tier-1 `t3`/`hermes` `WakeAdapter`s, SSE `/v1/stream` + relay claim/done loop, outbox drainer, TTL janitor, OS service installers (LaunchAgent / Task Scheduler / systemd), and Swap 2 harness cutover.

### Decision 3 — Familiar MCP Tool Names & Opt-In Until Swap 2
- Expose familiar tool names (`ops_context`, `search_memory`, `get_memory_entry`, `get_memory_summary`, `write_memory`, `promote_memory`, `manage_thread`, `send_message`, `check_messages` (formerly `check_inbox`), `get_message`, `claim_message`, `complete_message`, `fail_message`, `release_message`, `mark_read`, `register_agent`, `list_peers`, `room_*`, `ops_tasks`, `ops_fleet`) so existing skills and cross-harness prompts work with zero translation tax. *(Pre-release update: Bus v2 lifecycle and Rooms were consolidated into `send_message`, `check_messages`, `bus_manage` and dynamically Cockpit-gated `room_read`, `room_post`, `room_manage`.)*
- Keep `opskit mcp` opt-in in `profile.yaml` until Phase 2B Swap 2 flips local harnesses onto `opskit mcp` + `opskit daemon` together cleanly.

### Decision 4 — Lean `memory.db` v2 Continuity Model & Server-First Real-Time Bus/Rooms
- **Unify tags (`tags_json`):** Drop `arc_tags_json` and `.claude/.session-arc-tags`; fold legacy `arc_tags` into deduplicated `tags_json` during `opskit migrate --import-v6-db`.
- **Keep lightweight `threads`:** Retain one clean `threads` table (`active | closed`) referenced optionally by `entries.thread_id` and `checkpoints.thread_id` (zero repo `.session-thread` dotfiles).
- **No sprint baggage in core:** Keep `/sprint-planning` outside `memory.db` and baseline skills (available later only as an optional repo pack `packs: [sprints]`).
- **Go recency scoring:** Compute recency decay in Go rather than SQLite `ln()`/`SQRT()` views; reject SQL-injection or runtime `CHECK` restrictions.
- **Server-first coordination with standalone fallback:** `room_*` targets the live server directly (`api_url` / `ingest_url` via `profile.yaml` `cockpit` block + `equip.yaml` secret refs); `send_message` / `check_messages` / lifecycle tools target the server first and fall back to local `<data-dir>/messages.db` outbox (`synced_at IS NULL`, marked `LOCAL-ONLY`).

---

## Consequences
- Adding `modernc.org/sqlite` keeps `opskit` 100% CGo-free across `darwin/{arm64,amd64}`, `linux/{amd64,arm64}`, and `windows/amd64`.
- All Cockpit tokens remain secret-ref-only (`read_token_ref`, `ingest_token_ref` in `profile.schema.json`), preserving the Zero-Plaintext-Write invariant.
