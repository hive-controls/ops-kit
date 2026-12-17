# ADR-0007: Cockpit V2 Control Plane — Sibling Repo, Client-Defined Contract, CLI-Verb Parity, Node Inventory & Per-Machine Auth

- **Status:** Accepted
- **Date:** 2026-12-14
- **Clarified 2026-12-14:** aligned with contract 1.1 (`cockpitapi`): Decisions 3, 5, 6 and 7 and the route table (wake event data, node push body, meta forms, memory route precedence, session bodies, step-4 capabilities) and a new open design item (Cockpit distribution and install); no decision changed.
- **Clarified 2026-12-15:** contract 1.2 (`cockpitapi.SessionRequest`) defines the `POST /v1/session` body and fixed responses (route table, Decision 7.3); the `--json` envelope's upgrade-preview consequence is restated as what actually happens (Maintainer Decisions item 1, Decision 4.3, Consequences); Decision 5 records the stream's per-write deadline and stale `Last-Event-ID` handling; no decision changed.
- **Corrected 2026-12-14:** contract 1.3 (`cockpitapi`: shared size limits, `CapabilityRooms`, `FleetMemoryHit.Truncated`); a lost bus claim answers `202`, not any `2xx`; bus complete has an exception for a message never claimed, and anyone may release a finished message (route table and "Semantics a porter must not lose"); Decision 5 is not touched here.
- **Amended 2026-12-15: contract 1.4.** `cockpitapi` ContractVersion is "1.4" (new rule: bump MINOR whenever the set of conforming servers or clients changes, even for comment text). 1.4 changes no JSON and no route; it fixes: (1) the label of a memory hit or entry is the node registry's current label for its `machine_id`, and the pusher's `machine_label` is not used for display; (2) a stale or foreign `Last-Event-ID` is answered with one synthetic wake per event type, exactly one carrying the cursor; (3) an error body from a contract-versioned server is `application/json` with a non-empty `error`, a client tolerates anything else; (4) `DELETE /v1/session` with the cookie and no `Origin` is 403; (5) a bus batch of n messages is n `bus` wake events; (6) a write naming a malformed `machine_id` is refused at every writing tier; (7) the fields a claim and a completion set on a bus message, the `open` status filter, and 404 for an id a server does not hold; (8) the stream's line ends: a server sends LF, a consumer accepts LF or CRLF, a lone CR is not a line end. The wording of Decision 5's sentence on a stale or foreign `Last-Event-ID` changed (was "one id-less wake per event type"); the decision, a wake-only stream, did not. Also corrected, as `cockpitapi/doc.go` already said: the `POST /v1/memory` route-table row no longer calls the same `content_hash` a no-op (a correction, no 1.4 change).
- **Amended 2026-12-16: contract 1.5 (rooms, delivery step 4).** `cockpitapi` ContractVersion is "1.5". Additive only: no 1.4 request or type changed its JSON. The list of what 1.5 adds and the rules it states for a rooms server is the 1.5 paragraph of the `ContractVersion` comment in `cockpitapi/doc.go`, which is the one place it is kept. The conformance suite has families for `rooms` and `rooms.owner`.
- **Amended 2026-12-16: contract 1.6.** `cockpitapi` ContractVersion is "1.6". Additive only; the 1.6 paragraph of the `ContractVersion` comment in `cockpitapi/doc.go` lists it: a create request shows what it proposes, a queued turn whose seat has not checked in for 24 hours is cancelled, `you` is a reserved handle, a turn the owner forced is never skipped for having nothing unread, with its trigger reported to the seat, and four rules of the owner actions: a closed room refuses every owner action except close and dismiss with 409; closing a room, removing a member and leaving end a running turn (replied when the seat posted, else silent); confirming a create request skips proposed seats that no longer exist; deleting a seat denies its pending requests. Decision 8's owner action list gains `dismiss`, `confirm_request` and `deny_request`, which contract 1.5 already defines; the step-4 verb list in Decision 4.4 follows.
- **Clarified 2026-12-15 (kit-side findings of the step-3 end-to-end check):** Decision 3.4's handshake reporting and capability gating are sharpened, no decision changed. `opskit doctor` verifies the handshake with one probe (2 s deadline) unless the daemon's stream is connected, and `live` means verified now; a cached handshake it could not re-verify is `armed` with its age. A route family the cached handshake does not advertise is never called, by one gate in the client's request path (`Handshake.Offers`, applied by `Client`); a legacy server (404 on meta), a short-form meta and no cache keep every call as it was, and the daemon fetches the handshake once before its first tick. The cache is refreshed on one schedule, `cockpit.HandshakeRefreshInterval` (1 h): the daemon re-reads it that often, and a call the gate is about to refuse re-reads a cache older than that once (bounded by the 2 s probe deadline, at most once per process per interval, never on the allow path), so a machine without a daemon is not refused forever after a server upgrade; `opskit doctor` warns when its own probe's capabilities differ from the cache, and writes nothing. The OS service is evidence for a daemon only when its manifest names this data directory and the daemon lock is held (`daemon.service`). The 401 and 403 credential hints are built in one place (`cockpit.CredentialHint`) and name the `equip.yaml` entry `OPSKIT_COCKPIT_INGEST_TOKEN`.
- **Clarified 2026-12-15 (maintainer decisions after step 3):** Decision 7.2 no longer says `opskit fleet join --machine-id` writes `cockpit.machine_id` (the flag was never implemented): the operator sets `cockpit.machine_id` in `profile.yaml`, and it must be the id the machine token was issued for; Decision 7.3 records the session idle rule (an open event stream counts as use; a re-check does not update a machine token's last-used time). No decision changed except that the `fleet join --machine-id` flag is withdrawn.
- **Decided 2026-12-16 (cutover import):** at cutover, V1's bus and memory rows are imported from an export file read by a separate `ops-cockpit import` command, V2 never opens V1's database or files, the export file is the new Cockpit's own documented, versioned format (the exporter that reads the old system lives with the old system, not in ops-cockpit), and the field list is written when the command is built, before cutover (step 7); Decision 8.
- **Decided 2026-12-16 (old-kit migration code):** the code that moves a machine off the old kit (`internal/migrate`, the `migrate` and `cutover` commands) is removed from ops-kit before the public release; the old kit and an earlier private build keep it ([ADR-0003](0003-phase3-ast-hooks-gitgate-proxy-migrate.md) Decision 5).
- **Status note 2026-12-16:** `ops-cockpit` is a separate repository that is not public yet. The kit's repository is public, so building the Cockpit from source needs no credential for the kit. Decision 3.3 is worded accordingly.
- **Scope:** Repository and packaging boundary for Cockpit V2 (`hive-controls/ops-cockpit`), server backend, the `cockpitapi` wire-contract package and conformance suite in `github.com/hive-controls/ops-kit`, the CLI-verb/MCP shared-handler rule and `--json` envelope, the typed wake stream, daemon node-inventory push, token tiers and enrolment, the V2 feature cut and cutover, kit-first model routing, architecture snapshots, and the honest-state/offline rules every new mechanism must obey. Remote approvals are specified separately in [ADR-0008](0008-remote-approval-queue.md); screens and interactions in the [UI spec](../north-star/cockpit-v2-ui-spec.md).

---

## Context

The kit already ships a working Cockpit client: `internal/cockpit/client.go` (Bus v2, Rooms, relay, Fleet Memory, fleet index), the daemon's wake stream and relay loop (`internal/daemon/{stream,relay,spool}.go`), and Cockpit-gated MCP room tools (`internal/mcp/tools_bus_rooms.go`). The server it talks to is the legacy service: three Node HTTP processes plus five timer jobs (~8k LOC) on a small shared 2 vCPU / 4 GiB host. Three facts force a redesign rather than a lift-and-shift:

1. **The legacy resident embedding model was found swapped out**, giving fleet memory search latencies of p50 ~0.5 s, p90 ~4 s, max ~14 s over a week. Legacy telemetry stopped receiving writes after the v6 kit was retired, so a large share of legacy routes has no live caller.
2. **Rooms is the heaviest surface:** ~3.6k LOC with ~6.3k LOC of tests, roughly a third of which cover the turn state machine and relay. No production rooms UI exists.
3. **Accepted kit commitments were never built.** [ADR-0005](0005-distribution-updater-fleet-lifecycle.md) Decision 4.1 promised daemon node-inventory telemetry to Cockpit; today `NodeInventory` is served only on the daemon's loopback API (`internal/daemon/wakehttp.go:153`, `GET /v1/inventory`).

The pre-decision scoping doc ([Cockpit V2 Plan](../north-star/cockpit-v2-plan.md)) posed six open questions; the maintainers ratified answers to all of them. This ADR records those decisions and the details needed to build them, every one checked against the [Review Charter](../north-star/review-charter.md).

---

## Maintainer Decisions (accepted 2026-12-14)

The maintainers accepted this ADR with these outcomes, and ratified the hardening track 1a / 1b / 1c.

1. **`--json` envelope** (Decision 4.3): accept one release in which an already-installed pre-envelope binary mis-reads the new binary's `sync --dry-run --json` as an empty plan, which shows only as an empty post-upgrade preview for `opskit upgrade --yes` without `--json`; the release that ships the envelope must say so in its release notes. The fleet is small, operator-owned and pre-`v0.1.0`, and a permanent stable-shape exception would be a shim.
2. **Provider tier `standard` is renamed `medium`, with no alias** (Decision 9.1). One vocabulary beats a load-time alias; validation names the fix.
3. **The server's own login credential is an authentication input** and is exempt from the rule that secret values never pass through a fleet instance (Decision 7.3). The built-in login secret stays the default sign-in profile because it needs no external identity provider, tunnel or cloud account, so it works in every deployment shape (Decision 1.6).
4. **The kit gains a value-storing verb, `opskit equip store`** (name provisional until the step-5 design), taking the value from a no-echo terminal prompt or stdin. The local-mode UI may pass one secret value to it on stdin over loopback only; a fleet instance never accepts secret values. Details and backends: Decision 7.7.

---

## Verified Current-State Ledger

Every row was checked against the code as it stood when this ADR was written (2026-12-14). Line numbers are cited where stable.

| Surface | Verified state | Evidence |
|---|---|---|
| Client hosts | Two base URLs (`APIURL` for reads, `IngestURL` for writes). `cockpit_url` fills `api_url` and `ingest_url` but **not** `stream_url` | `internal/cockpit/client.go:147-152` |
| Wake stream | Uses the **admin** bearer token. Disabled (polling fallback) when `stream_url` or the admin token is absent. Any non-ping event triggers a full daemon tick; event payloads are ignored | `internal/daemon/stream.go:42-75`, `:221-228`; `internal/daemon/daemon.go:547` |
| Token tiers | Client knows `read`, `ingest`, `admin`. Refs are shared fleet-wide through `fleet.yaml` `seed.cockpit.*_token_ref`; `machine_id` is not seeded and is set per machine in `profile.yaml` | `schema/profile.schema.json` (`cockpit`), `schema/fleet.schema.json` (`seed.cockpit`) |
| Node inventory | Collected read-only; contains **absolute local paths** (`repos[].root`, `overlays[].path`); served only on loopback | `internal/daemon/inventory.go:20-52`, `wakehttp.go:153` |
| CLI verbs | No `memory` or `room` verb. `bus` has only `send`/`inbox`; `pack` has only `list`/`show` | `cmd/opskit/main.go:60-112`, `bus.go:48-50`, `pack.go:115-117` |
| CLI/MCP sharing | `bus.Send`/`bus.Inbox` are shared by CLI and MCP. `bus_manage` lifecycle and all `room_*` actions are implemented inline in the MCP layer | `internal/bus/bus.go:58,158`; `internal/mcp/tools_bus_rooms.go:128,648` |
| `--json` output | Inconsistent: `schema_version` (`doctor`, `upgrade`), `version` (`sync`, `fleet`, `adopt`), none (`pack`, `bus`). Only `adopt` has a schema file | `internal/doctor/doctor.go:58`, `cmd/opskit/upgrade.go:24`, `sync.go:242`, `pack.go:38-41`, `schema/adopt-plan.schema.json` |
| Model tiers | Provider tiers `xhigh/high/standard/low/xlow`; agent `model_tier` is `inherit/xhigh/high/medium/low`. Agent tier projects only to harness effort fields and never resolves through providers | `schema/providers.schema.json` (`modelSpec.tier`); `content/agents.go:52`; `internal/harness/claude/adapter.go:775`, `codex/adapter.go:683` |
| `embed` capability | Declared in the provider schema; **no Go consumer exists** | `schema/providers.schema.json` (`$defs.capability`) |
| Trust and approval gates | **Gated** (TTY required, agent ancestor refused, ancestry error refuses): `opskit override` and `hook trust` (shared helper), `git-gate trust`, and `fleet trust` (via `enroll.SetOverlayTrust`, which also fails closed on ancestry error). **Not gated:** `adopt --apply --yes-recommended` proceeds with no TTY even under an agent ancestor, because the ancestry check refuses only a `--plan` given without its SHA and is skipped on error (contrary to the comment above it). `adopt --trust-overlay` grants overlay trust for the run with no gate at all. The human-presence gate exists as **four separate copies** | `cmd/opskit/hook.go:71,155-177`; `gitgate.go:159-172`; `internal/enroll/enroll.go:116-121,283-293`; `adopt.go:242-263`; `adopt.go:40-41,201` → `internal/adopt/scan.go:644-655` |
| Vendor coupling in kit | The client's package doc named a specific cloud vendor, and the no-token error named a kind of hosted virtual machine (both since reworded) | `internal/cockpit/client.go:1-3`, `:31` |

---

## Locked Architecture Decisions

### Decision 1 — Sibling Repository, One Binary, Two Modes; the Kit Gains No Web Server

1. **New sibling repo `hive-controls/ops-cockpit`.** One server binary serves one embedded SPA in two modes, defined by **network exposure**, not by where the server runs:
   - **`fleet` mode (the shared, network-reachable instance):** wherever it runs — a cloud VM, a home server, or a desktop serving the operator's other machines. Bus, Rooms, fleet memory, Fleet Board, and later approvals ([ADR-0008](0008-remote-approval-queue.md)). Settings screens are **read-only with export** (YAML or CLI-command bundle). A fleet instance never mutates any machine's files, including the machine it runs on.
   - **`local` mode (loopback-only settings instance for the machine it runs on):** binds `127.0.0.1`/`::1` only and refuses any other bind address. Its settings UI may run **only** a fixed, compiled-in allowlist of `opskit <verb> ... --json` invocations by `argv` (`exec.Command`, never a shell). Each entry is a fixed argv prefix plus typed, validated arguments. Children run with no TTY and with stdin bound to the null device, except where an allowlist entry is explicitly marked as taking one secret value on stdin (Maintainer Decisions, item 4; Decision 7.7).
2. **Trust and approval actions are never reachable through the local-mode runner or any bearer tier.** They stay terminal-only on those paths. The one remote path is the passkey-verified approval of [ADR-0008](0008-remote-approval-queue.md) (step 7). The allowlist never contains `opskit override`, `hook trust`, `git-gate trust`, `fleet trust`, `adopt --apply` (in any form), or any `--trust-*` flag on any verb. **The primary guarantee is the allowlist itself**, which is compiled in and reviewed. The mechanical backstop — every trust or approval verb refusing a no-TTY child — does **not** hold today: `adopt` has two gaps (ledger row "Trust and approval gates"). Closing them is a **prerequisite owned by hardening step 1c** (one shared human-presence gate replacing the four copies, closing the `adopt` gaps, and a keystroke requirement). Local mode does not ship before 1c merges. The ops-cockpit negative-control test is written against the gates as they exist **after 1a–1c**: it spawns each gated verb (and `adopt --apply --yes-recommended`, `adopt --trust-overlay`) through the local-mode runner with no TTY and asserts refusal. A second assertion checks that the allowlist contains no entry matching the excluded verbs or flags.
3. **Optional at every level.** The kit works standalone. The server's HTTP API is fully usable headless (CLI and MCP through the kit). The SPA is a client of that API with no private routes.
4. **The kit gains no web server, no UI code and no `opskit ui` verb.** Local mode is started from the ops-cockpit binary.
5. **ops-cockpit is enrolled with opskit** (core rules, `git-gate`, `internal/denylist`, `opskit docs lint`) like any other repo.
6. **Deployment shapes.** The same binary (native, or in the container of Decision 2) covers all three:

| Shape | Modes | HTTPS | Sign-in | Remote approvals (ADR-0008) |
|---|---|---|---|---|
| Cloud VM or VPS behind a proxy or tunnel | `fleet` on the VM; `local` on each machine that edits settings | The proxy or tunnel terminates TLS (server set to "behind a TLS-terminating proxy"), or built-in TLS | Login secret (default); or proxy-asserted identity | Available: DNS name and a certificate browsers trust |
| Self-hosted on a desktop or home server, reached over a LAN or private network | `fleet` on that machine for the operator's other machines; `local` on each machine, including the host | Built-in TLS from a deployer-supplied certificate and key, or any TLS-terminating proxy | Login secret (default) | Available only with a DNS name and a certificate the operator's browsers trust; otherwise not configured and reported `absent` |
| Single machine only | `local`; optionally `fleet` bound to loopback for its own Board, memory and bus views | Not required on loopback | Local session (loopback); login secret for a loopback `fleet` instance | Not configured, reported `absent`; approvals stay at the terminal (`opskit override`) |

   Without a DNS name and a browser-trusted certificate, everything except remote approvals works; approvals are simply not configured and `opskit doctor` reports them `absent`. There is no degraded partial state.

### Decision 2 — Backend: Go, CGo-Free, Single Process, Fresh Schema

- Go, `modernc.org/sqlite` (WAL, FTS5), one process, SPA embedded with `go:embed`, fresh schema with no legacy table compatibility. Multi-arch container (`linux/amd64`, `linux/arm64`) running non-root with one data volume, plus a reference `compose.yaml`; the same binary also runs natively, with no container, on a desktop or home server. It is **not** a consolidation of the legacy Node services.
- **Pros:** one artifact to deploy and back up (a single SQLite file); the toolchain, CGo-free cross-compilation and test discipline match the kit; it can import `cockpitapi` directly, so drift becomes a compile error; it fits a small host or a single-board computer; no resident model to be swapped out.
- **Cons (accepted):** Rooms must be rewritten (Decision 8). There is **no in-process embedding model**, so vector search comes back only through the client-side pipeline in the backlog. The legacy Node test suite (~6.3k LOC) is **lost as an executable suite**. Its turn-state-machine and relay cases must be re-expressed as Go table tests plus the conformance suite (Decision 3) before production cutover.

### Decision 3 — The Shipped Client Is the Contract (`cockpitapi`)

1. **Scope rule.** For existing route families, V2 implements exactly what `internal/cockpit/client.go`, `internal/daemon/relay.go` and the MCP room tools call. A legacy route the client does not call is not ported. During the side-by-side period the client therefore carries one contract, not two.
2. **`cockpitapi/` package (repo root of ops-kit), exported, stdlib-only.** It contains: `ContractVersion` (string `"MAJOR.MINOR"`, starting at `"1.0"`); route constants for every row below; the wire types now declared in `internal/cockpit` (bus envelope, room requests/responses, `RelayTurn`, `FleetMemoryHit`), the relay-done payload now private in `internal/daemon/relay.go:28`, and `NodeInventory` (Decision 6); `ErrorBody{Error, Hint}`; `Meta`. `internal/cockpit` and `internal/daemon` import it, and so does ops-cockpit. It holds types and constants only — no HTTP code and no kit-internal imports — so the server pulls in no kit internals.
3. **Conformance suite.** Go forbids importing `internal/` across modules, so the suite lives in ops-kit (`internal/cockpit/conformance_test.go`). It drives the **real client** against a server URL given by environment and is skipped when that variable is unset.
   - **Authoritative run: ops-cockpit pull-request CI.** It checks out ops-kit at a pinned tag and runs the suite against its freshly built server on loopback. The client's test-mode loopback guard (`client.go:987`) stays on.
   - **ops-kit** runs the suite against the pinned ops-cockpit server image **nightly and at release**, not on every PR.
   - **Credentials.** ops-cockpit imports only the `cockpitapi` package, at build time; a running Cockpit never needs access to the kit's repository. The kit's repository is public, so building the Cockpit from source (including in CI) needs no credential for it.
   - **Contract changes take two pin updates.** Land the change in ops-kit (`cockpitapi` + client) and tag it; then bump ops-cockpit's ops-kit pin together with the server change; then bump ops-kit's server-image pin.
4. **Handshake.** `GET /v1/meta` returns `{contract_version, mode}` to an unauthenticated caller (the sign-in page needs the mode before a session exists). The read tier or a human session gets the full `{contract_version, server_version, mode, capabilities[]}`. The short form is distinguished by an absent `server_version`; a full-form response with no capabilities omits `capabilities` as well. Compatible when MAJOR matches; capability strings (`bus`, `memory`, `memory.search.fts`, `rooms`, `rooms.owner`, `stream.typed`, `fleet.nodes`, `fleet.index`; later `approvals`, `artifacts.architecture`) gate features, not minor numbers. `rooms` and `rooms.owner` belong to delivery step 4 and are not advertised by a step-3 server. The daemon fetches meta at start and on reconnect and caches it in `<data-dir>/cockpit-meta.json` (`0600`). `opskit doctor` reports the handshake as `live` only when it was verified now: one probe under a 2 s deadline, or the daemon's stream connected right now; a cached handshake it could not re-verify is `armed`, with the cache age. MCP tool gating reads the cache file — never the network — at startup. A legacy server is expected to answer `404` (UNVERIFIED against the legacy service), which doctor reports as `legacy (unversioned)`: a warning, not a failure.

**Route table V2 must serve** (tier column: `R` read, `M` machine, `A` admin, `H` human session; Decision 7):

| Method & path | Tier | Caller (client method) | Notes |
|---|---|---|---|
| `GET /v1/meta` | none / R | doctor, daemon, sign-in page | new; unauthenticated callers get `{contract_version, mode}` only |
| `POST /v1/session`, `DELETE /v1/session` | — | SPA only | new; human login/logout. `POST` body is `cockpitapi.SessionRequest` (`{"login_secret": "…"}`); it answers `204` with a session cookie, `400` malformed body, `401` wrong secret, `403` when an `Origin` header is present and is not the server's public origin, `429` with `Retry-After` (seconds) when rate limited, `501` when no login secret is configured. `DELETE` has no body and answers `204`. The cookie name and attributes are **not part of the contract** |
| `POST /v1/bus/messages` | M | `SendBusMessages` | body is an array |
| `GET /v1/bus/messages?to_project&id&include_read&status&to_agent&limit&cursor` | R | `ListBusMessages`, `GetBusMessage`, `ResolveBusMessageID`, `opskit bus inbox` | returns `{messages:[], next_cursor}`. `to_project` is optional (the client already omits it when empty, `client.go:290`); `cursor` (new) pages to older messages |
| `POST /v1/bus/claim` | M | `ClaimBusMessage` | CAS loss is `202` `{claimed:0,status,claimed_by}` (Corrected 2026-12-14: `202`, not any `2xx`) |
| `POST /v1/bus/complete`, `/release`, `/read` | M | `CompleteBusMessage`, `ReleaseBusMessage`, `MarkBusRead` | complete carries claimant fencing, except for a message never claimed (Corrected 2026-12-14: see "Semantics a porter must not lose") |
| `POST /v1/memory` | M | `PushMemory` | body is a 1-element array; upsert by `id`. `content_hash` "is opaque client data: a server stores it, returns it, and must not use it to decide that a push changed nothing" (`cockpitapi/doc.go`) |
| `GET /v1/memory/search?q&limit&repo` | R | `SearchFleetMemory` | FTS5 only; returns `{results:[]}` with `score`; hits add `created_at`, `kind`, `tags` when stored (additive) |
| `GET /v1/memory/{id}` | R | new (UI, `opskit memory show`) | `GET /v1/memory/search` takes precedence; a memory id can never be the literal `search`. Returns `cockpitapi.MemoryEntry` (step 3): `id`, `origin_id`, `content_hash`, `title`, `repo`, `project`, `summary`, `narrative`, `body`, `top_type`, `action`, `machine_id`, `machine_label`, `superseded_by`, `created_at`, `kind`, `tags` — the `FleetMemoryHit` fields without `score`. `kind` is the pushed `subtype` (the local store's `kind` column, `client.go:961`) |
| `GET /v1/fleet/index` | R | `GetFleetIndex` | `404` is tolerated by the daemon (`janitor.go:239`) |
| `POST /v1/fleet/nodes` | M | new (daemon) | Decision 6 |
| `GET /v1/fleet/nodes`, `GET /v1/fleet/nodes/{machine_id}` | R | new (UI, `opskit fleet nodes`) | Decision 6 |
| `GET /v1/fleet-events/stream` | R or M | daemon stream | SSE, honours `Last-Event-ID`; Decision 5 |
| `POST /v1/rooms/seats/take` | M | `TakeSeat` | |
| `GET /v1/rooms` (`?seat=`, `?status=closed`), `GET /v1/rooms/listed`, `GET /v1/rooms/{id}` | R | `ListRooms`, `ListClosedRooms`, `GetRoom` | |
| `GET /v1/rooms/requests?status=all&seat=` | R | `ListRoomRequests` | |
| `POST /v1/rooms/{read,post,brief,join,leave,pass,busy,pin,react,request,request/confirm,wait}` | M | `ReadRoom` … `WaitRoom` | `read` is a POST on the machine tier today |
| `POST /v1/rooms/relay/claim`, `POST /v1/rooms/relay/done` | M | `RelayClaim`, `RelayDone` | the client documents claim as a machine heartbeat (`client.go:863`); that the server treats it as one is legacy behaviour (UNVERIFIED) |
| `POST /v1/rooms/owner/{action}` | H or A | new (UI, `opskit room owner`) | Decision 8 |
| `PUT`/`GET /v1/repos/{slug}/artifacts/architecture` | M / R | later step | Decision 10 |
| `/v1/approvals` (`GET`, `GET /{id}`, `POST`, `POST /{id}/approve`, `/deny`, `/status`) and `/v1/approval-enrolments` (`POST`, `GET /{id}`, `POST /{id}/complete`) | per [ADR-0008](0008-remote-approval-queue.md) Decision 4 (approve, deny and enrolment complete: H only) | later step (7) | Owned and specified by ADR-0008; not designed here |

**Semantics a porter must not lose** (each one is either a branch in the client or a server guarantee the client relies on):

| Semantic | Server obligation | Where the client depends on it |
|---|---|---|
| Idempotent room post | Dedupe on request `id`; a repeat returns 2xx `{seq, duplicate:true}` with the original `seq` | `PostRoom` retries once on transport failure with the same `id` (`client.go:752-760`); `PostRoomResponse.Duplicate` (`:636`) |
| Bus claim CAS | Lost race is **`202`** with `claimed:0`, not `409` and not another `2xx` (Corrected 2026-12-14: was written as "2xx") | `client.go:373-398` → `ClaimConflictError` wrapping `store.ErrAlreadyClaimed` |
| Bus complete, never claimed | A message nobody has claimed (attempts 0) may be completed by any agent, which becomes its claimant: the outbox redelivers a message finished locally and the server never saw a claim for it. A message that was claimed and released (attempts > 0) must be claimed again (`409`), and complete never reopens a finished message or changes its outcome (Corrected 2026-12-14: added) | `RedeliverLocalOutbox` completes a locally finished message with the local claimant, `redeliver-local-only` when it had none (`client.go:393`) |
| Bus release of a finished message | Anyone may release a finished (`done` or `failed`) message: it becomes `unread` again with attempts + 1 (Corrected 2026-12-14: added) | The kit's local store allows the replay of a finished row; the server widens its reach from one machine to the fleet and adds no check the kit lacks |
| Relay done, stale turn | Return 2xx for an already-finished or stale turn so the daemon stops retrying | `ClassifyHTTPStatus` 2xx → delivered (`spool.go:446-463`) |
| Relay done, wrong machine / unknown turn | `403` when the token's machine ≠ `machine_id`; `404` for an unknown turn | Both dead-letter (`spool.go:459-461`; `primitives_test.go:326-328`) |
| Relay done, retryable | `408`, `429`, `5xx` only for genuinely transient conditions | `spool.go:456-458` |
| `turn_id` encoding | JSON integer ≤ 2^53−1 | `relay.go:24`, `relayDonePayload.TurnID int64` |
| Relay claim clock skew | `422` with `{error, hint}` when `relay_started_at` skew exceeds tolerance | `relay.go:290-291` logs `CLOCK SKEW`; `daemon_test.go:684` |
| Error shape | Every non-2xx body is `{error, hint}`; never echo the bearer | `client.go:1022-1060` parses both and scrubs tokens |
| 401 refresh-once | `401` means "token invalid", so the client re-resolves its ref once and retries; never `401` for authorization failures (use `403`) | `client.go:1010-1021`; stream: refresh once, then fall back to polling on `401`/`404` (`stream.go:125-139`) |
| Outbox abort | `401`/`403` stop a redelivery batch; other `4xx` skip one row | `shouldAbortOutboxRedeliver` (`client.go:499-511`) |
| Per-room monotonic `seq` | `seq` strictly increases within a room and is never reused | `since_seq`, pin `seq`, react `seq` (`client.go:581,818,856`); not branched on, relied on |
| One running turn per seat | At most one claimed, unfinished turn per seat at a time | The daemon also serializes per seat locally (`relay.go:371-377`); the server-side guarantee is the authority |
| Fleet index optional | `404` is legal before an index is published | `janitor.go:239` |

### Decision 4 — Every UI Action Is an API Call That Has a CLI Verb; One Implementation, Two Front Ends

1. **Rule.** Every state-changing or data-reading UI action is an HTTP call that also has a kit CLI verb. Login/logout (`/v1/session`) is authentication, not an action, and is exempt.
2. **One implementation, two front ends.** Each action is one exported handler function in its owning package (`internal/bus`, and new `internal/memory` and `internal/rooms` packages over the store and client). Both `cmd/opskit` and `internal/mcp` call that function; neither keeps its own copy of the logic. This is the existing `internal/bus` precedent (`Send`/`Inbox`, called by both `cmd/opskit/bus.go:193,289` and `internal/mcp/tools_bus_rooms.go:63,107`). There is no descriptor table or code-generation framework. When an inline MCP action gains a CLI verb, its logic moves into the owning package **without changing MCP tool names, schemas or token cost**. The compact `*_manage(action=...)` surface stays.
3. **One versioned `--json` envelope** for every command, described by `schema/cli-envelope.schema.json`:
   `{"envelope":1,"kind":"<verb>.<sub>","ok":true,"data":{...},"warnings":[],"error":null}`. On failure `ok:false`, `error:{code,message,hint}` (mirroring the server's `{error, hint}`) and a non-zero exit. Each command's existing payload moves unchanged into `data`, and its own `version`/`schema_version` stays inside `data` as the payload version. `schema/adopt-plan.schema.json` becomes the `data` schema for `adopt.plan`. The switch lands in one PR, and in-tree consumers are updated alongside it (for example `fleet` parsing `sync --json`, `cmd/opskit/fleet.go:835`).
   - **One consumer cannot be updated in that change.** During `opskit upgrade`, the **already-installed (pre-envelope) binary** runs the **new** binary's `sync --dry-run --json` and decodes it into `syncer.PlanResult` (`cmd/opskit/upgrade.go:63-88`). Go's decoder ignores unknown keys, so it reads the envelope as an **empty plan with no error**. What that shows: with `--json`, or interactively, the binary keeps its own pre-upgrade preview; only `opskit upgrade --yes` without `--json` shows an **empty post-upgrade preview**, and only for upgrades started from a pre-envelope binary. **Accepted** (Maintainer Decisions, item 1): tolerate it for one release; that release's notes must say so.
4. **A CLI verb is required for every UI action, not for every MCP action.** Verbs that would only mirror MCP-only actions with no UI caller (memory `write`/`promote`/`thread`/`summary`, bus lifecycle `claim`/`complete`/`fail`/`release`) are **not scheduled**. They are added when a UI action or a concrete user need calls for them. Verbs added per delivery step (names are binding unless the UI spec records a rename):
   - **Step 3** (what the first slice's UI calls): `opskit memory {search,show}`; `opskit fleet nodes [<machine_id>]`; and the bus read verbs the read-only inbox needs — the existing `opskit bus inbox` (gaining `--cursor`; `--project ""` already lists all projects, `cmd/opskit/bus.go:236`) plus `opskit bus get <id>`. Because `fleet` already means overlay management, help text describes `opskit fleet nodes` as listing **machines**.
   - **Step 4** (with Rooms): the `opskit room` agent-seat verbs the chatrooms UI calls (from `{list,read,post,join,leave,brief,busy,pass,pin,react,request,requests,confirm}`, each sharing its handler with `room_read`/`room_post`/`room_manage`) and `opskit room owner <create|add-member|remove-member|send|force-turn|pause|close|mute|delete-seat|set-budget|dismiss|confirm-request|deny-request>`, human-only (the policy floor refuses them in agent tool calls, and the command refuses without a terminal or under an agent, and sends an action only after showing what it will do and reading a typed `yes`).
   - **Step 5:** `opskit pack {enable,disable} [--repo <dir>|--machine]`, `opskit repo {list,show,packs}`, `opskit providers {list,route}` (Decision 9). Plus the local-mode allowlist entries for them.
   - **Step 7:** approval verbs as specified by [ADR-0008](0008-remote-approval-queue.md).

### Decision 5 — Wake Stream Stays Wake-Only; Typed Events; Per-Machine Token

1. **Wake-only by design.** An event carries a type and an id, never data the daemon acts on. On wake the daemon performs the matching pull over its normal authenticated `GET`/`POST` and validates the response there. A forged or replayed event can at worst cause one extra pull. Wire form: the event type goes in the SSE `event:` field; an optional resource id goes in `data:` as a JSON object with at most the key `id` (`cockpitapi.StreamEventData`; `{}` when there is none); the SSE `id:` field stays the stream's resume cursor and never carries a resource id; consumers ignore unknown keys.
2. **Typed event names, introduced only with their consumer.** An event carries a type name and at most a resource id, never content; every consumer refetches through the normal routes. Daemon types (step 3): `relay` (the tick that calls `relay/claim`) and `fleet-index` (`refreshFleetIndexCache`, bypassing its sweep-interval throttle). The SPA is also a consumer: step 3 adds `fleet-nodes` (id = `machine_id`) and `bus` (id = message id), and step 4 adds `rooms` (id = room id). `approvals` arrives with ADR-0008's consumer. The daemon wakes **only** on its own types and on **untyped** events (the legacy server's form, kept for side-by-side). It ignores other named types, so a fleet-wide bus or inventory change does not wake every daemon.
   Corrected 2026-12-14 (this supersedes the preceding sentence, which says the daemon also wakes on untyped events; the rule is `classifyStreamEvent` in `internal/daemon/stream.go`): the legacy stream service frames every event as `id: <seq>`, `event: <type>`, `data: <payload>` and its types are `session_pause`, `session_resume`, `hum` and `memory`; it never sends an untyped event, and its keep-alive is an SSE comment (`: hb`, every 15 s by default), not a `ping` event. The daemon therefore wakes only on its own types and treats a legacy stream as liveness only; any received line, comments included, counts toward liveness.
   **Keep-alive:** the server sends a `ping` event every `cockpitapi.StreamPingInterval` (25 s, below common proxy idle timeouts; the daemon already ignores `ping`, `classifyStreamEvent`). A consumer treats the stream as live only if some event arrived within `2 × StreamPingInterval`. A browser event stream cannot observe a `401`, so on a stream error the SPA probes `GET /v1/meta` to tell an expired session from a network failure. **Every consumer has a pull fallback.** The daemon keeps its poll timer. The SPA refetches on wake, on tab focus, and — **only while the stream is disconnected** — on one slow fixed timer, and it shows the disconnected state; it never polls while the stream is healthy.
   **Server side:** the Cockpit applies a rolling per-write deadline to each stream connection rather than no deadline, so a stalled reader is dropped, and it answers a stale or foreign `Last-Event-ID` with one synthetic wake for each event type it can publish to that consumer (it may also send one for any other type the contract defines, and no type twice), each with `{}` data (no resource id), exactly one of which carries the stream's current cursor in its `id:` field and the others none, so the consumer's next reconnect resumes from now.
3. **Per-machine token.** The stream accepts the machine tier (or read tier). The daemon authenticates the stream with the same machine credential it uses for writes, and **the admin token leaves workstations**. Order: machine token, then admin token as a side-by-side-only fallback, removed at production cutover. `admin_token_ref` remains valid only for operator tooling.
4. **`cockpit_url` covers the stream.** When `stream_url` is unset and `cockpit_url` (or `api_url`) is set, the stream URL is derived from it (`buildStreamURL` already appends `/v1/fleet-events/stream`, `stream.go:18-31`). An explicit `stream_url` still wins.

### Decision 6 — Daemon Pushes Node Inventory (Fulfils ADR-0005 Decision 4.1)

1. **Push, not pull.** The daemon `POST`s `/v1/fleet/nodes` with `cockpitapi.NodePushRequest` = `{label, inventory, doctor}` (`label` at the top level, omitted when none is configured; `inventory` required; `doctor` optional, absent before the first doctor run completes) on start, on change, and **at least once per `cockpitapi.InventoryMaxPushInterval` (1 h)**, so a quiet healthy machine still refreshes. Every push carries the latest doctor summary, once one exists, with its `generated_at`. Pushes never happen on a CLI or MCP startup path.
2. **Privacy boundary.** The pushed form **omits absolute local paths**: `repos[].root` and `overlays[].path` are dropped, and slugs, names and booleans are kept. `cockpitapi.DoctorSummary` carries `schema_version`, `generated_at`, `summary` (counts) and `checks` of `{id, status, mechanism}` only — no free-text messages, which can contain local paths. Also not pushed: the update check's free-text `error` and its local state-file `version`, and doctor `name`, `message`, `hint` and `details`. The full form stays on the loopback `GET /v1/inventory`.
3. **Bounded and offline-safe.** A 5 s deadline per push. Dispositions reuse `ClassifyHTTPStatus` (`spool.go:446`). Because inventory is last-writer-wins, it is **not** queued in the turn-keyed spool directories. The daemon records the digest of the last acknowledged document in `<data-dir>/inventory-push.json` (`0600`) and re-pushes on the next trigger. Change detection is a cheap `stat` of `profile.yaml` and `repos.json` on the janitor tick; full collection (which forks `git rev-parse` per overlay, `inventory.go:230`) runs only on start, heartbeat or detected change. The doctor summary runs machine-scope checks only, under a 20 s deadline, on start and once per `InventoryMaxPushInterval`.
4. **One endpoint, two readers.** The Fleet Board and `opskit fleet nodes` read the same `GET /v1/fleet/nodes[/{machine_id}]`. The list returns `{nodes: [Node]}` with **no paging in step 3** (fleets are small).
   - **`cockpitapi.Node`** (added in step 3) carries `machine_id`, `label`, `last_seen`, `inventory_received_at`, `inventory` (the pushed `NodeInventory`) and `doctor` (the same `cockpitapi.DoctorSummary` as in the push). Timestamps are RFC 3339 UTC.
   - **`last_seen`** is the server time of the machine's latest authenticated contact of any kind. It is shown as "last contact" and **never used as health**.
   - **`inventory_received_at`** is the server time of the latest inventory push. Data is **stale** when it is older than `2 × InventoryMaxPushInterval`.
   - **In step 3** the views show only what the push carries:
   - **Name:** `machine_id` plus the machine's **label**. The push includes the same label the daemon already sends on `relay/claim`, from one source: `cockpit.label` in `profile.yaml` (`schema/profile.schema.json`, `^[A-Za-z0-9._-]{1,40}$`; env override `OPSKIT_COCKPIT_LABEL`, `internal/cockpit/client.go:141,166`), resolved in `internal/daemon/daemon.go:239-245` and normalized by `sanitizeClaimLabel` (`relay.go:85,96-103`), which falls back to `machine_id`. It is operator-chosen text and is shown as-is.
   - **Repos:** slug, projection and existence only. `RepoInventory` has no sync or version state (`internal/daemon/inventory.go:44-52`), so per-repo drift is backlog.
   - **Doctor:** per-check `{id, status, mechanism}`, with the command to run on that machine for detail (`opskit doctor --board`).
   - **No fleet-index panel:** `opskit fleet status` reports only the index source path or load error (`cmd/opskit/fleet.go:54-61,381-385`), not its contents.

### Decision 7 — Token Tiers, Per-Machine Tokens, Enrolment & Human Sessions

1. **Tiers `read < machine < admin`**; a higher tier satisfies a lower requirement. **A human session satisfies the read tier** on every `GET` route and on the event stream, authenticated by cookie (`EventSource` cannot set headers). State-changing routes follow their own route-table row. **`machine` is the V2 name of today's `ingest` tier**. The kit keeps `ingest_token_ref` as the config key, so no profile migration is needed; doctor and docs call it the machine token. Every machine token is **bound to one `machine_id`** at issue. The server rejects (`403`) any write whose body `machine_id` differs from the token's binding, and stamps `machine_id` when the body omits it. Tokens are stored server-side as hashes only.
2. **Enrolment extends the existing path.** Today `opskit fleet join` applies `seed.cockpit` URLs and shared token refs and checks `seed.required_secrets` (seed applied at `internal/fleet/fleet.go:961-974`; secret check at `:852-893`). V2 extends it: the seed declares the per-machine token as a `required_secrets` entry with a hint, and the operator stores each machine's token under that machine's own secret ref. `fleet join` does not write `cockpit.machine_id`; the operator sets it in `profile.yaml` (`schema/profile.schema.json`, `cockpit.machine_id`, pattern `^[A-Za-z0-9._:@+~-]{1,64}$`), and it must be the id the machine token was issued for (item 1). In step 3 the token is issued by the server binary's own admin command. An HTTP issuing route is added only when a UI screen needs it (Decision 4 rule). There is no new pairing verb.
3. **Human sessions use a separate login secret.** `POST /v1/session` exchanges a dedicated **login secret** — never the admin bearer token, and not derivable from it — for a signed (HMAC), `HttpOnly`, `Secure`, `SameSite=Strict` session cookie. `DELETE /v1/session` revokes it. Holding the admin bearer therefore does not yield a human session, which is what makes "no bearer tier can approve" (item 6) meaningful. Every cookie-authenticated state-changing request must carry an `Origin` equal to the configured public origin (CSRF defence by mechanism). Login is rate-limited and uses a constant-time compare. **A non-loopback fleet instance must be served over HTTPS** (the cookie is `Secure`; Decision 12 for how). A DNS name is required only for remote approvals; where approvals are wanted, the hostname should be final before any passkey is enrolled in step 7, because changing host forces re-enrolment ([ADR-0008](0008-remote-approval-queue.md)). Step 3's sign-in is this login-secret form only. The session request body is `cockpitapi.SessionRequest` (contract 1.2), a single `login_secret` field, with the fixed responses given in the route table (`204` with a cookie; `400`, `401`, `403`, `429` with `Retry-After`, `501`); `DELETE /v1/session` has no body and answers `204`. The cookie name and attributes are **not part of the contract**: the cookie is `HttpOnly`, no client reads it, and a client learns whether it is signed in from the full form of `GET /v1/meta`. A session ends at the idle timeout only when it has had no request and no open event stream for that long, and at the maximum lifetime in any case; an open stream counts as use because the server re-verifies the session cookie when each stream ping is due, and a machine token's last-used time is not updated by that re-check. **Local mode (step 5):** the browser obtains its session by exchanging a per-launch random token, delivered in the URL fragment, for the cookie. The server also rejects any `Host` that is not a loopback literal (DNS-rebinding defence, the same posture as the daemon's loopback API: `securityMiddleware`/`isAllowedHost` in `internal/daemon/wakehttp.go:157-189`). Typing the login secret into the browser is an authentication input, not a kit-managed secret (Maintainer Decisions, item 3).
4. **One verifier seam.** All authentication goes through one `Verifier` interface that yields a principal `{kind: read|machine|admin|human, machine_id}`. The second profile behind it is identity asserted by a reverse proxy (any proxy presenting a verifiable signed assertion): **not in step 3, built before production cutover (step 7)**, on-deck backlog until then. It is optional for deployers; the login secret remains the default.
5. **Server secrets** (admin bearer secret, human login secret, session key, token-hash pepper) arrive by environment variable or file path. The server depends on no specific secrets manager.
6. **Approvals are human-session-only**, and the approving factor is a passkey assertion verified by the local daemon; both are specified in [ADR-0008](0008-remote-approval-queue.md). No bearer tier can approve.
7. **Secret values (`opskit equip store`).** Secret values are accepted **only over loopback, by the local-mode instance of the machine that will store them**; a fleet instance never accepts them, even on the operator's own desktop. No value-storing verb exists today: `opskit equip secret <NAME> <REF>` writes only a *reference* into `equip.yaml` and `runEquip` is not given stdin (`cmd/opskit/equip.go:20-28,75-95`; `cmd/opskit/main.go:78`). The kit resolves `env.`, `bws:`, `file:`, `keychain:` (macOS only) and `credman:` (Windows only) references but writes none (`internal/secrets/secrets.go:165-188`; `keychain_other.go:1,10-11`; `credman_other.go:1`). `opskit equip store`, designed in step 5, works from the terminal alone, so the UI is one caller of it. It writes through the same backend table the kit resolves from, with the backend chosen by the deployer. The first write backend is the OS-native store where the kit has one (`keychain:`, `credman:`); on Linux it is `file:` (`0600`) until an OS-native backend is added. No specific secrets manager is ever required. In local mode exactly one allowlist entry, for that verb only, may receive the value on stdin — never argv, never logged — behind the local session. **Machine B's settings and secrets cannot be changed from a browser pointed at machine A's fleet instance**: that would be remote execution, which stays deferred under ADR-0005 Decision 4.2. A fleet instance shows other machines' settings read-only with export.

### Decision 8 — Feature Cut, Simplified Rooms & Cutover

- **Keep:** Bus v2, fleet memory and search, wake stream, `GET /v1/fleet/index`, node inventory and Fleet Board, Rooms (simplified core).
- **Retire:** legacy raw events (the client already strips a trailing `/v1/events` from the ingest URL, `client.go:179`), token/cost rollups, outcome metrics, the legacy fleet-wide pause state (distinct from room `pause` below), kit-index and equipped-rules file endpoints. None of these is called by the client.
- **Memory search is FTS5-only** in the first slice. Ranking is BM25 plus recency, and `score` is still returned. The UI's result-mode indicator is a fixed "keyword" label until a vector capability exists. Step 3 has no recent-entries list and no kind/tag filters (backlog).
- **Rooms: simplified core** = exactly the Decision 3 room routes, plus **owner** actions for an operator UI via `POST /v1/rooms/owner/{action}` with `action ∈ {create, add_member, remove_member, send, force_turn, pause, close, mute, delete_seat, set_budget, dismiss, confirm_request, deny_request}` (human session or admin tier only). The role is named **owner**.
- **Cutover:** run V2 side by side; import bus and memory rows (memory vectors are not migrated); cut production over **only after Rooms is ported** and its re-expressed turn-state-machine tests and the conformance suite pass. **Import (decided 2026-12-16):** V1's bus and memory rows are imported from an **export file** read by a separate `ops-cockpit import` command; V2 never opens V1's database or files. The export file is the new Cockpit's own documented, versioned format: the exporter that reads the old system lives with the old system (the old kit, outside ops-kit and ops-cockpit), ops-cockpit contains no old-system knowledge, and the same import command is usable by anyone. The detailed field list is written when the command is built, before cutover (delivery step 7), not in step 3. As of 2026-12-16 nothing has been imported and no import command exists.

### Decision 9 — Model Routing, Kit-First

1. **One tier vocabulary:** `xhigh | high | medium | low | xlow`, plus `inherit` valid only for agents. The provider tier `standard` becomes `medium` (matching harness effort names). Schema validation rejects `standard` with a rename hint, with no load-time alias. Agent `model_tier` gains `xlow`; adapters clamp to the nearest native effort value. Accepted (Maintainer Decisions, item 2). The full blast radius:
   - `schema/providers.schema.json` (`modelSpec.tier`) and every private `providers.yaml` that uses `standard`;
   - three MCP tool input schemas with the tier enum (`internal/mcp/tools_providers.go:76,204,265`), a visible change to `ops_providers`/`ops_assign`/`ops_decide` callers;
   - the commented `fleet init` template (`cmd/opskit/fleet.go:515`).
2. **Work-type map** in `providers.yaml`: `routing.work_types.<kebab-id>: {tier, model?}`, validated by `schema/providers.schema.json`. Work-type names are operator-defined IDs, not a kit enum. An empty or absent map keeps today's behaviour.
3. **One resolver** in `internal/providers` (`work_type` → tier/model → existing `ResolveModel`, `catalog.go:201`). **`ops_assign` is the first consumer** (new optional `work_type` argument); `ops_decide` and agent dispatch adopt it only when they need it.
4. **Deferred:** escalation ladders and fallback chains wait until a consumer exists (Charter red flag 6).

### Decision 10 — Architecture View from Code-Graph Snapshots

- The architecture view is derived from code-graph snapshots pushed per repo and commit. The reference source is the third-party `codebase-memory-mcp` tool's JSON architecture output. There is no hand-maintained architecture file.
- The exporter does **not** live in the kernel: it is an opt-in pack or lives on the cockpit side. The server exposes a generic repo-artifact ingest, `PUT`/`GET /v1/repos/{slug}/artifacts/architecture`, keyed by `{slug, commit}`, opaque and size-bounded. Detailed design waits for step 6.

### Decision 11 — Honest State & Offline Rules

- Every new mechanism has an `opskit doctor` check reporting `absent | present-inert | armed | live` (`internal/doctor/doctor.go:30-33`), and the Fleet Board renders the same vocabulary. New checks: `cockpit.contract` (handshake), `cockpit.stream` (absent: no URL; present-inert: URL without a usable token; armed: configured, not connected; live: connected per daemon state), `cockpit.inventory` (live = last push acknowledged within two heartbeats).
- No new call blocks local CLI or MCP startup. Optional Cockpit calls keep tight deadlines and a clean local fallback. MCP gating reads cached files only.

### Decision 12 — Vendor Neutrality

- No hard-coded hostnames, no single-operator assumptions, no Cloudflare-specific (or any CDN- or cloud-specific) core. **TLS without a mandatory proxy:** the server either terminates TLS itself from a deployer-supplied certificate and key (Go standard library only), or listens on plain HTTP behind any TLS-terminating proxy or tunnel. **Fail closed:** a non-loopback bind must be configured with one of the two (built-in TLS, or an explicit "behind a TLS-terminating proxy" setting); otherwise the server refuses to start and names both options. Loopback binds are exempt. Product recipes belong in ops-cockpit's docs as examples, never as requirements. Kit-side cleanup: drop the vendor name from the `internal/cockpit` package doc and the "droplet" wording from `ErrNoToken` (ledger row "Vendor coupling in kit").

---

## Open Design Items by Step

Gaps raised by the [UI spec](../north-star/cockpit-v2-ui-spec.md) (section 14). Not designed here; each must be closed by that step's design before the step starts.

| Gap | Item | Closed by |
|---|---|---|
| G9 | Human transcript read that does **not** advance an agent's cursor — **hard requirement** for the chatrooms view | step 4 |
| G10 | Seat state, `doing`, turn status, budget used, briefing author in room detail | step 4 |
| G11 | Owner approve/deny of join requests | step 4 |
| G12 | Armoury capability name | step 5 |
| G13 | Non-secret settings projection for read-only settings on a fleet instance | step 5 |
| G14 | Local-mode run route, preview/apply binding | step 5 |
| G16 | Allowlist membership for existing verbs | step 5 |
| — | One machine running both a fleet instance (for its other machines) and local mode (for its own settings): one process with two listeners, or two processes | step 5 |
| G15 | Add/edit/remove custom providers | on-deck backlog |
| G18 | Architecture CLI verb, commit list, snapshot metadata | step 6 |
| — | Notification channel for phone approvals (web push needs a service worker, which affects the content-security policy) | step 7 |
| — | Cockpit distribution and install: how a user obtains the Cockpit (release binaries per OS and architecture, a container image, or both), whether and how the kit helps install or update it, and the precondition that a public install path needs publicly downloadable release assets | before the first Cockpit release; does not block step 3 |

---

## Delivery Track

| Step | Repo | Content |
|---|---|---|
| **1a** | ops-kit | **Override single-use race fix** (exclusive claim), **permanent non-disableable policy floor** via one rule table, **override TTL cap**. |
| **1b** | ops-kit | **Override scope and tamper coverage:** policy evaluation considers **every** finding and an override must cover each one (today evaluation stops at the first finding, so an override for one rule lets the rest of a compound command through, floor rules included); **one protected-path table** covering override files, both trust ledgers and the daemon token; close relative-path bypasses of the tamper rule (for example after `cd` into the directory). |
| **1c** | ops-kit | **Trust gates and policy pinning:** one shared human-presence gate replacing the four copies; closing the `adopt` gaps (`--apply --yes-recommended` under an agent ancestor, ungated `--trust-overlay`, fail-open ancestry); a keystroke requirement; TTY trust-pinning of policy weakening in an existing ledger. The ledger choice and shape are decided once, in 1c. Prerequisite for local mode (Decision 1.2). |
| **2** | ops-kit | This ADR, the `cockpitapi` package and the conformance harness, [ADR-0008](0008-remote-approval-queue.md) threat model, [UI spec](../north-star/cockpit-v2-ui-spec.md). **Step 3 is gated on the maintainers accepting this ADR only.** |
| **3** | both | Create ops-cockpit. Server core and shell: auth (Decision 7), bus, memory FTS + `GET /v1/memory/{id}`, node inventory push and Fleet Board, typed stream, memory search UI. Kit side: `--json` envelope, the step-3 verbs (`memory search`, `memory show`, `bus get`, `fleet nodes`) on shared handlers, doctor checks, `cockpit_url` stream derivation, machine-token stream auth. |
| **4** | both | Simplified Rooms + owner actions + chatrooms UI + `opskit room` verbs; re-expressed turn-state-machine tests. |
| **5** | both | Armoury: pack and repo-loadout verbs in the kit, local-mode settings UI, fleet-instance read-only + export, routing (Decision 9). |
| **6** | both | Architecture viewer (Decision 10). |
| **7** | both | Approvals build ([ADR-0008](0008-remote-approval-queue.md)) and production cutover. |

---

## Amends / Supersedes

- **ADR-0002, Context 1 and Decision 4** (as originally worded, before its 2026-12-16 generic rewording: the former hosted Cockpit "… is the real-time multi-machine coordination authority"): amended. The authority is any host running ops-cockpit, and no vendor is implied (Decision 12).
- **ADR-0002, Context 3 and Decision 2 Phase 2A item 3** (as originally worded: a "typed HTTP client matching" the routes of the former hosted Cockpit): reversed in direction. The shipped client now defines the contract and the server conforms (Decision 3). The "unified host" promised for Phase 3 is fulfilled: one origin, with `cockpit_url` covering the stream too.
- **ADR-0002, Decision 2 Phase 2B** ("SSE `/v1/stream`"): corrected. The route the code uses is `/v1/fleet-events/stream` (`stream.go:30`), now made wake-only and typed (Decision 5).
- **ADR-0002, Consequences** (secret-ref-only `read_token_ref`/`ingest_token_ref`): preserved. The ingest tier is renamed *machine* server-side and bound per machine, and the admin token leaves workstations (Decisions 5, 7).
- **ADR-0005, Decision 4.1** (versioned `--json` contracts; daemon node-inventory telemetry): the telemetry half was **accepted but never built** and is fulfilled by Decision 6, with the amendment that absolute paths are stripped and a doctor summary is added. The `--json` half is amended by Decision 4's single envelope.
- **ADR-0005, Decision 1.3** (update-check surfaced via "Cockpit telemetry"): fulfilled through `update_check` in the pushed inventory.
- **ADR-0005, Decision 4.2** (push-style remote execution deferred to a dedicated security ADR): remote rollout **execution** (`upgrade`, `fleet update`) stays **deferred and unchanged**. [ADR-0008](0008-remote-approval-queue.md) is the dedicated security ADR that 4.2 called for, scoped to **single-use approvals only**; it authorizes no other remote execution.

---

## Non-Goals

- No web server, UI code or `opskit ui` verb in the kit; no fleet-instance mutation of any machine's files.
- No remote command execution, rollout, or `opskit spawn` (ADR-0005 Decision 4.2 stands).
- No consolidation or containerization of the legacy Node services; no porting of routes the client does not call.
- No server-side embedding model and no vector search in the first slice; no document-search view.
- No proxy-asserted identity profile before step 7, and no multi-user accounts or RBAC: the login secret is a single operator role, and multi-user accounts are on-deck backlog. No dependency on a specific secrets manager.
- No escalation ladders or fallback chains in routing; no architecture exporter in the kernel.
- No new pairing command; no new trust-ledger file.

---

## Charter Mapping

| Decision | Charter value served | Red flag avoided |
|---|---|---|
| 1 Sibling repo, two modes | Minimal kernel, clean scope | #1 bolted-on shape (UI inside kernel); #3 startup tax |
| 2 Go single process | Integrated by design; performant hot paths | #6 premature complexity (multi-service) |
| 3 Client is the contract | Single source of truth | #2 copy-paste divergence (two contracts) |
| 4 One implementation, two front ends + envelope | Single source of truth; token discipline | #2 CLI/MCP copies; #3 tool sprawl |
| 5 Wake-only typed stream | Mechanical enforcement | #4 acting on pushed data; #6 speculative event types |
| 6 Inventory push | Honest state; offline-first | #3 startup tax; #5 leaked personal paths |
| 7 Tiers + per-machine tokens | Mechanical enforcement at boundaries | #4 admin token on workstations; plaintext secrets |
| 8 Feature cut | Delete or unify rather than shim | #1 porting dead legacy surfaces |
| 9 Kit-first routing | Single source of truth | #6 ladders without a consumer; #2 two tier vocabularies |
| 10 Snapshot-derived architecture | Minimal kernel | #1 exporter in kernel; hand-maintained drift |
| 11 Honest state | Honest diagnostics | Structurally-inert machinery |
| 12 Vendor neutrality | Universal kernel | #5 hardcoded hostnames / single-operator coupling |

---

## Consequences

- **Step-3 verification (UNVERIFIED):** whether current major browsers keep a `Secure` session cookie on plain `http://localhost`. Local mode and local development of fleet mode depend on it. If a major browser drops it, the cookie omits `Secure` for loopback binds only.
- The kit stays a single binary with no web surface. Cockpit V2 is optional at every layer, and a workstation without it loses nothing local.
- Contract drift between client and server becomes a compile error (`cockpitapi`) or a failing conformance run in either repo's CI, instead of a production incident.
- Workstations stop holding the admin token. A leaked machine token is scoped to one `machine_id` and can be revoked alone.
- Accepted pre-`v0.1.0` breaking changes: the `--json` envelope (one release in which `opskit upgrade --yes` without `--json` shows an empty post-upgrade preview, only for upgrades started from a pre-envelope binary) and the provider tier `standard` → `medium` rename (private `providers.yaml` files and the MCP tier enums change).
- Alternatives rejected at acceptance: a permanently stable top-level shape for the upgrade preview payload (a shim); a load-time `standard` alias (two vocabularies); terminal-only secret entry with no value-storing verb (leaves CLI-only and UI users without the capability).
- Local mode depends on hardening step 1c: until the `adopt` gaps close, the allowlist is the only barrier between the local UI and trust-granting flags.
- The Rooms rewrite and the loss of the legacy executable test suite are the main delivery risks. Production cutover is gated on re-expressed tests, not on calendar.
- Fleet memory search loses semantic recall until the client-side embedding pipeline (backlog) lands, and gains predictable latency in exchange.
