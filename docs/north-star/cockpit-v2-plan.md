---
name: cockpit-v2-plan
title: "Milestone 2: Cockpit V2 Control Plane & Fleet Armoury Plan"
purpose: "Living delivery plan for Cockpit V2: verified starting state of the kit, pointers to the decisions ratified in ADR-0007, the delivery track, and the on-deck backlog."
status: active
scope: kit-baseline
archetype: plan
---

# Milestone 2: Cockpit V2 Control Plane & Fleet Armoury — Plan

> **Status:** Decisions are recorded in [ADR-0007](../adr/0007-cockpit-v2-control-plane.md) (**Accepted** 2026-12-14, with its four open decisions resolved and the hardening track 1a / 1b / 1c ratified). Remote approvals are in [ADR-0008](../adr/0008-remote-approval-queue.md), and screens in the [UI spec](cockpit-v2-ui-spec.md). This doc tracks delivery; the ADRs hold the contracts.

> **Step-3 status (2026-12-15):** The step-3 build is merged in both repositories: ops-kit, and ops-cockpit (`hive-controls/ops-cockpit`, a separate repository that is not public yet). The contract version is 1.4. ops-cockpit's CI runs the kit's conformance suite against a freshly built server on every pull request (112 cases). **Not done:** V2 is not deployed anywhere; the side-by-side deployment is still to do, and a written proposal for it is being prepared. The override-scope work of hardening step 1b is unmerged while the shell analyser is redesigned ([ADR-0009](../adr/0009-policy-floor-shell-analysis.md)). **Nothing wakes a daemon at step 3:** a daemon pushes its node inventory on start, when it sees `profile.yaml` or `repos.json` change, and at least once per `cockpitapi.InventoryMaxPushInterval` (1 h) (`internal/daemon/nodepush.go`); a transient failure is retried after 30 s, doubling to at most 10 min. No stream event prompts a push: a `relay` wake runs the daemon tick, which only re-checks those same triggers. The Fleet Board therefore shows the last reported state with its age, until that state is stale (`inventory_received_at` older than 2 h, `2 × InventoryMaxPushInterval`).

---

## 1. Mission & Product Intent

Deliver Cockpit V2, an optional control plane and web UI in the sibling repo `hive-controls/ops-cockpit`, while `ops-kit` stays a standalone, offline-first single binary with no web surface (per the [Review Charter](review-charter.md) and [Architecture](architecture.md)).

Core outcomes:
1. **Relocatable single-unit deployment:** one Go binary and one SQLite file in a multi-arch container (`linux/amd64`, `linux/arm64`) plus compose, runnable on any VPS, private-network host, local Docker or single-board computer without host-specific glue.
2. **Fleet visibility:** a Fleet Board fed by daemon-pushed node inventory and doctor summaries, Bus v2, fleet memory search, and `GET /v1/fleet/index`.
3. **Fleet Armoury:** a local-mode settings UI that runs only allowlisted `opskit ... --json` verbs; settings on a fleet instance are read-only with export; kit-first model routing.
4. **Remote approvals:** human-session approval of single-use overrides, where the approving factor is a passkey assertion verified by the local daemon; specified in [ADR-0008](../adr/0008-remote-approval-queue.md).

---

## 2. Verified Starting State in `ops-kit`

The earlier draft of this section overstated what exists. Corrected against the code as it stood when ADR-0007 was written (2026-12-14):

| Surface | What actually exists | Gap Cockpit V2 must close |
|---|---|---|
| **Cockpit HTTP client** (`internal/cockpit/client.go`) | Calls Bus v2, Rooms + relay, `POST /v1/memory`, `GET /v1/memory/search`, `GET /v1/fleet/index`. Two base URLs (`api_url` reads, `ingest_url` writes); `cockpit_url` fills both but **not** `stream_url`. Wire types are internal to the kit | Wire types move to an exported `cockpitapi/` package; the client becomes the contract (ADR-0007 D3) |
| **Wake stream** (`internal/daemon/stream.go`) | SSE on `/v1/fleet-events/stream` with `Last-Event-ID` and backoff, authenticated with the **admin** token. Every non-ping event triggers a full tick | Typed events, per-machine token, `cockpit_url` derivation (D5) |
| **Node inventory** (`internal/daemon/inventory.go`) | Collected read-only, but served **only** on the daemon's loopback `GET /v1/inventory`, never pushed. Contains absolute local paths | Push without paths, plus a doctor summary (D6); fulfils ADR-0005 Decision 4.1 |
| **CLI `--json`** | Inconsistent: `schema_version` (`doctor`, `upgrade`), `version` (`sync`, `fleet`, `adopt`), unversioned (`pack`, `bus`). Only `adopt` has a schema file | One versioned envelope (D4) |
| **CLI verbs** | No `memory` or `room` verb; `bus` = `send`/`inbox` only; `pack` = `list`/`show` only. Most bus lifecycle and all room actions exist only as MCP tools | One shared handler per action, called by both CLI and MCP; a verb for every UI action, not every MCP action (D4) |
| **Override tokens** (`internal/policy/override.go`) | Single-use, TTY-gated tokens; policy evaluation stops at the first finding | Race fix, floor, TTL cap (1a); every-finding coverage and protected paths (1b); remote approval per ADR-0008 |
| **Trust gates** | Four separate human-presence gate copies; `adopt --apply --yes-recommended` runs under an agent ancestor with no TTY; `adopt --trust-overlay` is ungated | One shared gate, `adopt` gaps closed (1c); prerequisite for local mode |
| **Provider catalog** (`schema/providers.schema.json`, `internal/providers/`) | Provider tiers `xhigh/high/standard/low/xlow`; agent `model_tier` `inherit/xhigh/high/medium/low` projects to harness effort only and never resolves through providers. `embed` capability is declared but has no consumer | One vocabulary, work-type map, one resolver with `ops_assign` as first consumer (D9) |

---

## 3. Decisions — Resolved in ADR-0007

The six scoping questions are closed. Do not reopen them here; amend the ADR instead. ADR-0007's four open decisions are accepted: one release across the `--json` envelope change in which `opskit upgrade --yes` without `--json` shows an empty post-upgrade preview (only for upgrades started from a pre-envelope binary), `standard` → `medium` with no alias, the login credential exempt as an authentication input, and a new `opskit equip store` verb (loopback-only for the UI).

| Former question | Resolution | ADR-0007 |
|---|---|---|
| 1 Repo & packaging | Sibling repo `ops-cockpit`; one binary, `fleet` and `local` modes; the kit gains no web server | D1 |
| 2 Backend | Go, CGo-free, `modernc.org/sqlite`, single process, fresh schema; not a Node consolidation | D2 |
| 3 Feature cut | Keep bus, memory (FTS5-only), stream, fleet index, inventory, simplified Rooms; retire legacy telemetry surfaces; cut over after Rooms | D3, D8 |
| 4 Armoury mutation boundary & routing | Local mode runs allowlisted `opskit --json` argv only; a fleet instance is read-only + export; one tier vocabulary and a work-type map (`standard` renamed `medium`, no alias); no ladders yet | D1, D4, D9 |
| 5 Auth & hosting | `read < machine < admin` tiers, per-machine tokens via `fleet join`; separate login secret for human sessions (not the admin bearer); one verifier seam; proxy-asserted identity profile not in step 3, built before production cutover; HTTPS via built-in TLS or any TLS-terminating proxy | D7, D12 |
| 6 Approvals & cutover | Human-session approvals with a passkey assertion verified by the local daemon, in [ADR-0008](../adr/0008-remote-approval-queue.md); side-by-side, import bus + memory, cut over after Rooms | D7.6, D8 |

---

## 4. Delivery Track

| Step | Content | Done when | Status |
|---|---|---|---|
| **1a** | Kit: override single-use race fix (exclusive claim), permanent non-disableable policy floor via one rule table, override TTL cap | Merged with negative-control tests | Merged |
| **1b** | Kit: override scope and tamper coverage — evaluate every finding and require an override to cover each; one protected-path table (override files, both trust ledgers, daemon token); close relative-path tamper bypasses | Merged with negative-control tests | Accepted track; the draft is unmerged while the shell analyser is redesigned (2026-12-15, [ADR-0009](../adr/0009-policy-floor-shell-analysis.md)) |
| **1c** | Kit: trust gates and policy pinning — one shared human-presence gate replacing the four copies, `adopt` gaps closed, keystroke requirement, TTY trust-pinning of policy weakening in an existing ledger (choice and shape decided in 1c) | Merged with negative-control tests; unblocks local mode | Accepted track |
| **2** | ADR-0007, `cockpitapi` package + conformance harness, ADR-0008 threat model, UI spec | **ADR-0007 accepted** (the only gate on step 3); `cockpitapi` merged | ADR-0007 accepted; `cockpitapi` and the documents merged |
| **3** | Create `ops-cockpit`. Server core and shell: auth, bus, memory FTS + entry detail, node inventory push and Fleet Board, typed stream, memory search UI. Kit: `--json` envelope, `opskit memory search` and `show`, `opskit bus get`, `opskit fleet nodes` on shared handlers, doctor checks, stream token and URL changes | Conformance suite green in ops-cockpit PR CI; V2 running side by side | Build merged 2026-12-15 in both repositories; side-by-side deployment not done |
| **4** | Simplified Rooms + owner actions + chatrooms UI + `opskit room` verbs | Re-expressed turn-state-machine tests and conformance green | Not started |
| **5** | Armoury: pack and repo-loadout verbs, local-mode settings UI, fleet-instance read-only + export, routing | Every Armoury action has a CLI verb (D4) | Not started |
| **6** | Architecture viewer from code-graph snapshots (exporter outside the kernel) | Snapshot ingest + viewer live | Not started |
| **7** | Approvals build (ADR-0008) and production cutover | Bus + memory imported (export file via `ops-cockpit import`, ADR-0007 D8; nothing imported yet); production on V2 | Not started |

---

## 5. On-Deck Backlog

Recorded as next up; **not** built in step 3.

- **Vector search pipeline:** client-side embeddings through the kit's `embed` provider capability (declared today, no consumer yet); no model on the server; old vectors are not migrated.
- **Local-mode scaffolding:** the loopback launch-token flow and the compiled argv allowlist runner, ahead of the step 5 settings screens (requires hardening step 1c).
- **`approvals` stream event type:** added together with its daemon consumer (ADR-0008), not before.
- **Second sign-in profile (identity asserted by any reverse proxy presenting a verifiable signed assertion):** behind the existing verifier seam; not in step 3, built before production cutover (step 7). The login secret stays the default.
- **Multi-user accounts:** the login secret is a single operator role.
- **Fleet Board per-repo drift:** needs sync/version state in the pushed inventory (none today).
- **`machine_id` on fleet-index machines**, enabling a fleet-index panel with its own CLI verb (index machines carry only a free-form `name` today).
- **Memory recent-entries list and kind/tag filters.**
- **Stable doctor reason codes** in the pushed summary (path-free), beyond `{id, status, mechanism}`.
- **Custom provider add/edit/remove** verbs and UI (UI spec G15).
- **Removing a retired machine from the Fleet Board:** needs a server-side admin action. Revoking the machine's token (Decision 7) stops its pushes but does not remove its node record, which would stay on the Board as stale.
- **Cockpit distribution and install** (open design item in ADR-0007): how a user obtains the Cockpit (release binaries per OS and architecture, a container image, or both), whether and how the kit helps install or update it, and the precondition that a public install path needs publicly downloadable release assets. To be settled before the first Cockpit release; does not block step 3.
- **Deferred:** a document-search view.
