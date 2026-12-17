---
name: cockpit-v2-ui-spec
title: "Cockpit V2 UI & Interaction Specification"
purpose: "Implementation-ready UI and interaction design for the optional Cockpit V2 companion web app, reconciled with ADR-0007: information architecture, per-view wireframes, data bindings, shared and view-specific states, per-action route/verb/step parity tables, design tokens, stack and dependency budget, testable acceptance criteria, gaps against the ADR, and open questions."
status: draft
scope: kit-baseline
archetype: spec
---

# Cockpit V2 — UI & Interaction Specification

> **Status:** Draft. Reconciled with [ADR-0007](../adr/0007-cockpit-v2-control-plane.md) (Accepted 2026-12-14). **The ADR wins every disagreement**; this spec references its decisions as "D<n>" and does not restate them. Remote approvals belong to [ADR-0008](../adr/0008-remote-approval-queue.md) (step 7). The delivery plan is [Cockpit V2 plan](cockpit-v2-plan.md).
> Authored to a strict standard (code is truth; every element has *what / why / how / where its data comes from*; every state explicit). Anything the ADR does not provide is listed in [§14 Gaps against ADR-0007](#14-gaps-against-adr-0007); anything undecided in [§16 Open questions](#16-open-questions). No decision is invented silently.

## 0. Overview

### 0.1 Goal, roles, delivery steps

Cockpit V2 is a single-page app (SPA) embedded in the ops-cockpit server (D1), which lives in a separate repository that is not public yet. It lets the **owner** see what `ops-kit` is doing across machines and, where safe, act. It is optional: every UI action also has a CLI verb (D4.1).

| Role | Needs |
|---|---|
| **Owner** | Fleet truth in seconds; steer rooms; (later) approve. Often on a phone. |
| **Operator at a workstation** | Edit this machine's settings with a safe preview (local mode). |
| **Reviewer** | Read-only, exportable evidence (fleet mode). |
| **Agent seat** | Not a UI user; its text is *untrusted content* the UI renders safely. |

Delivery steps use the ADR's names exactly (Delivery Track). Every view and action below is tagged with its step.

| Step | UI content |
|---|---|
| 1a / 1b / 1c | Kit hardening, no UI. **Local mode ships no earlier than 1c merging (D1.2).** |
| 2 | ADR, `cockpitapi`, this spec. |
| **3** | Server core and shell: sign-in, read-only Bus inbox, Memory search + entry view, Fleet Board (§3–§6). |
| **4** | Rooms and chatrooms UI (§7). |
| **5** | Armoury: fleet-mode read-only + export, local-mode editable settings (§8). |
| **6** | Architecture viewer (§9). |
| **7** | Approvals and production cutover (§10, ADR-0008). |

### 0.2 Verified data model and findings (code at the ADR's commit)

| Family | Source | Note shaping the design |
|---|---|---|
| Node inventory | `NodeInventory`, `OverlayInventory`, `RepoInventory` (`internal/daemon/inventory.go`); `GET /v1/fleet/nodes` → `{nodes:[cockpitapi.Node]}` | Each `cockpitapi.Node`: `machine_id`, `label`, `last_seen` (latest contact of any kind: liveness only), `inventory_received_at`, the pushed inventory, `doctor` (`cockpitapi.DoctorSummary`: `schema_version`, `generated_at`, `summary`, `checks[{id,status,mechanism}]`; D6). Paths are omitted from the push; the UI never renders one. `RepoInventory` has **no sync or version state** (`inventory.go:44-52`). `update_check` = `UpdateCheckState` (`updatecheck.go:42`). |
| Doctor | `Report`, `BoardRow`, `MechanismState` (`internal/doctor`) | Pushed form carries `{id, status, mechanism}` per check only (D6.2), no message text. `doctor` maps `skip → absent` when a check has no stamp, so the UI always shows `status` beside `mechanism`. |
| Bus | `BusEnvelope`, `BusListParams` (`internal/cockpit/client.go`) | `GET /v1/bus/messages` → `{messages, next_cursor}`. |
| Memory | `FleetMemoryHit` | No `tags`/`created_at` today; step 3 shows them when present. |
| Rooms | `RoomSummary`, `RoomDetailResponse`, `SeatInfo`, `RoomMessageRecord`, `RoomPinLine`, `RoomBrief`, `RoomRequestSummary` | Client reads are `POST /v1/rooms/read`: machine tier and cursor-advancing, unusable by a human session. |
| Fleet index | `GetFleetIndex`, `fleetindex.Machine` | Curated, optional (`404` legal). `Machine` has `name` and **no machine-id field** (`internal/fleetindex/types.go:22`), so it cannot be joined to inventory; unused in step 3. |
| Providers / profile | `schema/providers.schema.json`, `formats.ProfileConfig` | Secret **references** only. |

---

## 1. Shared rules (apply to every view)

### 1.1 Two modes, runtime discovery (D1, D3.4)

* One SPA. Unauthenticated, `GET /v1/meta` returns only `{contract_version, mode}` (D3.4); the sign-in page uses it for the mode badge. With a human session or read tier it returns the full `{contract_version, server_version, mode, capabilities[]}` and the shell renders **only what the server reports**. A human session satisfies the read tier on every `GET` route and the event stream (D7.1). No build-time feature flags. Unknown capabilities are ignored; a known capability that is absent removes its nav entry, and its URL shows **Not offered by this server**. If meta fails: full-page *Cannot determine what this server offers* + Retry, no default nav.
* Capability → nav: `fleet.nodes` Fleet · `memory` (+`memory.search.fts`) Memory · `bus` Bus · `rooms` (+`rooms.owner` controls) Rooms · `artifacts.architecture` Architecture · `approvals` Approvals. `stream.typed` absent ⇒ **Live updates paused** by design. Armoury has no capability yet (G12), so its nav entry is hidden until one exists.
* **`fleet` mode (the shared, network-reachable instance, wherever it runs: cloud VM, home server or desktop):** settings screens are **read-only with export** (D1.1); a fleet instance never mutates any machine's files, including its own host's.
* **`local` mode (loopback, step 5 UI; not before 1c, D1.2):** binds loopback only and rejects non-loopback `Host`. Its settings UI can only run the **compiled-in allowlist** of `opskit <verb> … --json` invocations (D1.1). **Trust and approval actions are terminal-only** through the local runner and every bearer tier; the one remote path is the passkey approval defined by [ADR-0008](../adr/0008-remote-approval-queue.md) (step 7) (D1.2). The allowlist never contains `override`, `hook trust`, `git-gate trust`, `fleet trust`, `adopt --apply`, or any `--trust-*` flag, so the UI shows a **Terminal-only card** (what it does, exact command, Copy) instead of a button.
* Mode badge (text, always visible once known): `Fleet · {host}` / `Local · this workstation`.

### 1.2 Parity (D4)

Every state-changing or data-reading UI action carries, **in one row**, its route (with tier from the ADR route table), CLI verb and step. Rows with no ADR route or verb are not specified further; they are in §14. Exempt: `POST`/`DELETE /v1/session` (authentication, D4.1) and `GET /v1/meta` + the wake stream (boot/transport plumbing; `opskit doctor` already reports the cached handshake, D3.4/D11). Mechanical enforcement: the app ships `parity.json` (`action_id`, method, route, CLI verb, step, status `existing|planned`); CI fails if a `fetch` call site lacks a row or an `existing` row names a verb absent from `opskit help`. CLI `--json` output is the D4.3 envelope (`kind` = `<verb>.<sub>`).

### 1.3 Honest state vocabulary (D11)

**Mechanism state** (`absent | present-inert | armed | live`), shape + word + colour, never colour alone:

| State | Shape | Word |
|---|---|---|
| `absent` | dashed ring | Absent |
| `present-inert` | ring with bar | Present, inert |
| `armed` | ring with centre dot | Armed |
| `live` | disc with tick | Live |

**Evidence state** (what the UI knows about the datum), orthogonal to the above: `fresh`; `stale` (**old data, not lost contact**: `inventory_received_at` older than twice `cockpitapi.InventoryMaxPushInterval` (currently 1 h); hatch + word + age, text keeps full contrast); `not reported` (dashed chip, **never** rendered as `absent`, `live` or "OK"); `derived` (computed client-side, tooltip names inputs); `error`.
Rules: **H1** never infer health from missing data. **H2** a roll-up is never greener than its weakest child and counts *not reported*. **H3** every node datum shows its age: inventory age from `inventory_received_at`, the doctor summary's own age from `doctor.generated_at` where it differs, and `last_seen` as **Last contact** (liveness only, never drives health). **H4** no demo/fixture data in production. **H5** derived values are labelled. **H6** owner actions never update optimistically (Pending → refetch). **H7** failure copy names what failed, status, and last-good time. **H8** results state the mode that produced them. A `skip` check is shown as **Skipped**, not "Absent".

### 1.4 Shared states (every view points here; views list only their exceptions)

| State | Behaviour and copy |
|---|---|
| Loading | Skeleton after 150 ms; `aria-busy`; after 10 s "Still loading…" + Retry. Previous data stays visible (marked) during refetch. |
| Empty, first run | Only where the route returns a complete, unfiltered list (Fleet, Rooms): says what populates the view and gives the exact command (TerminalCommand rule, §1.5). Filtered or paged lists (Bus, Memory) never claim nothing exists: filter-aware copy with actions to widen. |
| Empty, filtered | Active filters as removable chips + **Clear filters**. |
| Partial | Render what loaded; section-level error + **Retry section**; roll-ups say "n unavailable". |
| Stale / Degraded | Stale per §1.3. Degraded = stream down: **Live updates paused** (below); views keep working, stamped "as of {time}". |
| Error | "Could not load {thing} ({METHOD path} → {status}). Last loaded {time}." + Retry + details disclosure. `{error, hint}` from the server shown verbatim (never contains the bearer, D3). |
| Unauthenticated (401) | Session gate re-authenticates **in place**; route and in-memory drafts preserved; failed `GET`s are retried once; state-changing requests are never retried automatically (the user re-submits). |
| Forbidden (403) | "Your session cannot {verb}." Naming the missing tier only. |
| Not offered | "Not offered by this server." |
| Rate-limited (429) | Honour `Retry-After`, countdown text. |
| Pending / failed action | Control shows **Pending…** until refetch confirms; failure inline with server message + Retry; state unchanged (H6). |

**Live updates and refetch (specified once; views cite it).** The stream is wake-only (D5.1): an event is a *type* and at most an *id*, never data. The SPA maps type → query keys and **invalidates** them, so active views refetch through their normal routes; inactive views are marked stale and refetch on next visit. Step 3 types: `fleet-nodes` (id = `machine_id`) and `bus` (id = message id); step 4 adds `rooms` (id = room id) (D5.2). Wakes are coalesced within 250 ms; on reconnect or a detected gap every active query is invalidated. Refetch also runs on route entry and tab focus. **Live** means a `ping` or event arrived within twice `cockpitapi.StreamPingInterval` (currently 25 s); an open connection alone is not Live (a half-open connection stays open). Otherwise the state is **Live updates paused — refreshing every N seconds**: **one** fixed timer (N = 60, not adaptive, visible tab only) refetches active views, no timer runs while Live, **Refresh now** stays, and views show "as of {time}". On a stream error the SPA probes `GET /v1/meta` (an event stream never exposes a `401`): `401` opens the session gate; a network failure shows **Offline**; any other answer means *paused*, with reconnect and backoff. **Offline** = the server cannot be reached at all; **paused** = reachable but the stream is not delivering. One polite announcement per indicator state change, never per refetch.

### 1.5 Security and privacy obligations

* **Secret values never appear in, or pass through, a fleet instance** (even one on the operator's own desktop); fleet-mode screens show secret **references** and a *resolves yes/no* flag only. **Local mode** adds a Terminal-only card for storing a value and a value-entry dialog that hands one value to `opskit equip store` over loopback (D7.7, §8 Secrets tab); the dialog never echoes, stores or persists the value.
* **Sign-in credential (D7.3).** The login secret is a *separate* credential from any bearer tier; typing it is an **authentication input**, exempt from the secret-value rule (accepted, ADR-0007 Maintainer Decisions item 3). The form is `method="post"` so the secret can never reach a URL; the field is `type="password"`, `autocomplete="current-password"`, sent only to `POST /v1/session`, cleared immediately, never persisted. Passkey sign-in is later.
* **Untrusted content and operator text.** Bus bodies, room messages, memory bodies and operator text (labels, overlay names, slugs) render as inert text: no HTML, no auto-loaded images. Unicode format characters (bidirectional overrides, zero-width) are stripped from operator text, which is isolated with `<bdi>`. Links in bodies get **Open** only for `http`/`https` (`rel="noopener noreferrer"`), otherwise stay text; a reporter-supplied release link shows only if `https` and always displays its host.
* **TerminalCommand rule (one rule for every copyable command).** A dynamic value (project, query, machine id, overlay name, slug) is inserted into a displayed or copied command only if it matches `^[A-Za-z0-9._:/-]{1,128}$`; otherwise the command shows a placeholder (`<query>`, `<project>`, `<machine-id>`) and **Copy** copies the **placeholder form**. The copied string always equals the displayed string. Machine labels are never inserted; commands use the id.
* **No paths/hostnames** from reporters rendered; machines shown by label (when pushed) with `machine_id` beside it. Example hosts in copy: `workstation-a`, `cockpit.example.com`.
* **CSP-ready build:** no inline script/style, no third-party origins, no web fonts; same-origin `fetch`/`EventSource` only; tokens never in web storage (session is an `HttpOnly` cookie the SPA cannot read). The SPA must be served from the server's configured public origin (state-changing calls are `Origin`-checked, D7.3).
* **Neutral language:** no brand, operator or host names; the human operator is the **owner**.

### 1.6 Cross-cutting acceptance criteria

| ID | Criterion |
|---|---|
| X-1 | `axe-core`: 0 serious/critical for every view × state fixture × light/dark. |
| X-2 | Everything operable by keyboard; visible focus ≥ 3:1; dialogs trap and restore focus; `Esc` closes; no traps. |
| X-3 | Text ≥ 4.5:1, non-text ≥ 3:1, both themes, checked from compiled tokens in CI. |
| X-4 | At 320 CSS px no 2-D scroll except inside labelled code/matrix/diff regions; 200 % text resize without loss. |
| X-5 | Targets ≥ 44 px on coarse pointers, ≥ 24 px otherwise. |
| X-6 | Single-key shortcuts are disableable in Preferences and inactive inside inputs (WCAG 2.1.4). |
| X-7 | **Canary-secret test:** a canary typed into every input never reaches storage, cookies the SPA can read, URLs, console, query cache, or any request other than the one it targets (login secret → `POST /v1/session` only; the step-5 value dialog, if shipped, → its one route only). |
| X-8 | Network blocked ⇒ every view shows Error with request name and last-good time; production bundle contains no fixture data. |
| X-9 | `prefers-reduced-motion` honoured; no state conveyed by animation alone. |
| X-10 | Every state chip has glyph **and** text (DOM test over all fixtures). |
| X-11 | `parity.json` check passes (§1.2). |
| X-12 | Light/dark follow OS by default, overridable, persisted without a flash of the wrong theme. |
| X-13 | Dates in user locale with ISO in `<time datetime>`; relative ages refresh ≤ every 30 s and are never announced. |
| X-14 | Focus moves to the page `h1` (`tabindex=-1`) after a route change and to the first newly loaded item after **Load older**; section errors use `role="alert"`; icon-only controls have accessible names (menu, overflow, **Copy command: …**); the live indicator announces each state change once. |
| X-15 | `forced-colors: active`: the four mechanism glyph shapes, stale hatch and focus ring remain distinguishable without colour. |
| X-16 | **TerminalCommand injection test:** `x"; rm -rf ~ #`, `$(…)`, a newline, a backtick and a label with spaces, as project, query, id or label, never reach a command; the placeholder form is displayed and copied. |
| X-17 | Operator text containing bidi overrides, zero-width characters, markup, or 200 characters renders inert, isolated and truncated. |

---

## 2. Information architecture

Primary nav (rail ≥ 768 px; bottom tab bar below; ≤ 5 items + More): Fleet · Memory · Bus · Rooms; Armoury only once it has a capability (G12); Architecture and Approvals when offered. Items are hidden, never reordered. After sign-in the SPA lands on the saved pre-sign-in route, else `/fleet` if offered, else the first offered item. A non-numeric **needs attention** marker (dot + accessible text, never a count) is reserved on Rooms (step 4) and Approvals (step 7). Header: mode badge · search · live indicator · menu (Preferences, Sign out). Landmarks `header`, `nav`, `main`; skip link first. URLs hold all view state (query, filters, selection, `#seq`). **Shortcut registry:** one module owns every key binding; a key belongs to exactly one scope (global or view) and a test fails on collisions. Global: `/` and `Ctrl/Cmd+K` search, `?` shortcut help, `Esc` retreat; view scopes may not reuse them.

| Route | Step | Capability |
|---|---|---|
| `/signin` | 3 | – |
| `/fleet`, `/fleet/machines/:id`, `/fleet/repos` | 3 | `fleet.nodes` |
| `/memory`, `/memory/:id` | 3 | `memory` |
| `/bus`, `/bus/:id` | 3 | `bus` |
| `/rooms`, `/rooms/:id`, `/rooms/requests` | 4 | `rooms` |
| `/armoury/{packs,loadout,harnesses,providers,routing,secrets}` | 5 | G12 |
| `/architecture/:slug` | 6 | `artifacts.architecture` |
| `/approvals` | 7 | `approvals` |

Responsive tiers (reference breakpoints 360/480/768/1024/1400): < 768 cards + full-screen detail; 768–1023 collapsed rail, table, detail drawer; ≥ 1024 split pane. Phone targets **read and approve**; editing must work but is not optimised.

---

## 3. Shell and sign-in — step 3

**Purpose / tasks:** sign in, know server and mode, navigate, see whether updates are live, search.

```text
[skip] [≡] Cockpit  ⟦Fleet · cockpit.example.com⟧  [ / Search…        ]  ● Live   [menu ▾]
┌ nav ┬ StatusBanner (only degraded/stale/offline) ───────────────────────────────┐
│Fleet│ ⚠ Live updates paused — refreshing every 60 s.  [Refresh now]               │
│Memory│ <main>                                                                     │
└─────┴────────────────────────────────────────────────────────────────────────────┘
Sign-in:  Cockpit · Sign in · [ login secret ______ ] [Continue]   Error: {reason}
```

```mermaid
flowchart TD
  boot(["Load SPA"]) --> meta{"GET /v1/meta"}
  meta -- "full object (session valid)" --> shell["Shell: nav from capabilities"]
  meta -- "minimal object" --> signin["Sign in with login secret"] --> meta
  meta -- "other failure" --> err["Cannot determine server - Retry"]
```

**Sign-in (D7.3), fleet mode.** The page shows the mode badge from the minimal meta. The form is `method="post"` → `POST /v1/session` → `HttpOnly` cookie. Failures are associated with the field (`aria-describedby`, `aria-invalid`) and focused: wrong secret (generic, no hint); rate-limited (countdown); network; `403` Origin mismatch — "Sign-in was refused because this page's address does not match the server's configured address. Open Cockpit at its configured address."; and *session not kept* (`POST` succeeded but `/v1/meta` still returns the minimal form) — "Your browser did not keep the session — this server must be served over HTTPS." Session expiry is discovered by `401` (no identity endpoint); the menu shows **Signed in** and **Sign out** (`DELETE /v1/session`). **New-version banner:** shown when `server_version` in a later full meta (tab focus, reconnect) differs from the one seen at load: "A new version of this app is available — Reload". Local-mode sign-in (URL-fragment token) is step 5 (§8).

**Live indicator (D5).** States, each glyph + word: **Live**, **Connecting** (until the first ping or event after a (re)connect, at most twice `StreamPingInterval`), **Live updates paused — refreshing every N seconds** (**Refresh now**), **Offline**; definitions and transitions are in §1.4. Popover: state, last wake, last refetch per active view, cause, **Reconnect now**.

**Global search.** `/` or `Ctrl/Cmd+K` → focus-trapped dialog: (a) Memory search (`GET /v1/memory/search`, limit 8, step 3), (b) jump to a machine/repo/room by name from already-loaded lists. `↑/↓` move, `Enter` opens, `Shift+Enter` opens the full Memory view, `Esc` closes. It navigates and searches only; it never executes actions.

| Action | Route (tier) | CLI verb | Step |
|---|---|---|---|
| Memory search from palette | `GET /v1/memory/search` (R) | `opskit memory search` | 3 |
| Sign in / out | `POST`/`DELETE /v1/session` | exempt (auth) | 3 |

**View-specific states:** meta failed (above); unauthenticated sign-in screen; session not kept; new-version banner.

**Acceptance:** SH-1 `capabilities=[]` shows no feature nav and every feature URL says Not offered. SH-2 adding a capability to a mocked meta shows its nav entry with no rebuild; Armoury is absent until it has one. SH-3 meta failure shows the page, no nav. SH-4 mode badge in header and `<title>`. SH-5 with a half-open stream (no ping for twice `StreamPingInterval`) the indicator leaves **Live**, shows **Live updates paused — refreshing every N seconds** and starts exactly one timer; while Live no timer runs; a stream error with a `401` probe opens the session gate and with a network failure shows **Offline**. SH-6 an event with fabricated data changes nothing until the refetch returns. SH-7 a `401` shows the gate; after re-auth route and drafts remain; only `GET`s were retried. SH-8 the login form is `method=post`, the secret never appears in a URL or history entry, and each sign-in failure above is focused and tied to the field. SH-9 palette traps focus, restores it, and `/` doesn't fire inside inputs; skip link is first in tab order. SH-10 the sign-in page shows the mode badge from the minimal meta and no capability list. SH-11 the shortcut registry rejects a duplicate key binding.
**Not in step 3:** multi-user accounts/RBAC, passkey sign-in, proxy-asserted identity (D7.4, ADR non-goals), local-mode sign-in (step 5), notifications, offline mode, palette actions.

---

## 4. Fleet Board — step 3

**Purpose / tasks:** the shortest honest answer to "what is the state of the fleet?": find failing, stale or outdated machines first; compare kit versions; open one machine's checks; copy the fixing command.

```text
Fleet   3 machines · 1 failing · 1 stale · 1 update available            [ Machines | Repos ]
┌ Machine ────────┬ Health ────────────────┬ Kit version ────┬ Update ───────────┬ Data age ┬ Last contact ┐
│ Build host      │ ✖ 2 fail · ⚠ 1 warn    │ 0.1.0 (a1b2c3d) │ ● Current, 2 h ago │ 12 min   │ 1 min        │
│  workstation-a  │                        │                 │                    │          │              │
│ workstation-b   │ ◌ STALE — data 5 h old │ 0.1.0-rc1       │ ⚠ Update 0.1.0     │ 5 h      │ 2 min        │
└─────────────────┴────────────────────────┴─────────────────┴────────────────────┴──────────┴──────────────┘
Machine page: header (label, id) · Overview · Checks (id · status · mechanism) · Repos · Overlays · "Details are not in the push: run `opskit doctor --board` on workstation-a" [Copy]
Phone: cards, field order label/id → health → data age → kit version + update → last contact → counts; machine page uses accordions.
```

UI copy says *machines* (that is how `opskit fleet nodes` is described in help).

| UI field | Source | Notes |
|---|---|---|
| Machine | `label` + `machine_id` | Label with the id beneath (beside on phone); no label ⇒ id alone. Operator text shown per §1.5 (inert, format characters stripped, `<bdi>`), truncated at 40 characters with an ellipsis and the full value in a tooltip and accessible name. The id is never truncated. Search matches both. |
| Health | `doctor.checks[].status` ∈ `pass \| warn \| fail \| skip` (`internal/doctor/doctor.go:20-23`; counts `Summary` `:48-54`) | The row leads with **Fail·Warn** counts ("✖ 2 fail · ⚠ 1 warn"). A machine reads **Healthy** only with 0 fail, 0 warn, doctor data present and data not stale; skips show as "n skipped", never as healthy or absent. No `doctor` ⇒ **Not reported**. Beside the health on the row, the phone card and the machine page the browser shows "reported {just now \| N min ago \| N h ago \| N d ago}" from `inventory_received_at` on the shared clock (never announced to screen readers; "just now" when the browser clock is behind the server's), so **Healthy** reads as what the machine last reported, not a claim about now; a stale row shows only its STALE chip (which carries the age) and no second age, and a machine that never reported shows *Not reported*. |
| Data age / stale | `inventory_received_at`, `doctor.generated_at` | **Stale** = `inventory_received_at` older than twice `cockpitapi.InventoryMaxPushInterval`. Doctor age is shown separately where it differs. Stale rows keep full-contrast text plus hatch and the word STALE (no opacity dimming) and are excluded from Healthy and from version skew. |
| Last contact | `last_seen` | Liveness only; never drives health or stale. |
| OS / arch, kit version, commit | `os`, `arch`, `opskit_version`, `commit` (short 7) | |
| Update | `update_check` | *Current as of {checked_at age}* (`update_available=false`) · *Update available {latest}* + release link (shown only if `https`, host displayed), *prerelease* tag · *Check failed: {error}* · *No update information* (no `update_check`; absence no longer means the check never ran, because the kit pushes a result only for a successful check made by the running build, and a refused or failed check, a development build and a disabled check push nothing). Never "Current" without `checked_at`. |
| Overlays | `overlays[]{name,enabled,exists,head_commit,trusted_adopt_rules}` | Overlay drift = `head_commit` differs across machines for one `name` (**derived**). |
| Repos | `repos[]{slug,projection,public_repo,exists,updated_at}` | `exists=false` → "Enrolled path missing". No per-repo sync/version state exists (`inventory.go:44-52`); backlog. |
| Checks (machine page) | `doctor.checks[]{id,status,mechanism}` | Rows come from the reported set, not a hard-coded list; mechanism counts (`absent`/`present-inert`/`armed`/`live`) sit in the tab header. **n/r** = a check id reported by other fresh machines but not by this one, listed under "Not reported here". No detail text is in the push: the page shows the command to run on that machine (TerminalCommand rule, uses the id). |
| Version skew | derived from `opskit_version`+`commit` of fresh machines | "2 of 3 on 0.1.0; 1 on 0.1.0-rc1", inputs named. |
| Sort | – | Sortable: Machine, Health, Kit version, Update, Data age, Last contact; state announced via `aria-sort`. **Default:** problem rows first (fail, then warn, then stale, then update available), then label, then id. |

**Machine page overview:** label and id; health summary; data age, doctor age and last contact; kit version, commit, OS/arch; update state; overlay and repo counts; the "run on {machine}" commands. **Repo × machine matrix** (*Repos* segment): cell = enrolled · projection; an absent cell reads *not enrolled* only for fresh machines, else *unknown (machine stale)*.

| Action | Route (tier) | CLI verb | Step |
|---|---|---|---|
| List machines | `GET /v1/fleet/nodes` (R) | `opskit fleet nodes` | 3 |
| Open a machine | `GET /v1/fleet/nodes/{machine_id}` (R) | `opskit fleet nodes <machine_id>` | 3 |

**Live (§1.4):** the `fleet-nodes` wake type invalidates the board; an open machine page refetches by id; changed rows carry a persistent "Updated" text marker that clears on the next click, keypress or focus change inside the view, or when the next refetch shows no change.
**View-specific states:**
* *Empty first run* (the list is complete): "No machines have reported yet. A machine appears after it is paired and its daemon pushes inventory. On that machine: set `cockpit.machine_id` to `<machine-id>` in `profile.yaml`, run `opskit fleet join <overlay-url>`, store the per-machine token under the secret reference the overlay seed names, then `opskit daemon install`." [Copy each, placeholder form]. Verified: `fleet join` today takes `<git-url> [--dir] [--name] [--dry-run] [--yes] [--no-sync] [--json]` (`cmd/opskit/fleet.go:560`); there is no `--machine-id` flag: the operator sets `cockpit.machine_id` in `profile.yaml` (ADR-0007 D7.2); the token is issued by the server's own admin command, whose name the server defines.
* *No doctor data*: "Not reported — this machine's push has no doctor summary" (never zero counts, never Healthy).
* *Stale machine*: hatch, word, "data {age} old · last contact {age}".
* *Unknown machine* (`404` on `{machine_id}`): "No machine with this id has reported. It may never have been paired." + back to Fleet.

**Acceptance:** FB-1 a machine without `doctor` renders *Not reported* and is never Healthy. FB-2 stale is decided by `inventory_received_at` only: fresh `last_seen` with old inventory is STALE and shows Last contact; old `last_seen` with fresh inventory is not stale. FB-3 update-state mapping per the table. FB-4 no DOM text matches a filesystem path (fixture with path-like values). FB-5 `status=skip` with `mechanism=absent` shows **Skipped**, not Absent. FB-6 a new check id in a fixture appears with no code change. FB-7 the skew banner lists its exact inputs. FB-8 tables captioned, sort announced, phone cards lose no data. FB-9 Copy follows the TerminalCommand rule (hostile id or label ⇒ placeholder), announces "Copied" politely. FB-10 label rendering per §1.5 (markup, bidi, 200 characters). FB-11 a fixture with 1 fail and 0 warn is not Healthy and is counted in the header. FB-12 the default sort puts fail before warn before stale before the rest; stale rows keep ≥ 4.5:1 text.
**Not in step 3:** any machine mutation or remote execution (D1, ADR-0005 4.2), history/trends, alerts, retired legacy telemetry views (D8), per-repo drift, the fleet-index panel, removing a retired machine (backlog, §14).

---

## 5. Memory search — step 3

**Purpose / tasks:** find and read what the fleet decided and learned: search, narrow by repo, scan, open an entry with provenance, follow *superseded by*, copy link/CLI command.

```text
Memory                                                  Mode: ⟦Keyword⟧
[ search memory…                          ] [Search]   Repo ▾   [Clear]       limit 10 ▾
10 keyword results for “model tier”, ordered by keyword rank
┌ results ───────────────────────────────┐ ┌ entry ────────────────────────────────────┐
│ 1 Pin reviewer agents to the high tier │ │ title · repo · kind · machine              │
│   example-app · decision · workstation-a│ │ ⚠ Superseded by “…” (link)                 │
└────────────────────────────────────────┘ │ summary / narrative / body (text) · ids    │
Before a search: scope note + examples, no list         │ [Copy link] [Copy CLI command]             │
```

| UI field | Source (`FleetMemoryHit`) | Notes |
|---|---|---|
| Title / snippet | `title`; `summary`, else clipped `narrative`/`body` | Text only. A JSON-envelope narrative that parses is shown pretty-printed in a labelled **Structured** block. |
| Repo / project / machine | `repo`, `project`, `machine_label`/`machine_id` | |
| Kind, tags, date | `action`/kind, `top_type`; `tags`, `created_at` | Shown **when present**; omitted, never blanked, when absent. Chips; vocabulary from data. |
| Rank | array order | **No numeric score or percentage** in lists (fused scores aren't comparable); `score` only under "Ranking details" with an explanatory tooltip. |
| Superseded | `superseded_by` | Banner + link; row chip. |
| Mode | Fixed label **Keyword** (D8: FTS5 only, BM25 + recency) | Static in step 3. |

**Keyword now, semantic later (additive).** Step 3 shows a fixed **Keyword** label and says "keyword rank", never "relevance". A later semantic mode is additive: one capability, one query parameter, the label becomes a toggle whose chip follows the mode the **server returns** (banner if a requested mode was not honoured); no layout, route or component change. Not offered in step 3 (ADR non-goal).
**Filters:** *Repo* only (server `repo` param; free text, suggestions from loaded machines). **No kind or tag filters in step 3** (backlog). Chips URL-backed; **limit** 10/25/50 (maximum 50); the footer "Showing the top N; raise the limit for more" appears only when the result count equals the limit.
**Interaction:** search runs on Enter/button (not per keystroke); labelled input; one polite announcement per completed search ("10 keyword results for …"); results are a list of links with roving focus (`↑/↓`, `Enter`, `Esc` closes pane on desktop; route on phone); readable measure ≤ 72 ch; long bodies collapse after 60 lines; code blocks scroll with Copy. Deep links `/memory?q&repo`, `/memory/{id}`. Reuse from the reference recall palette: query → hit → drawer flow, `top_type` chip; not reused: numeric score, local-first fallback.

| Action | Route (tier) | CLI verb | Step |
|---|---|---|---|
| Search | `GET /v1/memory/search?q&limit&repo` (R) | `opskit memory search` | 3 |
| Open entry (`cockpitapi.MemoryEntry`) | `GET /v1/memory/{id}` (R) | `opskit memory show <id>` | 3 |

**Entry view** (`cockpitapi.MemoryEntry` = the hit fields without `score`, plus `created_at`, `kind`, `tags`). Order: (1) **Superseded** banner with link if `superseded_by`; (2) title as `h1`; (3) meta line: kind chip · `created_at` · repo · project · machine (label, else id) · `top_type`; (4) tags as chips; (5) summary; (6) narrative (labelled **Structured** block if it parses as JSON); (7) body, collapsed after 60 lines; (8) an **Identifiers** disclosure: `id`, `origin_id`, `content_hash`, each copyable; (9) **Copy link** and **Copy command** (`opskit memory show <id>`, TerminalCommand rule). A field that is absent is omitted with its label — never "—" or empty chips. `score` is not part of the entry and never shown there.
**View-specific states:** *Before any search* (no recent list): under the focused input a panel states the scope ("Searches titles, summaries and bodies of entries pushed from workstations to this server. Keyword match only, not semantic."), offers two example queries that fill the input without running it, notes the repo filter, and shows `opskit memory search "<query>"` (placeholder form, Copy). Nothing resembling results or "recent" appears, and nothing claims the server holds no entries. *No results*: "No keyword matches for “{q}”." + remove filters / fewer words. *Entry 404*: "This entry no longer exists or you may not read it." *Search error*: last good results stay, marked stale.
**Acceptance:** MS-1 the fixed **Keyword** label is present on every state. MS-2 adding a semantic capability in a fixture renders the toggle with no code change. MS-3 no kind/tag filter control exists in step 3; kind, tags and date render only when present. MS-10 the entry view shows fields in the stated order and omits absent ones. MS-11 a hostile query never reaches a copied command. MS-4 no numeric score in lists. MS-5 `<script>`/HTML bodies render inert. MS-6 superseded banner link works; broken link → "Successor not found". MS-7 URL round-trips query/repo/selection. MS-8 one announcement per search, not per refetch; before a search the scope panel shows and no list. MS-9 invalid-JSON narratives fall back to text without error.
**Not in step 3:** semantic/hybrid retrieval, any memory write/promote/delete (`opskit memory` write verbs are not scheduled, D4.4), recent-entries list, kind/tag filters (backlog), saved searches, tag management, observation-type entries, export.

---

## 6. Bus inbox — step 3 (read-only)

**Purpose / tasks:** see what is waiting or failed between projects/agents; open a message; copy an id.

```text
Bus      Project: [ All projects ▾ ]  Status: [ open ▾ ]  ☐ Include read        (read-only)
 Created │ Kind    │ Subject               │ From → To           │ Status     │ Machine
 5 min   │ handoff │ Review request …      │ svc-a → example-app │ ● Unread   │ workstation-a
Detail: header · body (untrusted text) · lifecycle (claimed_by/at, lease_until, completed_at, attempts, last_error)
Notice: "Viewing here does not mark a message as read."
```

Fields (`BusEnvelope`): `id`, `created_at`, `kind` (note/handoff/decision/alert/ack, verbatim), `subject`, `body`, `from_project/from_agent/from_session`, `to_project/to_agent`, `status`, lifecycle fields, `machine_id`. Status display: `unread` Unread · `in_progress` In progress (past `lease_until` ⇒ **Lease expired (derived)**) · `done` Done · `failed` Failed + `last_error` · unknown value shown verbatim with **Unrecognised status**. Newest first, stated in the caption. For human sessions `to_project` is **optional** (default **All projects**; `opskit bus inbox --project ""` already lists all). The response is `{messages, next_cursor}`; **Load older** sends `cursor` (CLI `--cursor`). There is no projects route: the **Project** filter lists the repo slugs found in node inventories (`GET /v1/fleet/nodes`; free text if `fleet.nodes` is not offered). **Status filter:** *Open* (default: `unread` + `in_progress` and not yet read, as `opskit bus inbox --status open`, `internal/bus/bus.go:326`), Unread, In progress, Done, Failed, All. The unread count counts **loaded** messages only ("3 unread of 50 loaded"). A refetch reloads the first page and discards older pages (**Load older** is offered again; scroll position kept).

| Action | Route (tier) | CLI verb | Step |
|---|---|---|---|
| List / load older | `GET /v1/bus/messages?[to_project]&status&include_read&to_agent&limit&cursor` → `{messages, next_cursor}` (R) | `opskit bus inbox [--project …] [--cursor <c>]` (`--cursor` is new) | 3 |
| Open detail | same route with `id=` (R) | `opskit bus get <id>` | 3 |

**Live (§1.4):** the `bus` wake type invalidates the list and any open message. New rows carry a text "New" marker; no nav badge; the unread count appears only inside the view as text.
**View-specific states:** *Empty* (filter-aware, never "the bus is empty"): "No open messages · All projects" with actions **Include read messages**, **Show all statuses**, **Choose a project**. *Truncated* (`next_cursor` present): "Showing the newest {limit}." + **Load older**. *Missing*: "Message not found or already purged."
**Acceptance:** BI-1 only `GET`s are issued (network assertion). BI-2 opening a message changes nothing server-side. BI-3 bodies inert, wrapped or scrolling in a labelled region. BI-4 lease-expired derivation. BI-5 unknown status/kind renders verbatim. BI-6 untrusted-content notice on `handoff`/`decision`/`alert`. BI-7 an empty list names the active status and project filters and offers the widening actions. BI-8 after **Load older**, focus moves to the first newly loaded message and the count is announced once.
**Not in step 3:** send, claim, complete, release, mark read (bus lifecycle verbs are not scheduled, D4.4), threading, attachments, search, aggregate inbox, nav badges.

---

## 7. Chatrooms — step 4

> **Gaps G9–G11 (§14) are resolved by contract 1.5:** the transcript comes from `GET /v1/rooms/{id}/messages`, which moves no cursor (G9); seat state and turns from the members and `turns` of `GET /v1/rooms/{id}` (G10); Approve/Deny through `…/owner/confirm_request` and `…/owner/deny_request` (G11).

**Purpose / tasks:** read, steer and moderate shared transcripts in which agent *seats* (repo × machine × runtime) coordinate; see cause and effect and what needs the owner; keep readable at length.

**Settled decisions reused** from an earlier chat-rooms prototype (not part of this repository), with neutral wording: **D-a** inline layout (each request carries **Reply**/**Dismiss**, failed wake carries **Try again**); **D-b** prompt navigator "Prompts (n) ↑ ↓" left of the composer, count as placeholder ("2 prompts waiting for your review"); a count is allowed because it counts *decisions waiting*, not unread; **D-c** rooms carry a **state** not an unread count: `waiting on you` · `working` · `quiet` · `paused` (triggers: unanswered owner mention, failed wake, budget-refused wake), waiting rooms sort first, reason shown in full; **D-d** a prompt clears only on reply-to-asker or Dismiss; **D-e** one transcript line per turn updated in place; **D-f** the composer states its effect before sending; **D-g** compact roster sorted working, waking, unreachable, idle, empty, muted; **D-h** authors show handle + model only; **D-i** turn budget is a control (0–10, default 6, immediate, resets count); **D-j** removing a seat takes a second confirmation; **D-k** layout tiers: 3 columns ≥ 1280, list+conversation with seats slide-over 901–1279, tabs below; **D-l** briefing docked at the end as one line; **D-m** room numbers never look like unread counts. Vocabulary: *owner*, *seat*, *team*, *room*, *turn*, *mention*, *briefing*.

```text
┌ Rooms ────────────┬ Release review ⟦Open · Seat turns 4 of 6 left ▾⟧ [Pause][Close…] ┬ Seats (5) ────────┐
│ ⚑ WAITING ON YOU  │ Briefing ▸ “…” as of 12 min · 7 new                               │ ◉ working  alpha   │
│  Release review   │ ── Tue 14:02 ──                                                   │ ◐ waking   beta    │
│   @beta asks · …  │ alpha · model-x                                #118 14:02         │ ! unreachable gamma│
│ WORKING / QUIET / │   Doing: Rewriting the loader                                     │ ○ idle     delta   │
│ PAUSED / CLOSED ▾ │   plain-text body, 72-char measure                                │ [Add seat]         │
│ [New room]        │ ▸ beta took a turn  (updated in place)                            │ Join requests (2) ▸│
│                   │ beta · model-y  ┌ Request to you ─────┐ [Reply] [Dismiss]            │                    │
│                   │ ↑ ↓ 2 prompts waiting…  [ message… @mention ] [Send]  Effect: @alpha (model-x) takes a turn │
└───────────────────┴───────────────────────────────────────────────────────────────────┴────────────────────┘
Phone (< 901): tabs Rooms | Room | Seats; composer docked; seat actions in a bottom sheet; 44 px prompt arrows.
```

| UI field | Source | Notes |
|---|---|---|
| Room list/detail | `GET /v1/rooms`, `GET /v1/rooms/{id}` → `RoomSummary{id,name,purpose,state,status,waiting_reason,member_count,members}`, `RoomBrief` | Unknown `state` → "Unrecognised state". |
| Seats | `SeatInfo{handle,alias,model,repo,machine_id,runtime,lane}` | Four seat fields only in the roster. |
| Seat state (working/waking/unreachable/idle/empty/muted), `doing`, busy | detail members: `SeatInfo{state,state_detail,doing,doing_at,busy_until}` | Shows `busy until HH:MM`, and a waking seat's detail `not checking` or `daemon not answering`. No `state` ⇒ **State not reported**; never "Idle". |
| Transcript, pins | `GET /v1/rooms/{id}/messages` (R) | Never advances a seat cursor. |
| Turn markers, budget used, briefing author | detail `turns` (`RoomTurn`), `turn_budget`/`turns_used`, `RoomBrief{author,seq,messages_since}` | A turn line updates in place by `turn_id`. |
| Join requests | `GET /v1/rooms/requests` → `RoomRequestSummary` | A create request shows its `purpose` and `members` (contract 1.6). |

**Owner controls (D8, D4.4).** All via `POST /v1/rooms/owner/{action}` (human session or admin tier); payloads are defined in `cockpitapi` (contract 1.5). The CLI verbs are for a person only: the policy floor refuses them in agent tool calls. **Pending until refetch (H6).**

| Control | Route (tier) | CLI verb | Confirmation / copy |
|---|---|---|---|
| New room dialog (name, purpose, members, budget, listed) | `…/owner/create` (H/A) | `opskit room owner create` | none; focus moves to the room |
| Add seat | `…/owner/add_member` | `opskit room owner add-member` | none |
| Remove seat | `…/owner/remove_member` | `opskit room owner remove-member` | inline two-step **Remove → Confirm remove** (5 s) |
| Composer send | `…/owner/send` | `opskit room owner send` | effect line; client idempotency id |
| Take a turn, **Try again** | `…/owner/force_turn` | `opskit room owner force-turn` | disabled with reason: "No session on this seat", "Muted", "Already working" |
| Pause / Resume | `…/owner/pause` | `opskit room owner pause` (`--off` resumes) | banner "Paused — no turns will start"; messages while paused are recorded, pausing cancels queued turns, resuming starts nothing |
| Close room | `…/owner/close` | `opskit room owner close` | dialog "Close {room}? The transcript and the latest briefing stay readable. This cannot be undone." |
| Mute / Unmute | `…/owner/mute` | `opskit room owner mute` | helper "keeps reading, cannot post, mentions start no turns" |
| Delete seat | `…/owner/delete_seat` | `opskit room owner delete-seat` | typed-handle dialog; disabled while working |
| Seat-turn budget | `…/owner/set_budget` | `opskit room owner set-budget` | popover: applies immediately, resets count |
| Dismiss prompt | `…/owner/dismiss` | `opskit room owner dismiss` | none; stays as "Dismissed by owner" |
| Approve / Deny request | `…/owner/confirm_request`, `…/owner/deny_request` | `opskit room owner confirm-request`, `deny-request` | none |
| List / open rooms, requests | `GET /v1/rooms…`, `GET /v1/rooms/requests` (R) | `opskit room list`, `opskit room requests` | – |

All step 4. Briefing refresh ("Update briefing") is not an owner action in the ADR; absent until decided (Q-OPEN-3).

**Prompts and requests.** A *prompt* is an unanswered owner mention, failed wake or budget-refused wake, rendered inline with **Reply** (inserts `@asker`, focuses composer), **Dismiss** (`dismiss`), **Try again** (`force_turn`). Navigator buttons and `N`/`Shift+N` jump between unresolved prompts, move focus to the first action and announce "Prompt 2 of 3: @beta asks". Dismissed prompts stay as "Dismissed by owner" lines. Join requests: roster section + `/rooms/requests`, with **Approve**/**Deny**. The owner's mention is typed `@owner`; the effect line counts the budget ("@x takes a turn (4 of 6 left)").

**Turn lines (by status):** queued "Waking @x" (a poll seat: "Waiting for @x to check in"), running "@x is taking a turn", replied "@x took a turn", silent "@x read it and posted nothing", skipped "@x had already read this", failed "@x could not be reached: {reason}" with **Try again**, cancelled "{reason}".

**Transcript readability (long, multi-agent).**

| Rule | Behaviour |
|---|---|
| Measure | ≤ 72 ch column. |
| Identity without colour | Handle + model text on every message; runtime glyph; any author tint decorative (6-hue, contrast-checked). |
| Grouping | Same-seat messages within 3 min share a header; day dividers; "— 2 h later —" for gaps > 30 min. |
| `Doing:` | De-emphasised line under header; the latest per seat forms the briefing plan. |
| Long messages | > 40 lines or 2,000 chars collapse with **Show full message (N lines)**; text stays in DOM (find-in-page). |
| Code | Monospace, labelled horizontal scroll, Copy; no highlighter dependency. |
| References | `#118` links to the message (`#seq-118`, focus-managed); `@handle` chip with text; owner mentions marked "to you". |
| Orientation | Jump to: Briefing · First unread · Next prompt · Latest · Pinned; "New since you last looked" divider from a **client-local** last-seen seq (never a server cursor). |
| Filter | *Only owner-related*, *Hide turn markers*, *Seat: …*; counter "Showing 31 of 212". |
| Loading | Opens at first unread or latest, 50 messages; **Load earlier** keeps scroll position; never unbounded. Long rooms use CSS `content-visibility: auto`, not virtualisation, so find and screen-reader browsing work. |
| Live | Auto-scroll only at bottom, else "3 new messages ↓"; announce a debounced count, never text. |
| Turn lines | One DOM node per turn, updated in place; history never re-announced. |

**Keyboard.** `1`–`9` jump room, `[` `]` step, `J`/`K` cycle regions, `?` reference, `Esc` retreat, `W` next waiting room, `A` answer first prompt, `c` composer (`/` stays global search), `B` briefing, `S` seats, `N`/`Shift+N` prompts, `Alt+↑/↓` step room. Single-key shortcuts disableable (X-6); bracket bindings need an AltGr check on non-US layouts.
**Live (§1.4):** the `rooms` wake type (step 4, id = room) ⇒ invalidate the room list, that room's detail and its messages since `last_seq`; a room id the view does not know ⇒ the list. The one exception to "no timer while Live": while the open room has a queued or running turn, it may keep one timer that refetches its detail, so a seat whose machine went silent is shown; composer draft never reset; owner `send` retry reuses its idempotency id (D3: duplicate returns the original `seq`).
**View-specific states:** *No rooms*: "No rooms yet. Create one here, or `opskit room owner create …`." *Empty room*: "No messages yet. A turn starts only on a mention or when you start one." *Closed*: read-only, latest briefing, composer replaced. *Paused*: composer allowed. *Partial*: transcript without seat state ⇒ roster **State not reported**. *Concurrency (409)*: "This room changed. Review and try again." + refetch.
**Acceptance:** CR-1 opening a room issues no cursor-advancing or mark-read call. CR-2 waiting rooms sort first with full reason; no numeric badge in nav or rows. CR-3 an unrelated owner message leaves a prompt open. CR-4 effect line updates while typing and names each model; no mention ⇒ "No seat will take a turn." CR-5 each owner action present once, own route, Pending until refetch, "Copy as command". CR-6 remove/delete/close confirmations, `Esc` cancels, focus returns. CR-7 seat state never shown when omitted. CR-8 300-message fixture scrolls and is findable with no virtualisation library. CR-9 one debounced polite announcement with a count, no text. CR-10 a turn line updates through all transitions without adding rows. CR-11 usable at 360 px and 1440 px.
**Not in step 4:** seat-side posting (agents use `opskit room …`/MCP), direct messages, editing/deleting messages, reaction/pin authoring, team creation, relay administration, room search, notifications, briefing auto-refresh, attachments.

---

## 8. Armoury / settings — step 5

> **Depends on open gaps G12, G13, G14, G16 (§14)**: capability name, fleet-mode settings data, the local run/preview/apply route, and allowlist membership. Local mode also waits for hardening step 1c (D1.2).

**Purpose / tasks:** see, and on a workstation edit, how the kit is equipped: pack catalogue and per-repo loadout, harnesses, providers, work-type routing, secret references; preview then apply; or export when read-only.

| | **Fleet mode** (network-reachable) | **Local mode** (loopback; ships after 1c) |
|---|---|---|
| Data | Reported per machine, non-secret (G13) | Allowlisted CLI reads of this workstation |
| Edit | None; lock icon "Fleet view is read-only." | Edit → **Preview** (dry-run) → **Apply** |
| Output | **Export** (YAML or CLI-command bundle, D1.1) generated client-side from fetched data | Plan, applied result, fresh doctor board |
| Secrets | references + resolves flag | same, plus a Terminal-only card and an Enter-value dialog (D7.7) |

Both use the same read components; edit controls exist only when `mode=local` (they are added, not styled away). Tabs: **Packs · Loadout · Harnesses · Providers · Routing · Secrets**, scope bar *Machine* (fleet) / *This workstation* (local) + *Repo*.

```text
Armoury · Routing   This workstation   ● Unsaved changes (2)         [Discard] [Preview changes]
 Work type    Tier ▾    Model (optional)            ⓘ tier names: xhigh · high · medium · low · xlow
 recon        low       provider-a/model-a          ⚠ "standard" is not a tier: use "medium" (D9.1)
 implement    medium    –
 [+ Add work type]
── Preview ─ Plan expires in 10:00 ── files: providers.yaml +3 −1 ── command run: opskit providers route … --dry-run ──
 - implement: standard      + implement: medium
 [Back to edit]                                          [Apply this plan]   (only for an unexpired, unchanged plan)
```

**Tabs.**
* **Packs** — `pack list --json` (`name`, `source`, `shadowed_sources`, `active`, `rules/skills/agents`, `est_tokens`, `bytes`) and `pack show` (agent `model_tier`, `read_only`, `tools`). Context-cost column (bounded always-on context is a kit principle); "Overridden by {source}".
* **Loadout** — repo × pack matrix: on / off / inherited / unknown, per `opskit repo packs`; running **Context budget** meter (*estimate*) against the kit's ceilings; states which file a change touches.
* **Harnesses** — `profile.harnesses` (`enabled`, `config_path` as basename in fleet); doctor hook capability shows what is **proven** vs **configured**.
* **Providers** — read-only listing from `providers.yaml` (`name`, `kind`, `protocol`, host of `base_url`, `secret_ref`/`env_var` as reference, `enabled`, models with `tier`, `context_window`, prices) via `opskit providers list`. Provider add/edit/remove has no verb in the ADR, so none is offered (G15, backlog).
* **Routing** — work-type map `routing.work_types.<id>: {tier, model?}` (D9.2), work-type ids are data not an enum; set via `opskit providers route`. Validation: provider/model exists and is enabled; an unresolvable secret ref shows **Unresolvable** (savable, never silent). **No escalation ladder or fallback chain** (D9.4 defers them). Tier vocabulary `xhigh | high | medium | low | xlow` (+`inherit` for agents only); `standard` is renamed `medium` with no alias (D9.1), so a config still using `standard` fails validation and the screen names the fix beside the tier control; tier labels render from the schema, not hard-coded.
* **Secrets** — `equip.yaml` names → reference, **resolves yes/no**, used-by; never a reveal or copy-value control. Storing a value uses `opskit equip store` (D7.7, G17); no value-writing verb exists today (`internal/secrets` only resolves and checks, and `equip secret NAME REF` records a reference only). The Terminal-only card shows `opskit equip store <NAME>` (NEW, name provisional until the step-5 design), which reads the value from a no-echo prompt or stdin. Local mode also has an **Enter value** dialog, part of the step-5 local-mode design, which hands the value to the one allowlisted stdin invocation over loopback: write-only password field, never echoed, never in browser storage, URL or query cache, cleared on submit/cancel/route change, never present in fleet mode, with an honest result — *Stored as `<scheme>:NAME`* (the OS-native store where the kit has one, `file:` on Linux; D7.7) then a resolves check, *Not stored — {error}*, or on timeout "State unknown — run `opskit equip check`". The terminal card stays beside it.

**Local-mode sign-in (step 5, after 1c).** The server prints a link whose URL fragment holds a per-launch token; on load the SPA exchanges it for the session cookie (D7.3) and removes it from the address bar at once (`history.replaceState`). With no fragment and no session it says "Open the link the server printed on launch."

**Preview-then-apply (local).** Preview runs the verb's `--dry-run` through the allowlisted runner (D1.1) and shows files changed, a YAML diff and the exact command; Apply is enabled only for a preview of the *current* draft, names that preview, and is rejected if inputs changed or it expired ("Settings changed since this preview. Preview again."). After apply the UI reruns doctor and shows mechanism state **from that run**. No Apply-without-preview, no Apply-all. Failure copy says "Nothing was changed." only if the runner reports an atomic result; otherwise "State unknown — run `opskit doctor`." Routes for the runner are not in the ADR (G14).
**Terminal-only cards:** trust grants (`opskit fleet trust`), git-gate/hook trust, overrides, `adopt --apply`, secret-value storage (`opskit equip store NAME`, NEW; D7.7), upgrade apply, daemon install/uninstall (no verb in D4.4 for these in the UI).

| Action | Route (tier) | CLI verb | Step |
|---|---|---|---|
| List packs, pack detail | `pack list/show` read via local runner (G14); fleet mode from node data (G13) | `opskit pack list`/`show` (existing) | 5 |
| Enable/disable pack for repo or machine | local runner (G14) | `opskit pack {enable,disable} [--repo\|--machine]` | 5 |
| List repos / repo detail / repo packs | local runner / node data | `opskit repo {list,show,packs}` | 5 |
| List providers | local runner / node data | `opskit providers list` | 5 |
| Set work-type route | local runner (G14) | `opskit providers route` | 5 |
| Toggle harness | local runner (G14, G16) | `opskit profile set-harness` (existing) | 5 |
| Check secret refs resolve / set a reference | local runner (G16) | `opskit equip check` / `opskit equip secret NAME REF` (existing) | 5 |
| Store a secret value (local mode only, D7.7) | the one stdin-capable runner entry (G14, G17) | `opskit equip store NAME` (NEW, provisional) | 5 |
| Preview / apply | local runner (G14) | the verb's `--dry-run`, then the verb | 5 |
| Export (fleet mode) | client-side from fetched node data | `opskit fleet nodes --json` + verbs above | 5 |

**View-specific states:** *Settings not reported* (fleet): "This machine has not reported settings." + its kit version; never empty tables read as "none configured". *Draft dirty*: "Unsaved changes (n)", leaving asks to discard. *Validation failed*: per-field errors from the schema, Preview disabled with count. *Preview failed*: runner stderr in a disclosure, no Apply. *Plan stale/expired*: **Preview again**. *Local runner absent* (not `mode=local`): read-only.
**Acceptance:** AR-1 fleet mode: no mutating control; only `GET`s issued. AR-2 Apply disabled until a preview of the current draft exists; editing invalidates it. AR-3 stale plan rejected in UI and server. AR-4 X-7 passes; DOM/query cache show only references. AR-5 a literal-looking key in a reference field is refused ("Enter a reference, not the key itself."). AR-6 routing editor blocks unknown providers/models and shows **Unresolvable**. AR-7 post-apply states come from a fresh doctor run with its timestamp. AR-8 every editable control shows its CLI equivalent without a pointer. AR-9 no button exists for any allowlist-excluded action (automated search). AR-10 context-cost column sorts and sums, labelled estimate. AR-11 fleet mode renders no absolute path or non-host URL part. AR-12 a config still using tier `standard` fails validation and the screen names `medium` as the fix. AR-14 the fragment token is removed before first render completes and is never logged or stored. AR-13 the value field is write-only, passes X-7, and is absent in fleet mode.
**Not in step 5:** provider add/edit/remove (backlog), escalation ladders/fallbacks (D9.4), settings compare/diff between machines, command builder, undo/restore UI, creating packs/rules/skills, overlay content edits, `fleet update/join`, MCP editing, provider health probes, remote application of settings (ADR-0005 4.2), bulk apply.

---

## 9. Architecture viewer — step 6

Detailed design waits for step 6 (D10), and the verb/commit-list question G18 is open (§14). This section fixes only the **UI honesty contract and data requirements** so the artifact can be shaped to be renderable. Source: `PUT`/`GET /v1/repos/{slug}/artifacts/architecture` keyed by `{slug, commit}` (opaque, size-bounded; M / R). Derived from code-graph snapshots; **no hand-maintained diagram**; the exporter is outside the kernel.

* **Honesty:** persistent chip **"Derived — may be imprecise"** with popover (generator, language, what the graph cannot see: dispatch through interfaces, reflection, generated/vendored code; snapshot commit and age). The UI never says "current" (HEAD unknown) and never asserts healthy/clean/good. Edge precision (`static`/`heuristic`) is shown by dash pattern **and** a text attribute. Counts are labelled by what they count and identical across graph, matrix and table. Truncation and generator warnings are shown. "Hotspot" is a derived rank (fan-in + fan-out weighted by size, formula in tooltip): "A reading aid, not a verdict."
* **Views:** **Packages table** (default, accessible baseline: layer, cluster, size, fan-in/out, call counts, entry-point, hotspot rank) · **Layers** (columns, no layout engine) · **Matrix** (package × package call counts) · **Entry points** · **Graph** (pan/zoom, cluster collapse, neighbour focus; lazy-loaded; the only view needing a layout engine). Every fact in the graph is available in table/matrix.
* **Noise:** defaults hide stdlib, external and test nodes, clusters collapsed, min edge weight 2 (visible numeric control); all filters are chips, reversible, URL-encoded; counter "Showing X of Y nodes / A of B edges". **Render budget:** graph draws ≤ 800 nodes / 2,500 edges after filtering, else "{n} nodes after filters — too many to draw. Collapse clusters or raise the minimum edge weight." Layout runs in a worker with a watchdog and escape "Layout taking long… Show table instead" (the reference engine measured ~0.8 s for 681 nodes/1,053 edges with the fast strategy vs ~25 s with the default). All node fields are optional in the UI types (the reference viewer shipped crashes from assuming otherwise).
* **States:** *No snapshot for {slug}* — "Snapshots are derived from source by a producer and uploaded. Generate one with the exporter" (command named when step 6 defines it; Q-OPEN-6) and **no empty graph**; *no snapshot for this commit* lists commits that have one; *unsupported language*; *truncated/too large*; *layout failed or timed out*; plus §1.4.

| Action | Route (tier) | CLI verb | Step |
|---|---|---|---|
| Load snapshot (latest / by commit) | `GET /v1/repos/{slug}/artifacts/architecture` (R) | none in D4.4 (G18) | 6 |
| Filter/pan/zoom/collapse | client-side | – | 6 |

**Acceptance:** AV-1 chip, commit and age visible in every data state at 320 px. AV-2 no snapshot ⇒ Not-available, no graph element. AV-3 stdlib/external/test hiding default-on, visible in chips and URL. AV-4 fixture with missing optional fields renders. AV-5 over-budget fixture shows the too-many state and starts no layout. AV-6 heuristic edges differ by dash **and** text. AV-7 graph facts reachable via table/matrix by keyboard. AV-8 edge/cell/row counts equal (property test). AV-9 no health wording. AV-10 canvas is not a keyboard trap.
**Not in step 6:** curated diagrams, commit diffs, per-function graphs, runtime traces, layer-rule enforcement, cross-repo graphs, image export, anything for a repo without a snapshot.

---

## 10. Approvals — step 7 (placeholder)

Owned by [ADR-0008](../adr/0008-remote-approval-queue.md); no screens are designed here. Earlier steps only **leave room**: a nav slot gated by `approvals`; a wake type added with ADR-0008's consumer (D5.2); a phone-first card list in the layout system (§2); the terminal-only pattern through the local runner and every bearer tier, with the passkey approval of ADR-0008 as the one remote path; and the rule that no bearer tier can approve (D7.6), so the UI never accepts an agent or machine token and never mints, reveals or stores override tokens.

---

## 11. Shared component inventory

Reuse first (names refer to the related desktop-app component specs and legacy cockpit UI, §15).

| Component | Used by | Notes / reuse |
|---|---|---|
| `AppShell`, `ModeBadge`, `LiveIndicator`, `StatusBanner`, `SessionGate`, `LiveRegion`, `GlobalSearch` | all | StatusBanner and the palette flow reuse the references (not the score display); the rest net-new |
| `DataState` (Loading/Empty/Error/Forbidden/NotOffered/Unauthenticated) | all | One wrapper guaranteeing §1.4; the main anti-"healthy lie" device |
| `MechanismState`, `EvidenceChip` (`not reported`/`stale`/`derived`), `FreshnessStamp` | fleet, armoury | extends the reference closed state set |
| `DataTable` (captioned, sortable, roving focus, card collapse), `Matrix` | fleet, bus, memory, armoury, arch | reference *Data Table* |
| `SplitPane`/`Drawer`, `Tabs`, `FilterBar`/`FilterChip` | most | reference Drawer, Chip |
| `TerminalCommand` (copy-only card) | all | net-new |
| `DiffView`, `PlanPreview`, `SecretRef` (read-only), `RoutingTable` | armoury | net-new; diff rendered from server text, no library |
| `Transcript`, `MessageItem`, `TurnLine`, `PromptBlock`, `PromptNavigator`, `Composer`, `BriefingDock`, `JumpMenu`, `RoomList`, `SeatRoster` | rooms | prototype decisions reused, code net-new |
| `ConfirmDialog` (typed variant), `Icon` (inline SVG sprite, no library) | all | net-new |
| `GraphCanvas`, `NodeInspector`, `LayerColumns` | architecture | interaction ideas from the reference pane; not its curated data model |

---

## 12. Design tokens

**Reuse the structure of the desktop app's token set, not its brand:** DTCG `tokens.json` compiled to CSS custom properties; mode-paired (`on-light`/`on-dark`) leaves via `[data-theme]`; separate readable-text variants per state; closed state set with the earned-colour rule; state colour always with icon/label; no pure white/black; touch tokens (24 min / 44 preferred); mobile-first breakpoints 360/480/768/1024/1400; motion tokens where hover/focus feedback survives reduced motion. **Not reused:** brand palette/names/fonts, hierarchy metaphors, sovereign-mode doctrine, "no theme customisation" stance (here theme follows the OS).

Starter values (contrast-verified by script; ratio on `surface.base`, also ≥ 4.5:1 on `surface.elevated`):

| Token | Dark | Light |
|---|---|---|
| `surface.base` / `elevated` / `subtle` | `#14161a` / `#1c1f25` / `#2a2e36` | `#f6f7f9` / `#fcfcfd` / `#e6e8ec` |
| `text.primary` / `secondary` / `tertiary` | `#e6e8ec` (14.8) / `#aab0bb` (8.3) / `#8f96a3` (6.1) | `#15181d` (16.6) / `#454c57` (8.1) / `#586070` (5.9) |
| `border.control` (≥ 3:1 on base, elevated **and** subtle) | `#7b8392` (4.8 / 4.3 / 3.6) | `#7a8290` (3.6 / 3.8 / 3.2) |
| `accent.interactive` | `#7db1ff` (8.3) | `#1f5fd1` (5.4) |
| `state.live` / `armed` / `inert` / `absent` / `danger` / `stale` | `#4cc38a` / `#5fc4d8` / `#e0a63a` / `#9aa1ad` / `#ff7b72` / `#c9a0ff` | `#177244` / `#0b6b80` / `#8a5a00` / `#59616e` / `#b3261e` / `#6b3fb0` |

All state text colours ≥ 5.5:1 on base in both themes. Stale rows never use opacity: they use `text.secondary` (≥ 4.5:1) plus hatch and the word.

---

## 13. Front-end stack and dependency budget

| Layer | Choice | Reason |
|---|---|---|
| Build / language | TypeScript (strict) + Vite, `dist/` embedded via `go:embed` (D2) | Matches the legacy UI; hashed assets. |
| UI | React 19 | Reusable reference components and tests. |
| Routing | `wouter` | ~2 KB; URLs are the state source. |
| Server state | TanStack Query | Wake-then-refetch **is** `invalidateQueries`; `isFetching`/`error`/`dataUpdatedAt` map to honest states; replaces the legacy five copies of one polling hook. |
| Styling | Plain CSS (`@layer`, custom properties from `tokens.json`) | Tokens auditable and single-sourced; Tailwind is an acceptable alternative with the same token pipeline (Q-OPEN-8). |
| Realtime | native `EventSource` + `fetch` | cookie-authenticated; no library. |
| Text | plain text + fenced code via a ~150-line renderer; no Markdown/sanitiser stack | untrusted content (§1.5). |
| Diff, lists, icons, fonts | ~100-line diff renderer; `content-visibility`; inline SVG sprite; system fonts | no dependencies, CSP stays `default-src 'self'`. |
| Graph (step 6) | lazy chunk, worker-based layout, ≤ 2 extra deps chosen by a size spike | table/layers/matrix need none. |
| Tests | Vitest + Testing Library, Playwright, `@axe-core/playwright`, `eslint-plugin-jsx-a11y` | enforces X-1…X-13. |

**Runtime dependency budget:** steps 3–5: **4** (`react`, `react-dom`, `wouter`, `@tanstack/react-query`); step 6: + ≤ 2, lazy only. Forbidden without an ADR amendment: UI kits, CSS-in-JS, other state libraries, date libraries (use `Intl`), Markdown/sanitiser stacks, icon fonts, analytics SDKs, anything that calls out by itself. Each addition needs a justification in `DEPENDENCIES.md`; lockfile review and no postinstall scripts are CI gates.
**Size budget (gzip):** initial route ≤ 120 KB JS; each further route chunk ≤ 40 KB; CSS ≤ 25 KB; architecture chunk ≤ 450 KB hard cap (spike decides); LCP ≤ 3 s on a mid-range phone, fast-3G profile; interaction ≤ 200 ms for filter/sort over 500 rows. CI size gate.
**Embedding obligations** (server, D1/D7): SPA fallback for non-`/v1` paths; `index.html` `no-cache`, hashed assets `immutable`; strict CSP; same-origin cookies. A service worker (web push for phone approvals) would change the CSP/embedding rules; not designed (Q-OPEN-11)..

---

## 14. Gaps against ADR-0007

Actions or data this spec needs that the ADR does not give. Nothing here is specified as if it existed.

| # | Need and what was missing | Status / proposal | Step |
|---|---|---|---|
| G1 | Pre-login mode badge: `GET /v1/meta` was read tier | **Resolved:** unauthenticated `{contract_version, mode}`; read tier or human session gets the full object | 3 |
| G2 | Human session on read routes and the stream | **Resolved (D7.1):** a human session satisfies the read tier on every `GET` and the stream | 3 |
| G3 | Per-repo drift on the Board | **Resolved (verified):** `RepoInventory` has no sync/version state (`inventory.go:44-52`); column removed; backlog | 3 |
| G4 | Machine label | **Resolved:** label in the inventory push (join key absent: `fleetindex/types.go:22` has `name`, id is `inventory.go:23`) | 3 |
| G5 | Fleet index panel / verb | **Resolved (verified):** `opskit fleet status` reports overlay status and the index *source/error* only (`cmd/opskit/fleet.go:54-61`), not index data; panel removed; backlog | 3 |
| G6 | Wake types | **Resolved (D5.2):** `fleet-nodes` and `bus` in step 3, `rooms` in step 4; wake-only; behaviour in §1.4 | 3/4 |
| G7 | Memory list, filters, date/tags, mode | **Resolved:** show `created_at`/kind/`tags` when present; no recent list or kind/tag filters; fixed Keyword label; backlog | 3 |
| G8 | Bus project and older messages | **Resolved:** `to_project` optional for human sessions; response `{messages, next_cursor}`, parameter `cursor`, flag `--cursor`; `opskit bus inbox --project ""` already lists all; project filter from inventory repos | 3 |
| G9 | Human transcript read that does not advance a cursor (only `POST /rooms/read`, machine tier) | **Resolved (contract 1.5):** `GET /v1/rooms/{id}/messages` | 4 |
| G10 | Seat state, `doing`, turn status, budget used, briefing author | **Resolved (contract 1.5):** `GET /v1/rooms/{id}` members and `turns` | 4 |
| G11 | Owner approve/deny of join requests (`request/confirm` is machine tier) | **Resolved (contract 1.5):** `…/owner/confirm_request`, `…/owner/deny_request`, `opskit room owner confirm-request`/`deny-request` | 4 |
| G12 | Armoury capability name | **Open.** Proposal: capability `settings` | 5 |
| G13 | Fleet-mode read-only settings data (push has inventory + doctor only) | **Open.** Proposal: non-secret settings projection in the push (active packs with `est_tokens`, harnesses, provider names, routing map) | 5 |
| G14 | Local-mode run/preview/apply route and plan binding | **Open.** Proposal: public `POST /v1/local/run {entry, args, dry_run}` returning the D4.3 envelope; Apply references a preview digest and expires | 5 |
| G15 | Custom provider add/edit/remove | **Moved to on-deck backlog** (no verb in step 5) | – |
| G16 | Allowlist membership for existing verbs | **Open.** Proposal: `pack list/show`, `repo …`, `providers list`, `profile show`, `profile set-harness`, `equip check`, `equip secret NAME REF`, `sync --dry-run`, `doctor` | 5 |
| G17 | Secret value from local mode (stdin is null, D1.1) | **Resolved:** accepted as `opskit equip store` with one stdin-capable invocation, local mode only (D7.7). Finding: no value-writing verb exists today, so step 5 adds it | 5 |
| G18 | Architecture verb, commit list, HEAD knowledge | **Open.** Proposal: `opskit repo architecture <slug> [--commit]`, a list-commits route, snapshot metadata | 6 |
| G19 | Doctor detail text | **Resolved:** summary stays id/status/mechanism; Board shows the command to run on that machine; reason codes backlog | 3 |

**Verb names.** No renames are recorded; ADR names are used as written (`opskit memory {search,show}`, `opskit fleet nodes`, `opskit bus get`, `opskit room owner <…>` with kebab-case, `opskit pack {enable,disable}`, `opskit repo {list,show,packs}`, `opskit providers {list,route}`). `opskit fleet nodes` is described as "machines" in help.

### On-deck backlog

* Memory: recent-entries list, kind and tag filters, semantic mode. Fleet: per-repo sync/version drift (needs a push field); machine id on fleet-index machines, enabling a fleet-index panel that has a CLI verb; doctor reason codes and `target`.
* Custom provider add/edit/remove (G15); removing a retired machine from the Board.
* Removed for lack of a delivery step: settings compare/diff, fleet "command builder", settings undo/restore UI, bus lifecycle actions, saved searches, room search, briefing auto-refresh, architecture image export, passkey sign-in, multi-user accounts.

---

## 15. Reference material reuse

All eight reference paths existed; nothing personal or brand-specific is copied.

| Reference (read-only) | Reused | Not reused |
|---|---|---|
| Desktop app tokens / system / components docs | token structure, state-set discipline, StatusBanner, Data Table, Drawer, Chip specs | palette, fonts, names, doctrine |
| Legacy cockpit UI (React 19, Vite 6, Tailwind 4) | fleet-liveness view and polling-hook structure as a seed | silent fixture fallback, per-hook intervals, web fonts |
| Architecture pane (graph + ELK) | worker layout with fallback and watchdog, inspector, lenses, fan-in/out thresholds; lessons on layout cost and optional-field crashes | curated schema, domain colours, sample data |
| Recall search registry, palette, drawer | query → hit → drawer flow, `top_type` chip | numeric score, local-first fallback |
| Chat-rooms prototype and spec | decisions D-a…D-m, seat states, briefing dock, navigator, tiers, key bindings (roles renamed to *owner*) | brand-specific role names, decision-colour specifics |

---

## 16. Open questions

One list. "Who" is who decides; "Blocks" is the delivery step.

| # | Question | Who | Blocks |
|---|---|---|---|
| Q-OPEN-3 | Rooms contract details defined in `cockpitapi`: owner-action payloads, resume semantics for `pause`, `force_turn` on an empty seat, whether "Update briefing" exists, the owner mention token on the wire (the UI shows `@owner`) | ADR/`cockpitapi` author | 4 |
| Q-OPEN-6 | Who produces architecture snapshots and with what command (opt-in pack vs. cockpit side, D10) | Operator | 6 |
| Q-OPEN-7 | Graph canvas: accept a lazy layout dependency, or ship table/layers/matrix only first? | Operator | 6 |
| Q-OPEN-8 | Plain CSS vs Tailwind for the app repo (token pipeline unchanged either way); recommended: plain CSS | App-repo owner | 3 |
| Q-OPEN-10 | Should fleet-instance Board data be reachable in local mode (proxy), or is local mode settings-only? Spec assumes settings-only | Operator | 5 |
| Q-OPEN-11 | Notification channel for phone approvals (web push needs a service worker, which affects embedding/CSP rules; not designed here) | Operator | 7 |

Closed by ADR-0007's acceptance (2026-12-14): Q-OPEN-1 (the login secret is an authentication input, D7.3), Q-OPEN-2 (`standard` renamed `medium`, no alias, D9.1) and Q-OPEN-9 (`opskit equip store`, D7.7). Q-OPEN-4 is closed by contract 1.2: the `POST /v1/session` body is `cockpitapi.SessionRequest`, `{"login_secret": "…"}` (D7.3).
