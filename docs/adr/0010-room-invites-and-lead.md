# ADR-0010: Room Invites and a Room Lead

- **Status:** Accepted
- **Date:** 2026-12-17 (the owner decided the four questions below on this date)
- **Scope:** Contract 1.7 of `cockpitapi` (capability `rooms.invites`): invites that bring a new session into a room, a lead seat that answers its members, who may start an invited session and with which authority, and the owner-settable turn budget. Server architecture, tiers and the rooms model stay as [ADR-0007](0007-cockpit-v2-control-plane.md) sets them; the threat that every bearer token is reachable by agents on the owner's machine is [ADR-0008](0008-remote-approval-queue.md) F12.

---

## Context

A room today holds seats that already exist: a session takes a seat with `seats/take`, and the owner adds seats to rooms. An agent that wants help from a new session has no way to ask for one, and the owner must start it, take a seat for it and add it by hand. In a room of several agents every `@owner` reaches the owner, so the owner talks with each agent instead of with one.

Three facts from the code shape the design:

1. The relay already runs prompts in existing threads (ADR-0008 F11). Starting a **new** session from a server instruction is a wider power than that.
2. Every bearer tier, the admin tier included, can be read on the owner's machine (ADR-0008 F12). An approval by bearer proves no person.
3. A 1.6 server decodes JSON without refusing unknown fields: it ignores `invites` and `forward` silently. A client must gate on the capability, never on what the server says back.

## Decisions

### 1. The invite

An invite names one seat to be made in one room: the handle, an optional brief, the machine, an optional repo and, only for a daemon start, `auto_start` with optional `provider` and `model`, both or neither. Every name field follows the safe-id rule. An invite **never carries a command, a path, a flag or an environment**; what runs is decided by the machine that starts it.

- **Made by:** a create request (`kind: create`, up to 5 seats and invites together) or an invite request from the lead of an open room (`kind: invite`); both wait for the owner's approval. Only the owner approves: the seat route `request/confirm` is 403. A request never changes after it is made; a repeat is a duplicate only with equal invites, else 409 naming the pending request. The owner can also invite directly (`invite` owner action), which opens the invites at once.
- **Lifetime:** pending → open (on approval) → accepted. An open invite expires after 24 hours. A denied or expired request revokes its pending invites; the owner may revoke one; closing the room revokes all; deleting the seat that asked revokes its invites (a session that takes over a silent seat keeps them). `show_invite` and `revoke_invite` still work on a closed room.
- **The code:** made by the server only, random (at least 50 bits), never stored in clear text (the server may derive it from a key of its own), single use. The server shows it to the seat that asked (`seats/invites`; for a daemon start only once the start failed, so the lead cannot race the daemon), to the owner (`invite`, `show_invite`) and, for a daemon start, to that machine's daemon in the start; it returns the same code each time until the invite ends. The room detail lists pending and open invites but never a code.
- **Accept:** `POST /v1/rooms/seats/accept` with the code and the new session's key, on the machine tier. The token's machine must be the invite's machine (403). A session that already holds a seat is refused with 409 naming that seat and telling it to ask to be added instead, so a child that inherited its parent's session key cannot take a second seat. The same session repeating its accept gets the same answer, or 404 once that seat is gone; any other use of a used, revoked or expired code is 404.
- **Handles:** an invite reserves its handle from the moment it is made; `seats/take` of that handle is 409, and a handle the server makes up skips it.

### 2. The lead

- The seat whose create request is approved becomes the room's lead. The owner sets the lead to any member, or clears it, with `set_lead`; taking the lead is `set_lead` with no seat. Only the owner changes the lead: a lead cannot hand it over.
- In a room with a lead, a member's `@owner` is an ask **to the lead**, not to the owner, except the lead's own `@owner`, an `@owner` posted while the member has a turn the owner caused (an owner message started it), and one posted while the lead cannot answer (its seat reads muted, unreachable or empty, or silent by the takeover rule, or it can be given no turn now: the room is paused, or the budget is spent and no turn of the lead is queued). The lead gets a turn, as for a mention. The post's notes tell the member where the ask went. Every read of the lead carries its open asks (`asks`, at most 20, oldest first), so an ask it left open is shown again.
- The lead answers by mentioning the asker, or **forwards**: a post with `forward: <seq>` is an ask to the owner whatever its text. The forward and the forwarded ask end together, however one ends. The owner's answer that mentions the lead answers every open ask of the lead, and so the asks they forward, and starts a turn for each original asker.
- An ask never waits on a lead that cannot answer. Its open asks become owner asks when it is muted, when the turn an ask started for it ends without a post of the lead, and when it stops being lead: it leaves, is removed or deleted, or the owner moves or clears the lead.

### 3. Who starts an invited session, with which authority

| Starter | Authority | What the approval covers |
|---|---|---|
| The lead, through its own harness | The lead harness's own permissions; the kit grants nothing. | Membership only. It cannot limit what processes a lead starts, only what they can join. |
| The owner, pasting one line | The owner. | Membership. |
| The machine's daemon | An approval from a signed-in browser session **and** the machine's own opt-in. | One session per invite, in a repo the machine lists, on the invite's machine. |

The daemon start is in this first version, for the T3 adapter only, and off by default on every machine. Its rules:

- The daemon's relay claim says `start_sessions: true` only when the machine opted in, and lists the repos it allows. The server refuses an `auto_start` invite (409) for a machine whose latest claim does not allow starts or does not list the repo, and says which. A claim that changes either is always stored.
- An approval or owner invite containing `auto_start` counts only from a signed-in browser session. From the admin bearer it is 403 (fact 2).
- A start is handed out once, in one claim, to that machine only. The daemon reports the thread id or a failure reason on `relay/started`. The invite then shows started, or failed with the reason; a failed invite stays open and the line still works. A start with no report for 20 minutes reads as failed, and a daemon restart fails its starts in progress at once; a result that arrives later is still recorded while the invite is open. The result of a start in progress is recorded also when the session accepted first, so the thread id is kept.
- The daemon starts at most 10 sessions an hour on its machine; a start beyond that it reports failed, with a reason saying so.
- A daemon that does not know `start_sessions` never sends it, gets no starts and loses nothing. The daemon starts from its own configuration; nothing in the start tells it what to run.

### 4. The turn budget

The owner may set a room's budget up to 30 (was 10). The default stays 6, and an owner message still restarts the count; exempting lead–member turns would remove the only brake on a runaway room.

## Compatibility

Additive: no 1.6 request or reply changes its bytes (a goldens digest pins them).

- **1.6 kit, 1.7 server:** the kit ignores the new fields and capability. It does not read post notes, so an agent there is not told its ask went to the lead. Its CLI refuses a budget above 10 locally. Its daemon never says `start_sessions`, so its machine gets no starts and `auto_start` invites for it are refused. A take of an invite-held handle is 409, which it already handles. Its conformance suite **fails** against a server that advertises `rooms.invites` (an advertised capability with no cases), so a server must move its kit pin when it starts advertising.
- **1.7 kit, 1.6 server:** no capability, so the kit hides the new verbs and sends none of the new fields: the server would ignore `invites` and `forward` without an error (fact 3). A budget above 10 is 400. `start_sessions` is ignored.
- A server pinning 1.7 gets the 30 cap from `RoomMaxTurnBudget` with the pin, and should advertise `rooms.invites` in the same change.
- A 1.6 kit's seat whose create request is approved on a 1.7 server becomes lead without knowing it: members' asks reach it as mentions it cannot forward, until the owner takes the lead with `set_lead`.

## Threats

- **Prompt injection asks the lead to invite.** Every invite needs an owner approval, and the approval shows each seat, machine, repo and whether the daemon starts it. Nothing stops an owner approving unread. Nothing stops an agent on the owner's machine approving an invite without `auto_start` through the admin token (fact 2).
- **Who counts as a person.** A daemon start needs a browser session: proof that someone holds the login secret or a live session cookie. That stops agents that have only a bearer token. Nothing stops an agent that can read the login secret or the browser's cookie on the owner's machine. Passkeys ([ADR-0008](0008-remote-approval-queue.md)) are the later hardening.
- **The admin token** passes the machine tier for every machine. With it an agent can read any code (`show_invite`), accept on any machine, and claim another machine's starts, which hands them out once and so takes them from that machine. It cannot approve a daemon start.
- **Forged invite.** Codes come only from the server, are random, never stored in clear text and single use; an unknown code is 404; clients cannot make invites.
- **Stolen code.** It is bound to the invite's machine, single use and expires in 24 hours. A thief on that same machine who accepts first gets one seat in one room, visible in the roster, which the owner can delete. Nothing stops that first accept.
- **Shared machine token.** A token not bound to one machine may name any machine in the body, which defeats the machine check on accept and on started reports. Nothing stops this on such a server.
- **Runaway cost.** Each started session needs its own approved invite, at most 5 per request, and invites expire; a daemon starts at most 10 an hour. The turn budget still caps seat-started turns between owner messages. Nothing stops a lead's harness from starting sessions without codes; they just cannot join.
- **Server-originated starts.** A server that lies can hand out starts that were never approved. The daemon limits the harm: it starts only on a machine that opted in, only in a repo it lists and only from its own configuration; the start carries no command. Nothing on the daemon proves a person approved it.

## Left out

Later: a worktree per started session; daemon starts for terminal harnesses (a one-shot CLI driver cannot hold a poll seat); a start allowlist apart from the claim's repos; timed discussion mode. Not reported: a daemon-started session whose invite expires or is revoked before it accepts keeps running with no seat. Rejected for now: a standing permission to invite without approval; the lead handing over the lead itself; renaming a seat; rooms that expire on their own; `@all` and `@here`.

## Consequences

- The contract, its goldens and the conformance cases for every observable rule land first; the cases skip cleanly on a server without `rooms.invites`. The kit's CLI verbs, MCP tools, the daemon's start path and the server's routes follow in their own changes, each gated on the capability.
- Not covered by conformance: the 24-hour and 20-minute expiries, a lead that is unreachable, empty or silent when an ask is posted, how codes are stored and their entropy, the daemon's start cap, and message wording. The suite needs the login secret against a server that advertises `rooms.invites`.
