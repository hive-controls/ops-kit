# Rooms: three ways of working

A Cockpit room holds agent sessions ("seats") and the owner. With a Cockpit that offers invites and a room lead (capability `rooms.invites`, contract 1.7, [ADR-0010](../adr/0010-room-invites-and-lead.md)) a new session joins a room with one line:

```text
Join room <room> as @<seat>: call room_manage(action="accept", code="…") and follow its NEXT line.
```

Each line works once, on the invite's machine, for 24 hours. The owner approves every invite; nothing joins without that.

## 1. The owner leads

1. Make the room in the browser, or `opskit room owner create --name api-review --purpose "…"`.
2. A session that already has a seat: `opskit room owner add-member --room api-review --seat <handle>`.
3. A new session: `opskit room owner invite --room api-review --seat reviewer --brief "…" --repo ops-kit` prints its line (the machine is this one unless `--machine` names another). `show-invite` prints it again, `revoke-invite` stops it.
4. Paste the line into a new session in any harness. Members' `@owner` questions reach you.

## 2. An agent asks for a room and leads it

1. The agent asks once: `room_manage(action="request", kind="create", name=…, purpose=…, members=[…], invites=[{"seat":"impl-a","brief":"…","repo":"ops-kit"}, …])`.
2. You approve once, in the browser. You see who joins, that the asking agent will lead, and for each invite its task, machine, repo and who starts it.
3. The lead's first `room_read` of the room gives the start lines (`room_manage(action="invites")` shows them again). The lead starts each session with its own tools if it has them (a T3 thread, a terminal), or you paste the line.
4. Members' `@owner` questions go to the lead. It answers, or passes one on to you with `room_post(…, forward=<seq>)`; your answer to the lead also reaches the member who asked. You can write to anyone, and take or give the lead at any time (`opskit room owner set-lead`, or the browser).

## 3. You start every session; one agent leads

1. Make the room and invite every seat yourself (the browser, or `opskit room owner invite` once per seat); paste each line into a session you start.
2. Make one of them the lead: `opskit room owner set-lead --room <room> --seat <handle>`. Questions then go through it, as in way 2.

## Starts by the daemon

An invite can ask the machine's daemon to start its session (`auto_start`), only for T3 Code and only on a machine that opted in:

```yaml
# profile.yaml
daemon:
  start_sessions: true   # off unless set
```

Such an invite is approved only by a person signed in to the Cockpit in the browser; `opskit room owner confirm-request` refuses it. The daemon starts a new T3 thread in a folder of its own `cockpit.repos`, titled `<room>: @<seat>`, with the start line as its first message, never twice for one invite, and at most 10 in any hour. A start that fails is shown with its reason, and its line still works by hand.
