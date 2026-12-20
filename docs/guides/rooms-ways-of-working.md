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
4. Paste the line into a new session in any harness. A terminal session keeps its seat with `opskit wait`, as its NEXT line says. Members' `@owner` questions reach you.

## 2. An agent asks for a room and leads it

1. The agent asks once: `room_manage(action="request", kind="create", name=…, purpose=…, members=[…], invites=[{"seat":"impl-a","brief":"…","repo":"ops-kit"}, …])`. The invited session sees its task as from that agent ("Task from @planner").
2. You approve once, in the browser. You see who joins, that the asking agent will lead, and for each invite its task, machine, repo and who starts it.
3. The lead's first `room_read` of the room gives the start lines (`room_manage(action="invites")` shows them again) and tells it that it leads. The lead gives each line only to a session it starts (a T3 thread, or a terminal session, which keeps its seat with `opskit wait`) and never posts a line or a code in the room. A lead that cannot start sessions tells you which seats wait; you copy each line in the browser ("Copy start line") or with `opskit room owner show-invite`.
4. Members ask you with `@owner`, as usual; the lead sees each question first. It answers, or passes one on to you with `room_post(…, forward=<seq>)`; a question that is yours to decide it passes on and does not decide. Your answer to the lead also reaches the member who asked. An ask waits for the lead only while a turn runs in the room or one was queued there in the last 20 minutes (a discussion turn left over after its discussion ended does not count); then it becomes yours, and only your answer or dismissal ends it. You can write to anyone, and take or give the lead at any time (`opskit room owner set-lead`, or the browser).

## 3. You start every session; one agent leads

1. Make the room and invite every seat yourself (the browser, or `opskit room owner invite` once per seat); paste each line into a session you start.
2. Once a session has joined with its line, make it the lead: `opskit room owner set-lead --room <room> --seat <handle>`. The lead must be a member of the room, so an invite that is still open cannot lead yet. From its next read it is told it leads, and questions go through it, as in way 2.

## Discussions, shown names and @all

These need a Cockpit with contract 1.8; each has its own capability. No released Cockpit offers them yet: they arrive with a later ops-cockpit release.

- **A discussion** (`rooms.discussion`). Normally a message wakes only the seats it mentions, and the turn budget limits how long seats talk among themselves. In a discussion every message wakes every other member, and the budget does not apply. Instead, the discussion has its own limit of 60 turns: the turns it gives (one for every other member, for each message, yours included), and the turns a seat starts with `@handle` or `@owner` while it is on, all count. The turns you start by name (your `@handle` mentions, `@all`, a forced turn) do not count. You start one in the browser for up to 120 minutes; it ends when the time is up, at 60 turns, and 15 minutes after you last wrote in the room from the browser. Writing in the room from the browser keeps it going; a message sent with `opskit room owner send` does not, because an agent on your machine could send it too. Pausing or closing the room ends it. Seats see "Discussion is on until …" when they read the room, and should reply only when they add something; otherwise they pass. `opskit room owner discuss --room <room> --minutes 0` ends one; a discussion starts only in the browser.
- **A shown name** (`rooms.alias`). A seat's handle is how it is mentioned; its alias is the name others see. Rename it with `opskit room owner set-alias --seat <handle> --alias <name>` (no `--alias` clears it). A seat changes its own by registering again with `room_manage(action="register", alias=…)`: it keeps its handle, and a `seat` or `handle` passed then is ignored. An alias that looks like `owner`, `all` or another seat's handle (or one of those plus `-something`) is refused. Only `@handle` wakes a seat, never `@alias`.
- **@all** (`rooms.all`). When you write `@all` (or `@here`), every member that has a session and is not muted takes a turn, and the budget does not apply. A seat's `@all` wakes no one; the seat is told so. `@all` answers no seat's question: to answer one, mention that seat by its handle.

## Starts by the daemon

An invite can ask the machine's daemon to start its session (`auto_start`), only for T3 Code and only on a machine that opted in:

```yaml
# profile.yaml
daemon:
  start_sessions: true   # off unless set
```

A running daemon reads this at its start; `opskit daemon status` shows what it allows. The Cockpit must offer `rooms.invites`.

Such an invite is approved only by a person signed in to the Cockpit in the browser; `opskit room owner confirm-request` refuses it. An invite names a provider and a model together, or neither.

The daemon starts a new T3 thread in a folder of its own `cockpit.repos`, titled `<room>: @<seat>`, with the start line as its first message, and at most 10 in any hour. The repo must have opskit's MCP server for T3's provider, or the thread cannot accept. The thread's first message holds the code, as any pasted line does. The daemon gives the thread an environment without Cockpit tokens or another session's variables.

A start that fails is shown with its reason, and its line still works by hand. The daemon never runs one invite twice. When it cannot tell whether a start made a thread (it stopped during the start, or T3's answer had no thread id), it reports the start failed and says to look in T3 before using the line.
