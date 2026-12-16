package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

var reCol0Next = regexp.MustCompile(`(?i)^next:`)

func defaultGHRunner(ctx context.Context, dir string, args ...string) ([]byte, error) {
	subCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(subCtx, "gh", args...)
	cmd.WaitDelay = 500 * time.Millisecond
	if strings.TrimSpace(dir) != "" {
		cmd.Dir = dir
	}
	return cmd.CombinedOutput()
}

func registerBusTools(srv *Server, d *ServerDeps) {
	srv.RegisterTool(ToolDef{
		Name:        "send_message",
		Description: "Send a Bus v2 message (Cockpit fleet first, local messages.db outbox fallback).",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"to_project", "subject"},
			"properties": map[string]any{
				"to_project":   map[string]any{"type": "string"},
				"from_project": map[string]any{"type": "string"},
				"subject":      map[string]any{"type": "string"},
				"body":         map[string]any{"type": "string"},
				"kind":         map[string]any{"type": "string"},
				"to_agent":     map[string]any{"type": "string"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				ToProject   string `json:"to_project"`
				FromProject string `json:"from_project"`
				Subject     string `json:"subject"`
				Body        string `json:"body"`
				Kind        string `json:"kind"`
				ToAgent     string `json:"to_agent"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			fromProj, perr := d.project(ctx, args.FromProject, "")
			if perr != nil {
				return ErrorResult("send_message: " + perr.Error())
			}
			fromAgent, _, perr := d.busActor(ctx)
			if perr != nil {
				return ErrorResult("send_message: " + perr.Error())
			}
			res, err := bus.Send(ctx, d.Messages, d.Cockpit, bus.SendInput{
				FromProject: fromProj,
				ToProject:   args.ToProject,
				FromSession: d.sessionID(),
				MachineID:   d.MachineID,
				Kind:        args.Kind,
				Subject:     args.Subject,
				Body:        args.Body,
				ToAgent:     args.ToAgent,
				FromAgent:   fromAgent,
			})
			if err != nil {
				return ErrorResult("send_message: " + err.Error())
			}
			return TextResult(res.FormatText())
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "check_messages",
		Description: "List Bus v2 message headers (Cockpit + local outbox) without mutating read/claim state.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"project":      map[string]any{"type": "string"},
				"include_read": map[string]any{"type": "boolean"},
				"status":       map[string]any{"type": "string"},
				"agent":        map[string]any{"type": "string"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				Project     string `json:"project"`
				IncludeRead bool   `json:"include_read"`
				Status      string `json:"status"`
				Agent       string `json:"agent"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			project, perr := d.project(ctx, args.Project, "")
			if perr != nil {
				return ErrorResult("check_messages: " + perr.Error())
			}
			res, err := bus.Inbox(ctx, d.Messages, d.Cockpit, bus.InboxFilter{
				Project:     project,
				IncludeRead: args.IncludeRead,
				Status:      args.Status,
				Agent:       args.Agent,
				Limit:       50,
			})
			if err != nil {
				return ErrorResult("check_messages: " + err.Error())
			}
			return TextResult(res.FormatText())
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "bus_manage",
		Description: "Manage Bus v2 messages & presence: get, claim, complete, fail, release, mark_read, register_agent, list_peers.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"action"},
			"properties": map[string]any{
				"action":         map[string]any{"type": "string", "enum": []string{"get", "claim", "complete", "fail", "release", "mark_read", "register_agent", "list_peers"}},
				"id":             map[string]any{"type": "string"},
				"ids":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"lease_seconds":  map[string]any{"type": "integer", "minimum": 1},
				"note":           map[string]any{"type": "string"},
				"reason":         map[string]any{"type": "string"},
				"error":          map[string]any{"type": "string"},
				"agent_name":     map[string]any{"type": "string"},
				"include_self":   map[string]any{"type": "boolean"},
				"window_seconds": map[string]any{"type": "integer", "minimum": 1},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				Action        string   `json:"action"`
				ID            string   `json:"id"`
				IDs           []string `json:"ids"`
				LeaseSeconds  int      `json:"lease_seconds"`
				Note          string   `json:"note"`
				Reason        string   `json:"reason"`
				Error         string   `json:"error"`
				AgentName     string   `json:"agent_name"`
				IncludeSelf   bool     `json:"include_self"`
				WindowSeconds int      `json:"window_seconds"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			action := strings.ToLower(strings.TrimSpace(args.Action))
			msgID := strings.TrimSpace(args.ID)
			switch action {
			case "get", "claim", "complete", "fail", "release":
				if len(args.IDs) > 0 {
					return ErrorResult("bus_manage " + action + ": use id (not ids) for single-message action")
				}
			}
			switch action {
			case "get":
				project := ""
				if d.Cockpit != nil && d.Cockpit.Configured() {
					var perr error
					if project, perr = d.projectSlug(ctx, ""); perr != nil {
						return ErrorResult("bus_manage get: " + perr.Error())
					}
				}
				res, err := bus.Get(ctx, d.Messages, d.Cockpit, project, msgID)
				if err != nil {
					return ErrorResult("bus_manage get: " + err.Error())
				}
				return TextResult(terminalText(res.FormatText()))

			case "claim":
				if err := SafeID(msgID); err != nil {
					return ErrorResult("bus_manage claim: " + err.Error())
				}
				agent, project, perr := d.busActor(ctx)
				if perr != nil {
					return ErrorResult("bus_manage claim: " + perr.Error())
				}
				if d.Cockpit != nil && d.Cockpit.Configured() {
					fullID, rErr := d.Cockpit.ResolveBusMessageID(ctx, msgID, project)
					if rErr == nil {
						err := d.Cockpit.ClaimBusMessage(ctx, fullID, agent, args.LeaseSeconds)
						if err == nil {
							if d.Messages != nil {
								_, _ = d.Messages.Claim(ctx, fullID, agent, args.LeaseSeconds)
							}
							return TextResult(fmt.Sprintf("Claimed fleet message %s as %s", fullID, agent))
						}
						if errors.Is(err, store.ErrAlreadyClaimed) || cockpit.IsClientError(err) {
							return ErrorResult("bus_manage claim: " + bus.WithAgentHint(err).Error())
						}
					} else if errors.Is(rErr, store.ErrAmbiguousPrefix) || cockpit.IsClientError(rErr) {
						return ErrorResult("bus_manage claim: " + rErr.Error())
					}
				}
				if d.Messages == nil {
					return ErrorResult("bus_manage claim: messages store unavailable")
				}
				m, err := d.Messages.Claim(ctx, msgID, agent, args.LeaseSeconds)
				if err != nil {
					return ErrorResult("bus_manage claim: " + err.Error())
				}
				return TextResult(fmt.Sprintf("Claimed message %s as %s (lease_until=%s)", m.ID, m.ClaimedBy, m.LeaseUntil))

			case "complete", "fail":
				if err := SafeID(msgID); err != nil {
					return ErrorResult("bus_manage " + action + ": " + err.Error())
				}
				agent, project, perr := d.busActor(ctx)
				if perr != nil {
					return ErrorResult("bus_manage " + action + ": " + perr.Error())
				}
				note := args.Note
				if action == "fail" {
					note = nonEmptyOr(args.Reason, nonEmptyOr(args.Error, args.Note))
				}
				outcome := "done"
				if action == "fail" {
					outcome = "failed"
				}
				fleetOK := false
				resolvedID := msgID
				if d.Cockpit != nil && d.Cockpit.Configured() {
					fullID, rErr := d.Cockpit.ResolveBusMessageID(ctx, msgID, project)
					if rErr == nil {
						resolvedID = fullID
						if err := d.Cockpit.CompleteBusMessage(ctx, fullID, agent, outcome, note); err == nil {
							fleetOK = true
						} else if cockpit.IsClientError(err) {
							return ErrorResult("bus_manage " + action + ": " + bus.WithAgentHint(err).Error())
						}
					} else if errors.Is(rErr, store.ErrAmbiguousPrefix) || cockpit.IsClientError(rErr) {
						return ErrorResult("bus_manage " + action + ": " + rErr.Error())
					}
				}
				if d.Messages != nil {
					var (
						m   store.Message
						err error
					)
					if action == "fail" {
						m, err = d.Messages.Fail(ctx, resolvedID, agent, note)
					} else {
						m, err = d.Messages.Complete(ctx, resolvedID, agent, note)
					}
					if err == nil {
						if action == "fail" {
							return TextResult(fmt.Sprintf("Marked message %s failed", m.ID))
						}
						return TextResult(fmt.Sprintf("Completed message %s (done)", m.ID))
					} else if !fleetOK {
						return ErrorResult("bus_manage " + action + ": " + err.Error())
					}
				}
				if fleetOK {
					if action == "fail" {
						return TextResult(fmt.Sprintf("Marked fleet message %s failed", resolvedID))
					}
					return TextResult(fmt.Sprintf("Completed fleet message %s (done)", resolvedID))
				}
				return ErrorResult("bus_manage " + action + ": messages store unavailable")

			case "release":
				if err := SafeID(msgID); err != nil {
					return ErrorResult("bus_manage release: " + err.Error())
				}
				agent, project, perr := d.busActor(ctx)
				if perr != nil {
					return ErrorResult("bus_manage release: " + perr.Error())
				}
				fleetOK := false
				resolvedID := msgID
				if d.Cockpit != nil && d.Cockpit.Configured() {
					fullID, rErr := d.Cockpit.ResolveBusMessageID(ctx, msgID, project)
					if rErr == nil {
						resolvedID = fullID
						if err := d.Cockpit.ReleaseBusMessage(ctx, fullID, agent); err == nil {
							fleetOK = true
						} else if cockpit.IsClientError(err) {
							return ErrorResult("bus_manage release: " + bus.WithAgentHint(err).Error())
						}
					} else if errors.Is(rErr, store.ErrAmbiguousPrefix) || cockpit.IsClientError(rErr) {
						return ErrorResult("bus_manage release: " + rErr.Error())
					}
				}
				if d.Messages != nil {
					if m, err := d.Messages.Release(ctx, resolvedID, agent); err == nil {
						return TextResult(fmt.Sprintf("Released message %s to unread (attempts=%d)", m.ID, m.Attempts))
					} else if !fleetOK {
						return ErrorResult("bus_manage release: " + err.Error())
					}
				}
				if fleetOK {
					return TextResult(fmt.Sprintf("Released fleet message %s", resolvedID))
				}
				return ErrorResult("bus_manage release: messages store unavailable")

			case "mark_read":
				if strings.TrimSpace(args.ID) != "" && len(args.IDs) > 0 {
					return ErrorResult("bus_manage mark_read: pass either id or ids, not both")
				}
				rawTargets := args.IDs
				if len(rawTargets) == 0 && strings.TrimSpace(args.ID) != "" {
					rawTargets = []string{args.ID}
				}
				var targets []string
				seenTargets := make(map[string]bool, len(rawTargets))
				for _, tid := range rawTargets {
					if err := SafeID(tid); err != nil {
						return ErrorResult("bus_manage mark_read: " + err.Error())
					}
					clean := strings.TrimSpace(tid)
					if !seenTargets[clean] {
						seenTargets[clean] = true
						targets = append(targets, clean)
					}
				}
				if len(targets) == 0 {
					return ErrorResult("bus_manage mark_read: id or ids is required")
				}
				resolvedIDs := make([]string, 0, len(targets))
				var warnings []string
				markReadError := func(detail string) CallResult {
					msg := "bus_manage mark_read: " + detail
					if len(resolvedIDs) > 0 {
						msg += fmt.Sprintf(" (already marked read: %s)", strings.Join(resolvedIDs, ", "))
					}
					if len(warnings) > 0 {
						msg += "\n" + strings.Join(warnings, "\n")
					}
					return ErrorResult(msg)
				}
				for _, tid := range targets {
					fleetOK := false
					var fleetErr error
					resolvedID := tid
					if d.Cockpit != nil && d.Cockpit.Configured() {
						project, perr := d.projectSlug(ctx, "")
						if perr != nil {
							return markReadError(perr.Error())
						}
						fullID, rErr := d.Cockpit.ResolveBusMessageID(ctx, tid, project)
						if rErr == nil {
							resolvedID = fullID
							if err := d.Cockpit.MarkBusRead(ctx, []string{fullID}); err == nil {
								fleetOK = true
							} else if cockpit.IsClientError(err) {
								return markReadError(err.Error())
							} else {
								fleetErr = err
							}
						} else if errors.Is(rErr, store.ErrAmbiguousPrefix) || cockpit.IsClientError(rErr) {
							return markReadError(rErr.Error())
						} else if !errors.Is(rErr, store.ErrNotFound) {
							fleetErr = rErr
						}
					}
					if d.Messages != nil {
						if m, err := d.Messages.MarkRead(ctx, resolvedID); err == nil {
							resolvedIDs = append(resolvedIDs, m.ID)
							if fleetErr != nil {
								warnings = append(warnings, fmt.Sprintf("Warning: local read recorded for %s, but Cockpit sync failed: %v", m.ID, fleetErr))
							}
							continue
						} else if !fleetOK {
							if fleetErr != nil {
								return markReadError(fmt.Sprintf("%v (Cockpit sync also failed: %v)", err, fleetErr))
							}
							return markReadError(err.Error())
						}
					}
					if !fleetOK {
						if fleetErr != nil {
							return markReadError(fmt.Sprintf("messages store unavailable (Cockpit sync failed: %v)", fleetErr))
						}
						return markReadError("messages store unavailable")
					}
					resolvedIDs = append(resolvedIDs, resolvedID)
				}
				out := fmt.Sprintf("Marked %d message(s) read: %s", len(resolvedIDs), strings.Join(resolvedIDs, ", "))
				if len(warnings) > 0 {
					out += "\n" + strings.Join(warnings, "\n")
				}
				return TextResult(out)

			case "register_agent":
				if err := SafeID(args.AgentName); err != nil {
					return ErrorResult("bus_manage register_agent: " + err.Error())
				}
				d.mu.Lock()
				d.registeredAgent = strings.TrimSpace(args.AgentName)
				d.mu.Unlock()
				sid := d.sessionID()
				if d.Messages != nil {
					project, perr := d.projectSlug(ctx, "")
					if perr != nil {
						return ErrorResult("bus_manage register_agent: " + perr.Error())
					}
					if err := d.Messages.UpsertPresence(ctx, store.Presence{
						SessionID: sid,
						Project:   project,
						CWD:       d.effectiveRepoRoot(),
						MachineID: d.MachineID,
						Runtime:   d.runtimeName(),
						AgentName: strings.TrimSpace(args.AgentName),
					}); err != nil {
						return ErrorResult("bus_manage register_agent: " + err.Error())
					}
				}
				return TextResult(fmt.Sprintf("Registered agent %q (session=%s)", args.AgentName, sid))

			case "list_peers":
				if d.Messages == nil {
					return ErrorResult("bus_manage list_peers: messages store unavailable")
				}
				exclude := d.sessionID()
				if args.IncludeSelf {
					exclude = ""
				}
				peers, err := d.Messages.ListPeers(ctx, args.WindowSeconds, exclude)
				if err != nil {
					return ErrorResult("bus_manage list_peers: " + err.Error())
				}
				if len(peers) == 0 {
					return TextResult("No active local peers.")
				}
				var sb strings.Builder
				for _, p := range peers {
					fmt.Fprintf(&sb, "- %s [%s/%s] project=%s last_seen=%s\n",
						nonEmptyOr(p.AgentName, p.SessionID), p.Runtime, p.MachineID, nonEmptyOr(p.Project, "?"), p.LastSeen)
				}
				return TextResult(strings.TrimRight(sb.String(), "\n"))

			default:
				return ErrorResult(fmt.Sprintf("bus_manage: unknown action %q", args.Action))
			}
		},
	})
}

func (d *ServerDeps) makeRoomTarget(ctx context.Context, room, explicitSeat string) (cockpitapi.RoomTarget, error) {
	repo, err := d.projectSlug(ctx, "")
	if err != nil {
		return cockpitapi.RoomTarget{}, err
	}
	d.mu.Lock()
	known := d.roomSeatHandle
	d.mu.Unlock()
	seat := strings.TrimSpace(explicitSeat)
	if seat == "" {
		seat = known
	}
	return cockpitapi.RoomTarget{
		Room: room,
		Seat: seat,
		Identity: &cockpitapi.SeatIdentity{
			Repo:      repo,
			MachineID: d.MachineID,
			Runtime:   d.runtimeName(),
		},
		SessionID: d.sessionID(),
	}, nil
}

func (d *ServerDeps) currentRoomSeat() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.roomSeatHandle
}

func (d *ServerDeps) roomSeatOrPlaceholder(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return s
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.roomSeatHandle != "" {
		return d.roomSeatHandle
	}
	return "<handle>"
}

func requireCockpit(d *ServerDeps, tool string) (CallResult, bool) {
	if d.Cockpit == nil || !d.Cockpit.Configured() {
		return ErrorResult(fmt.Sprintf("%s: rooms require Cockpit configured in profile.yaml (rooms have no local fallback)", tool)), false
	}
	return CallResult{}, true
}

func sanitizePeerRoomText(raw string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for i, ln := range lines {
		if reCol0Next.MatchString(strings.TrimSpace(ln)) {
			lines[i] = "  | " + ln
		}
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

func formatRoomNextLine(seat string, w *cockpitapi.WatcherInfo, afterTurn bool, hasT3 bool) string {
	if !hasT3 {
		if w != nil && len(w.Waiting) > 0 {
			return fmt.Sprintf("NEXT: turn waiting in room %q -> call room_read(room=%q)", w.Waiting[0], w.Waiting[0])
		}
		if afterTurn {
			return fmt.Sprintf("NEXT: wait for mentions via `opskit wait --seat %s` (or check room_read when woken).", seat)
		}
		return "NEXT: if finished replying, call room_post or room_manage(action=\"pass\"); otherwise wait for next wake."
	}
	return "NEXT: nothing more to do; T3 Code delivers your next room mention directly."
}

func registerRoomTools(srv *Server, d *ServerDeps) {
	hasT3 := func() bool {
		v, ok := d.EnvLookup("T3CODE_THREAD_ID")
		return ok && strings.TrimSpace(v) != ""
	}

	srv.RegisterTool(ToolDef{
		Name:        "room_read",
		Description: "Read unread messages (or history with since_seq) in a Cockpit chat room.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"room"},
			"properties": map[string]any{
				"room":      map[string]any{"type": "string"},
				"seat":      map[string]any{"type": "string"},
				"since_seq": map[string]any{"type": "integer", "minimum": 0},
				"headers":   map[string]any{"type": "boolean"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			if errRes, ok := requireCockpit(d, "room_read"); !ok {
				return errRes
			}
			args, err := decodeArgs[struct {
				Room     string `json:"room"`
				Seat     string `json:"seat"`
				SinceSeq *int   `json:"since_seq"`
				Headers  bool   `json:"headers"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			if err := SafeID(args.Room); err != nil {
				return ErrorResult("room_read: " + err.Error())
			}
			target, terr := d.makeRoomTarget(ctx, args.Room, args.Seat)
			if terr != nil {
				return ErrorResult("room_read: " + terr.Error())
			}
			resp, err := d.Cockpit.ReadRoom(ctx, cockpitapi.ReadRoomRequest{
				RoomTarget: target,
				SinceSeq:   args.SinceSeq,
				Headers:    args.Headers,
			})
			if err != nil {
				return ErrorResult("room_read: " + err.Error())
			}
			var sb strings.Builder
			if resp.Text != "" {
				sb.WriteString(sanitizePeerRoomText(resp.Text))
			} else if len(resp.Messages) > 0 {
				for _, m := range resp.Messages {
					bodyText := sanitizePeerRoomText(nonEmptyOr(m.Body, m.Text))
					author := sanitizePeerRoomText(nonEmptyOr(m.Author, "?"))
					doing := sanitizePeerRoomText(m.Doing)
					fmt.Fprintf(&sb, "#%d %s (%s): %s\n", m.Seq, author, doing, strings.ReplaceAll(bodyText, "\n", "\n  | "))
				}
			} else {
				sb.WriteString("No new messages in room.")
			}
			sb.WriteByte('\n')
			if args.SinceSeq != nil || args.Headers {
				fmt.Fprintf(&sb, "NEXT: that was a read-only peek; call room_read(room=%q) to claim/advance cursor if woken.", args.Room)
			} else {
				fmt.Fprintf(&sb, "NEXT: room_post(room=%q, text=<reply>, doing=<summary>) or room_manage(action=\"pass\", room=%q)", args.Room, args.Room)
			}
			return TextResult(sb.String())
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "room_post",
		Description: "Post a message with a status summary (doing) to a Cockpit chat room.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"room", "text", "doing"},
			"properties": map[string]any{
				"room":  map[string]any{"type": "string"},
				"text":  map[string]any{"type": "string"},
				"doing": map[string]any{"type": "string"},
				"seat":  map[string]any{"type": "string"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			if errRes, ok := requireCockpit(d, "room_post"); !ok {
				return errRes
			}
			args, err := decodeArgs[struct {
				Room  string `json:"room"`
				Text  string `json:"text"`
				Doing string `json:"doing"`
				Seat  string `json:"seat"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			if err := SafeID(args.Room); err != nil {
				return ErrorResult("room_post: " + err.Error())
			}
			if strings.TrimSpace(args.Text) == "" {
				return ErrorResult("room_post: text is required")
			}
			if strings.TrimSpace(args.Doing) == "" {
				return ErrorResult("room_post: doing is required")
			}
			target, terr := d.makeRoomTarget(ctx, args.Room, args.Seat)
			if terr != nil {
				return ErrorResult("room_post: " + terr.Error())
			}
			resp, err := d.Cockpit.PostRoom(ctx, cockpitapi.PostRoomRequest{
				RoomTarget: target,
				ID:         fmt.Sprintf("rm-%d", d.Now().UnixNano()),
				Text:       args.Text,
				Doing:      args.Doing,
			})
			if err != nil {
				return ErrorResult("room_post: " + err.Error())
			}
			seat := d.roomSeatOrPlaceholder(args.Seat)
			return TextResult(fmt.Sprintf("Posted to %s (seq %d).\n%s",
				args.Room, resp.Seq, formatRoomNextLine(seat, resp.Watcher, true, hasT3())))
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "room_manage",
		Description: "Manage Cockpit room seat & membership: action in [register, list, join, leave, brief, busy, pass, pin, react, request, list_requests, confirm].",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"action"},
			"properties": map[string]any{
				"action":     map[string]any{"type": "string", "enum": []string{"register", "list", "join", "leave", "brief", "busy", "pass", "pin", "react", "request", "list_requests", "confirm"}},
				"room":       map[string]any{"type": "string"},
				"seat":       map[string]any{"type": "string"},
				"handle":     map[string]any{"type": "string"},
				"alias":      map[string]any{"type": "string"},
				"lane":       map[string]any{"type": "string"},
				"listed":     map[string]any{"type": "boolean"},
				"text":       map[string]any{"type": "string"},
				"seq":        map[string]any{"type": "integer", "minimum": 1},
				"strike":     map[string]any{"type": "integer", "minimum": 1},
				"minutes":    map[string]any{"type": "integer", "minimum": 1, "maximum": 120},
				"clear":      map[string]any{"type": "boolean"},
				"reaction":   map[string]any{"type": "string", "enum": []string{"+1", "-1", "none"}},
				"kind":       map[string]any{"type": "string", "enum": []string{"join", "create"}},
				"name":       map[string]any{"type": "string"},
				"purpose":    map[string]any{"type": "string"},
				"members":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"note":       map[string]any{"type": "string"},
				"request":    map[string]any{"type": "string"},
				"request_id": map[string]any{"type": "string"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			if errRes, ok := requireCockpit(d, "room_manage"); !ok {
				return errRes
			}
			args, err := decodeArgs[struct {
				Action    string   `json:"action"`
				Room      string   `json:"room"`
				Seat      string   `json:"seat"`
				Handle    string   `json:"handle"`
				Alias     string   `json:"alias"`
				Lane      string   `json:"lane"`
				Listed    bool     `json:"listed"`
				Text      string   `json:"text"`
				Seq       int      `json:"seq"`
				Strike    int      `json:"strike"`
				Minutes   int      `json:"minutes"`
				Clear     bool     `json:"clear"`
				Reaction  string   `json:"reaction"`
				Kind      string   `json:"kind"`
				Name      string   `json:"name"`
				Purpose   string   `json:"purpose"`
				Members   []string `json:"members"`
				Note      string   `json:"note"`
				Request   string   `json:"request"`
				RequestID string   `json:"request_id"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			action := strings.ToLower(strings.TrimSpace(args.Action))
			switch action {
			case "register":
				t3ID, _ := d.EnvLookup("T3CODE_THREAD_ID")
				wakeKind, wakeAddr := "poll", ""
				if strings.TrimSpace(t3ID) != "" {
					wakeKind, wakeAddr = "t3", strings.TrimSpace(t3ID)
				}
				repo, perr := d.projectSlug(ctx, "")
				if perr != nil {
					return ErrorResult("room_manage register: " + perr.Error())
				}
				resp, err := d.Cockpit.TakeSeat(ctx, cockpitapi.TakeSeatRequest{
					Repo:        repo,
					MachineID:   d.MachineID,
					Runtime:     d.runtimeName(),
					SessionID:   d.sessionID(),
					WakeKind:    wakeKind,
					WakeAddress: wakeAddr,
					Handle:      args.Handle,
					Alias:       args.Alias,
					Lane:        args.Lane,
				})
				if err != nil {
					return ErrorResult("room_manage register: " + err.Error())
				}
				if resp.Seat.Handle != "" {
					d.mu.Lock()
					d.roomSeatHandle = resp.Seat.Handle
					d.mu.Unlock()
				}
				seat := d.roomSeatOrPlaceholder(resp.Seat.Handle)
				next := formatRoomNextLine(seat, nil, false, hasT3())
				if !hasT3() {
					next = fmt.Sprintf("NEXT: start watcher with `opskit wait --seat %s` once added to a room.", seat)
				}
				extra := ""
				if resp.Created != nil {
					if *resp.Created {
						extra += ", status=created"
					} else {
						extra += ", status=resumed"
					}
				}
				if resp.Renamed != "" {
					extra += ", renamed_from=" + resp.Renamed
				}
				return TextResult(fmt.Sprintf("Registered room seat @%s (machine=%s, runtime=%s, wake=%s%s)\n%s",
					seat, nonEmptyOr(resp.Seat.MachineID, d.MachineID), nonEmptyOr(resp.Seat.Runtime, d.runtimeName()), wakeKind, extra, next))

			case "list":
				rooms, err := d.Cockpit.ListRooms(ctx, nonEmptyOr(args.Seat, d.currentRoomSeat()), args.Listed)
				if err != nil {
					return ErrorResult("room_manage list: " + err.Error())
				}
				if len(rooms) == 0 {
					return TextResult("No rooms.\n" + formatRoomNextLine(d.roomSeatOrPlaceholder(args.Seat), nil, false, hasT3()))
				}
				var sb strings.Builder
				for _, rm := range rooms {
					if args.Listed && len(rm.Members) == 0 {
						fmt.Fprintf(&sb, "- %s  %s [%s] members=%d", rm.ID, rm.Name, nonEmptyOr(rm.State, rm.Status), rm.MemberCount)
						if rm.Purpose != "" {
							fmt.Fprintf(&sb, " — %s", rm.Purpose)
						}
						sb.WriteByte('\n')
						continue
					}
					var handles []string
					for _, m := range rm.Members {
						handles = append(handles, m.Handle)
					}
					fmt.Fprintf(&sb, "- %s  %s [%s] members: %s\n", rm.ID, rm.Name, nonEmptyOr(rm.State, rm.Status), strings.Join(handles, ", "))
				}
				sb.WriteString(formatRoomNextLine(d.roomSeatOrPlaceholder(args.Seat), nil, false, hasT3()))
				return TextResult(sb.String())

			case "join", "leave", "pass", "brief", "pin", "react", "busy":
				if action != "busy" {
					if err := SafeID(args.Room); err != nil {
						return ErrorResult("room_manage " + action + ": " + err.Error())
					}
				}
				var (
					resp    cockpitapi.RoomActionResponse
					err     error
					summary string
					after   bool
				)
				target, terr := d.makeRoomTarget(ctx, args.Room, args.Seat)
				if terr != nil {
					return ErrorResult("room_manage " + action + ": " + terr.Error())
				}
				switch action {
				case "join":
					resp, err = d.Cockpit.JoinRoom(ctx, target)
					summary = fmt.Sprintf("Joined room %s.", args.Room)
				case "leave":
					resp, err = d.Cockpit.LeaveRoom(ctx, target)
					summary = fmt.Sprintf("Left room %s.", args.Room)
					after = true
				case "pass":
					resp, err = d.Cockpit.PassRoom(ctx, target)
					summary = fmt.Sprintf("Passed turn in %s.", args.Room)
					after = true
				case "brief":
					if strings.TrimSpace(args.Text) == "" {
						return ErrorResult("room_manage brief: text is required")
					}
					resp, err = d.Cockpit.BriefRoom(ctx, target, args.Text)
					summary = fmt.Sprintf("Briefing saved for %s.", args.Room)
					after = true
				case "pin":
					resp, err = d.Cockpit.PinRoom(ctx, target, args.Text, args.Seq, args.Strike)
					summary = fmt.Sprintf("Updated pin in %s.", args.Room)
				case "react":
					if args.Seq < 1 {
						return ErrorResult("room_manage react: seq >= 1 is required")
					}
					switch args.Reaction {
					case "+1", "-1", "none":
					default:
						return ErrorResult("room_manage react: reaction must be one of +1, -1, none")
					}
					resp, err = d.Cockpit.ReactRoom(ctx, target, args.Seq, args.Reaction)
					summary = fmt.Sprintf("Reaction %s on #%d in %s (+%d -%d).", args.Reaction, args.Seq, args.Room, resp.Up, resp.Down)
				case "busy":
					busyTarget := target
					busyTarget.Room = ""
					resp, err = d.Cockpit.BusyRoom(ctx, busyTarget, args.Minutes, args.Clear)
					if resp.BusyUntil == "" {
						summary = "Busy marker cleared."
					} else {
						summary = fmt.Sprintf("Marked busy until %s.", resp.BusyUntil)
					}
				}
				if err != nil {
					return ErrorResult("room_manage " + action + ": " + err.Error())
				}
				seat := d.roomSeatOrPlaceholder(args.Seat)
				return TextResult(summary + "\n" + formatRoomNextLine(seat, resp.Watcher, after, hasT3()))

			case "request":
				if strings.TrimSpace(args.Kind) == "" {
					return ErrorResult("room_manage request: kind is required")
				}
				target, terr := d.makeRoomTarget(ctx, args.Room, args.Seat)
				if terr != nil {
					return ErrorResult("room_manage request: " + terr.Error())
				}
				resp, err := d.Cockpit.RequestRoom(ctx, cockpitapi.RequestRoomPayload{
					RoomTarget: target,
					Kind:       args.Kind,
					Name:       args.Name,
					Purpose:    args.Purpose,
					Members:    args.Members,
					Note:       args.Note,
				})
				if err != nil {
					return ErrorResult("room_manage request: " + err.Error())
				}
				seat := d.roomSeatOrPlaceholder(args.Seat)
				return TextResult(fmt.Sprintf("Requested room action %s (%s).\n%s",
					resp.Request.ID, resp.Request.Status, formatRoomNextLine(seat, resp.Watcher, false, hasT3())))

			case "list_requests":
				seat := nonEmptyOr(args.Seat, d.currentRoomSeat())
				reqs, err := d.Cockpit.ListRoomRequests(ctx, seat)
				if err != nil {
					return ErrorResult("room_manage list_requests: " + err.Error())
				}
				if len(reqs) == 0 {
					return TextResult("No requests.")
				}
				var sb strings.Builder
				for _, r := range reqs {
					fmt.Fprintf(&sb, "- %s [%s] %s\n", r.ID, r.Status, nonEmptyOr(r.RoomName, nonEmptyOr(r.Name, r.Room)))
				}
				return TextResult(strings.TrimRight(sb.String(), "\n"))

			case "confirm":
				reqID := nonEmptyOr(args.Request, args.RequestID)
				if err := SafeID(reqID); err != nil {
					return ErrorResult("room_manage confirm: " + err.Error())
				}
				target, terr := d.makeRoomTarget(ctx, "", args.Seat)
				if terr != nil {
					return ErrorResult("room_manage confirm: " + terr.Error())
				}
				resp, err := d.Cockpit.ConfirmRoomRequest(ctx, target, reqID)
				if err != nil {
					return ErrorResult("room_manage confirm: " + err.Error())
				}
				seat := d.roomSeatOrPlaceholder(args.Seat)
				return TextResult(fmt.Sprintf("Confirmed request %s (room=%s).\n%s",
					reqID, resp.Room, formatRoomNextLine(seat, resp.Watcher, false, hasT3())))

			default:
				return ErrorResult(fmt.Sprintf("room_manage: unknown action %q", args.Action))
			}
		},
	})
}
