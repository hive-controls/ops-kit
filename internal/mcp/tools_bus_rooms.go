package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/rooms"
	"github.com/hive-controls/ops-kit/internal/store"
)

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

func requireCockpit(d *ServerDeps, tool string) (CallResult, bool) {
	if d.Cockpit == nil || !d.Cockpit.Configured() {
		return ErrorResult(fmt.Sprintf("%s: rooms require Cockpit configured in profile.yaml (rooms have no local fallback)", tool)), false
	}
	return CallResult{}, true
}

// roomSession is this server's seat at the Cockpit: the identity the room tools
// send and the handle registered. The handlers live in internal/rooms, shared
// with the `opskit room` verbs.
func (d *ServerDeps) roomSession() *rooms.Session {
	dataDir, _ := d.effectiveResolver().DataDir()
	return rooms.NewSession(rooms.SessionDeps{
		DataDir:   dataDir,
		Client:    d.Cockpit,
		Project:   func(ctx context.Context) (string, error) { return d.projectSlug(ctx, "") },
		MachineID: d.MachineID,
		Runtime:   d.runtimeName,
		SessionID: d.sessionID,
		Env:       d.EnvLookup,
		Now:       d.Now,
	})
}

// withProps is base with extra's entries added.
func withProps(extra, base map[string]any) map[string]any {
	for k, v := range extra {
		base[k] = v
	}
	return base
}

// roomInvitesServed reports whether the cached handshake advertises
// rooms.invites (contract 1.7). It never touches the network: a server that
// starts advertising it shows the new verbs from the next MCP server start.
func roomInvitesServed(d *ServerDeps) bool {
	dataDir, err := d.effectiveResolver().DataDir()
	if err != nil || strings.TrimSpace(dataDir) == "" {
		return false
	}
	return cockpit.ReadMetaCache(dataDir, d.Cockpit.Config().APIURL).Capable(cockpitapi.CapabilityRoomsInvites)
}

func registerRoomTools(srv *Server, d *ServerDeps) {
	sess := d.roomSession()
	// The invite verbs and fields (contract 1.7) are in the schemas only when the
	// cached handshake advertises rooms.invites; the handlers refuse them anyway
	// on a Cockpit that does not.
	inv := roomInvitesServed(d)
	postProps := map[string]any{
		"room":  map[string]any{"type": "string"},
		"text":  map[string]any{"type": "string"},
		"doing": map[string]any{"type": "string"},
		"seat":  map[string]any{"type": "string"},
	}
	manageActions := []string{"register", "list", "join", "leave", "brief", "busy", "pass", "pin", "react", "request", "list_requests", "confirm"}
	manageKinds := []string{"join", "create"}
	manageDesc := "Manage Cockpit room seat & membership: action in [register, list, join, leave, brief, busy, pass, pin, react, request, list_requests, confirm]."
	manageProps := map[string]any{}
	if inv {
		postProps["forward"] = map[string]any{"type": "integer", "minimum": 1, "description": "Lead only: seq of an ask to pass on."}
		// A seat never approves on such a Cockpit (its confirm is 403): the owner does.
		manageActions = append(manageActions[:len(manageActions)-1], "accept", "invites")
		manageKinds = append(manageKinds, "invite")
		manageDesc = "Manage Cockpit room seat & membership: action in [register, list, join, leave, brief, busy, pass, pin, react, request, list_requests, accept, invites]. accept takes a start line's code."
		manageProps["code"] = map[string]any{"type": "string"}
		manageProps["invites"] = map[string]any{"type": "array", "maxItems": 5, "description": "Each new session joins only with an invite's start line, whoever starts it. A sub-agent shares your seat; it is not a member.", "items": map[string]any{
			"type":     "object",
			"required": []string{"seat"},
			"properties": map[string]any{
				"seat":       map[string]any{"type": "string"},
				"brief":      map[string]any{"type": "string", "description": "The seat's task."},
				"machine_id": map[string]any{"type": "string"},
				"repo":       map[string]any{"type": "string"},
				"auto_start": map[string]any{"type": "boolean", "description": "Its daemon starts it (needs repo); else start one with its line."},
				"provider":   map[string]any{"type": "string", "description": rooms.ProviderModelRule + "."},
				"model":      map[string]any{"type": "string"},
			},
		}}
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
			// The arguments decode into an anonymous struct, as they always have: a
			// malformed one names its Go type in the error, and the tool output is
			// pinned byte for byte. The struct converts to the shared input type.
			args, err := decodeArgs[struct {
				Room     string `json:"room"`
				Seat     string `json:"seat"`
				SinceSeq *int   `json:"since_seq"`
				Headers  bool   `json:"headers"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			text, err := sess.Read(ctx, rooms.ReadInput(args))
			if err != nil {
				return ErrorResult(err.Error())
			}
			return TextResult(text)
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "room_post",
		Description: "Post a message with a status summary (doing) to a Cockpit chat room. @name wakes that seat and @owner asks the owner; write a name you only refer to without the @.",
		InputSchema: map[string]any{
			"type":       "object",
			"required":   []string{"room", "text", "doing"},
			"properties": postProps,
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			if errRes, ok := requireCockpit(d, "room_post"); !ok {
				return errRes
			}
			args, err := decodeArgs[struct {
				Room    string `json:"room"`
				Text    string `json:"text"`
				Doing   string `json:"doing"`
				Seat    string `json:"seat"`
				Forward int    `json:"forward"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			text, err := sess.Post(ctx, rooms.PostInput(args))
			if err != nil {
				return ErrorResult(err.Error())
			}
			return TextResult(text)
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "room_manage",
		Description: manageDesc,
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"action"},
			"properties": withProps(manageProps, map[string]any{
				"action":     map[string]any{"type": "string", "enum": manageActions},
				"room":       map[string]any{"type": "string"},
				"seat":       map[string]any{"type": "string", "description": "Your seat's name; register takes it."},
				"alias":      map[string]any{"type": "string", "description": "The name others see. To change it, register again with alias: you keep your handle (seat is then ignored), and only @handle wakes you."},
				"lane":       map[string]any{"type": "string"},
				"listed":     map[string]any{"type": "boolean"},
				"text":       map[string]any{"type": "string"},
				"seq":        map[string]any{"type": "integer", "minimum": 1},
				"strike":     map[string]any{"type": "integer", "minimum": 1},
				"minutes":    map[string]any{"type": "integer", "minimum": 1, "maximum": 120},
				"clear":      map[string]any{"type": "boolean"},
				"reaction":   map[string]any{"type": "string", "enum": []string{"+1", "-1", "none"}},
				"kind":       map[string]any{"type": "string", "enum": manageKinds},
				"name":       map[string]any{"type": "string"},
				"purpose":    map[string]any{"type": "string"},
				"members":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"note":       map[string]any{"type": "string"},
				"request":    map[string]any{"type": "string"},
				"request_id": map[string]any{"type": "string"},
			}),
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			if errRes, ok := requireCockpit(d, "room_manage"); !ok {
				return errRes
			}
			args, err := decodeArgs[struct {
				Action    string                  `json:"action"`
				Room      string                  `json:"room"`
				Seat      string                  `json:"seat"`
				Handle    string                  `json:"handle"`
				Alias     string                  `json:"alias"`
				Lane      string                  `json:"lane"`
				Listed    bool                    `json:"listed"`
				Text      string                  `json:"text"`
				Seq       int                     `json:"seq"`
				Strike    int                     `json:"strike"`
				Minutes   int                     `json:"minutes"`
				Clear     bool                    `json:"clear"`
				Reaction  string                  `json:"reaction"`
				Kind      string                  `json:"kind"`
				Name      string                  `json:"name"`
				Purpose   string                  `json:"purpose"`
				Members   []string                `json:"members"`
				Note      string                  `json:"note"`
				Request   string                  `json:"request"`
				RequestID string                  `json:"request_id"`
				Code      string                  `json:"code"`
				Invites   []cockpitapi.InviteSpec `json:"invites"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			text, err := sess.Manage(ctx, rooms.ManageInput(args))
			if err != nil {
				return ErrorResult(err.Error())
			}
			return TextResult(text)
		},
	})
}
