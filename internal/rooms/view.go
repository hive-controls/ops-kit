package rooms

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/store"
)

// ErrConflictingFilters: more than one of Seat, Listed and Closed was given; each
// selects a different list.
var ErrConflictingFilters = errors.New("--seat, --listed and --closed select different lists: give at most one")

// ListInput selects which rooms List reads: the rooms of a seat (Seat, or all
// rooms when empty), the joinable ones (Listed), or the closed ones (Closed).
type ListInput struct {
	Seat   string
	Listed bool
	Closed bool
}

func (in ListInput) check() error {
	n := 0
	for _, on := range []bool{strings.TrimSpace(in.Seat) != "", in.Listed, in.Closed} {
		if on {
			n++
		}
	}
	if n > 1 {
		return ErrConflictingFilters
	}
	return nil
}

// gate refuses a call the cached handshake proves the Cockpit cannot serve. With
// no data directory there is no handshake cache and the client's own gate (which
// reads the same cache) is the only one, as it has always been for the MCP tools.
func gate(ctx context.Context, client *cockpit.Client, dataDir string, probe bool) (*cockpit.Gate, error) {
	if strings.TrimSpace(dataDir) == "" {
		if client == nil || !client.Configured() {
			return nil, cockpit.ErrUnconfigured
		}
		return nil, nil
	}
	return cockpit.NewGate(ctx, client, dataDir, cockpitapi.CapabilityRooms, probe)
}

func interpret(ctx context.Context, g *cockpit.Gate, err error, item string) error {
	if g == nil {
		return err
	}
	return g.Interpret(ctx, err, item)
}

// List reads rooms: GET /v1/rooms (with the seat filter), /v1/rooms/listed, or
// /v1/rooms?status=closed. With a dataDir the cached handshake gates the call and
// a 404 reads as "not served"; the MCP tool passes none.
func List(ctx context.Context, client *cockpit.Client, dataDir string, in ListInput) ([]cockpitapi.RoomSummary, error) {
	if err := in.check(); err != nil {
		return nil, err
	}
	g, err := gate(ctx, client, dataDir, false)
	if err != nil {
		return nil, err
	}
	var rooms []cockpitapi.RoomSummary
	if in.Closed {
		rooms, err = client.ListClosedRooms(ctx)
	} else {
		rooms, err = client.ListRooms(ctx, in.Seat, in.Listed)
	}
	if err != nil {
		return nil, interpret(ctx, g, err, "")
	}
	if rooms == nil {
		rooms = []cockpitapi.RoomSummary{}
	}
	return rooms, nil
}

// Requests reads GET /v1/rooms/requests?status=all for a seat ("" for every seat).
func Requests(ctx context.Context, client *cockpit.Client, dataDir, seat string) ([]cockpitapi.RoomRequestSummary, error) {
	g, err := gate(ctx, client, dataDir, false)
	if err != nil {
		return nil, err
	}
	reqs, err := client.ListRoomRequests(ctx, seat)
	if err != nil {
		return nil, interpret(ctx, g, err, "")
	}
	if reqs == nil {
		reqs = []cockpitapi.RoomRequestSummary{}
	}
	return reqs, nil
}

// TranscriptInput selects a page of one room's transcript. A non-nil SinceSeq or
// BeforeSeq is sent as given; Limit is sent when positive.
type TranscriptInput struct {
	Room      string
	SinceSeq  *int
	BeforeSeq *int
	Limit     int
}

// Transcript is what a person watching a room reads: the room as GET
// /v1/rooms/{id} describes it, and a page of its messages. Reading it moves no
// seat's read cursor and writes nothing.
type Transcript struct {
	Room cockpitapi.RoomDetailResponse   `json:"room"`
	Page cockpitapi.RoomMessagesResponse `json:"transcript"`
}

// ErrNeedsTranscriptRoute is wrapped by the error of a Cockpit that serves the
// room but not its transcript: one older than contract 1.5.
var ErrNeedsTranscriptRoute = errors.New("this Cockpit has the room but does not serve its transcript (GET /v1/rooms/{id}/messages needs cockpit contract 1.5 or later)")

// ReadTranscript reads a room and a page of its transcript. The room is read first:
// a 404 there is "no such room" (see roomMissing), so a 404 on the transcript that
// follows can only be a Cockpit that does not serve that route, and is reported as
// ErrNeedsTranscriptRoute inside a *cockpit.NotServedError.
func ReadTranscript(ctx context.Context, client *cockpit.Client, dataDir string, in TranscriptInput) (Transcript, error) {
	room := strings.TrimSpace(in.Room)
	if room == "" {
		return Transcript{}, errors.New("a room id is required")
	}
	if in.SinceSeq != nil && in.BeforeSeq != nil {
		return Transcript{}, errors.New("--since-seq and --before-seq are mutually exclusive")
	}
	g, err := gate(ctx, client, dataDir, false)
	if err != nil {
		return Transcript{}, err
	}
	detail, err := client.GetRoom(ctx, room)
	if err != nil {
		if g != nil && is404(err) {
			return Transcript{}, roomMissing(ctx, client, dataDir, room)
		}
		return Transcript{}, err
	}
	page, err := client.GetRoomMessages(ctx, room, cockpit.RoomMessagesQuery{SinceSeq: in.SinceSeq, BeforeSeq: in.BeforeSeq, Limit: in.Limit})
	if err != nil {
		if is404(err) {
			return Transcript{}, &cockpit.NotServedError{Capability: cockpitapi.CapabilityRooms, Reason: ErrNeedsTranscriptRoute.Error()}
		}
		return Transcript{}, err
	}
	if page.Messages == nil {
		page.Messages = []cockpitapi.RoomMessageRecord{}
	}
	return Transcript{Room: detail, Page: page}, nil
}

func is404(err error) bool {
	var apiErr *cockpit.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// roomMissing explains a 404 on GET /v1/rooms/{id}. Every Cockpit that serves
// rooms at all serves this route, the unversioned one that predates the
// handshake included, so the 404 means "no such room" unless the handshake shows
// a Cockpit that does not serve rooms. The cached handshake is read first and one
// live probe made when it cannot say; a probe that fails leaves "no such room",
// which claims nothing about what the Cockpit serves.
func roomMissing(ctx context.Context, client *cockpit.Client, dataDir, room string) error {
	missing := fmt.Errorf("%w: room %s", store.ErrNotFound, room)
	cached := cockpit.ReadMetaCache(dataDir, client.Config().APIURL)
	if cached.Capable(cockpitapi.CapabilityRooms) {
		return missing
	}
	pctx, cancel := context.WithTimeout(ctx, cockpit.HandshakeProbeTimeout)
	defer cancel()
	meta, err := client.GetMeta(pctx)
	if err != nil {
		return missing
	}
	if err := cockpit.EvaluateMeta(meta, time.Now()).Serves(cockpitapi.CapabilityRooms); err != nil {
		return err
	}
	return missing
}

// ---- text ------------------------------------------------------------------

var reCol0Next = regexp.MustCompile(`(?i)^next:`)

// peerBlock is peer text shown after a label: SanitizePeerText, with every
// line after the first indented behind "  | ", so no line of it can pass as a
// line opskit prints.
func peerBlock(raw string) string {
	first, rest, more := strings.Cut(strings.TrimRight(strings.ReplaceAll(raw, "\r\n", "\n"), "\n"), "\n")
	if !more {
		return SanitizePeerText(first)
	}
	return SanitizePeerText(first) + "\n  | " + strings.ReplaceAll(rest, "\n", "\n  | ")
}

// SanitizePeerText neutralizes text another agent wrote before it is shown to an
// agent or a person: a line that begins with "NEXT:" is indented behind a
// prefix, so a peer cannot forge the next-step line the tools print themselves.
func SanitizePeerText(raw string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for i, ln := range lines {
		if reCol0Next.MatchString(strings.TrimSpace(ln)) {
			lines[i] = "  | " + ln
		}
	}
	return strings.TrimRight(strings.Join(lines, "\n"), "\n")
}

// FormatMessage is one message as one entry of a read: "#seq author (doing): text",
// without the parentheses for an author that reports no work (the owner), and with every line after the first indented behind "  | ".
func FormatMessage(m cockpitapi.RoomMessageRecord) string { return formatMessage(m, false) }

// formatMessage is FormatMessage; for the room's lead (forLead) an open ask
// that went straight to the owner is tagged so, and the lead leaves it alone.
func formatMessage(m cockpitapi.RoomMessageRecord, forLead bool) string {
	author := SanitizePeerText(nonEmptyOr(m.Author, "?"))
	if doing := redact.OneLine(m.Doing); doing != "" {
		author += " (" + doing + ")"
	}
	if m.AskTo != "" {
		author += " [ask to @" + redact.OneLine(m.AskTo) + "]"
	}
	if m.Forward > 0 {
		author += fmt.Sprintf(" [passes #%d to the owner]", m.Forward)
	} else if forLead && m.Ask == cockpitapi.AskOpen && m.AskTo == "" {
		author += " [ask to the owner]"
	}
	return fmt.Sprintf("#%d %s: %s\n", m.Seq, author, peerBlock(nonEmptyOr(m.Body, m.Text)))
}

// FormatList is one line per room, each ending in a newline.
func FormatList(rooms []cockpitapi.RoomSummary, listed bool) string {
	var sb strings.Builder
	for _, rm := range rooms {
		if listed && len(rm.Members) == 0 {
			fmt.Fprintf(&sb, "- %s  %s [%s] members=%d", rm.ID, rm.Name, nonEmptyOr(rm.State, rm.Status), rm.MemberCount)
			if rm.Purpose != "" {
				fmt.Fprintf(&sb, " — %s", redact.OneLine(rm.Purpose))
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
	return sb.String()
}

// FormatRequests is each request with what it asks for, with no trailing
// newline: a line with its id, status, kind, the room it names and the seat that
// asked, then, indented, what a create proposes (purpose, members), the note,
// and the reason it was decided with. Every value is kept to one line
// (redact.OneLine), so none can start a line of its own.
func FormatRequests(reqs []cockpitapi.RoomRequestSummary) string {
	var sb strings.Builder
	for _, r := range reqs {
		one := redact.OneLine
		room := nonEmptyOr(r.RoomName, nonEmptyOr(r.Name, r.Room))
		fmt.Fprintf(&sb, "- %s [%s] %s %s", one(r.ID), one(r.Status), one(nonEmptyOr(r.Kind, "request")), one(room))
		if r.Seat != "" {
			fmt.Fprintf(&sb, ", asked by @%s", one(r.Seat))
		}
		sb.WriteByte('\n')
		if r.Purpose != "" {
			fmt.Fprintf(&sb, "    purpose: %s\n", one(r.Purpose))
		}
		if len(r.Members) > 0 {
			fmt.Fprintf(&sb, "    members: %s\n", one(strings.Join(r.Members, ", ")))
		}
		sb.WriteString(formatInviteSpecs(r.Invites))
		if r.Note != "" {
			fmt.Fprintf(&sb, "    note: %s\n", one(r.Note))
		}
		if r.Reason != "" {
			fmt.Fprintf(&sb, "    reason: %s\n", one(r.Reason))
		}
	}
	return strings.TrimRight(sb.String(), "\n")
}

// FormatTranscript renders a Transcript for a person: the room, who is in it and
// what each seat is doing, what waits on the owner, the turns, then the messages.
func FormatTranscript(t Transcript) string {
	var sb strings.Builder
	d := t.Room
	sb.WriteString(roomTitle(d, ""))
	sb.WriteString(briefLine(d.Brief))
	sb.WriteString(memberLines(d, ""))
	sb.WriteString(roomInvites(d))
	if len(d.Prompts) > 0 {
		sb.WriteString("Waiting on the owner:\n")
		for _, p := range d.Prompts {
			switch p.Kind {
			case cockpitapi.PromptAsk:
				fmt.Fprintf(&sb, "  - %s asked at #%d\n", p.Seat, p.Seq)
			case cockpitapi.PromptFailed:
				fmt.Fprintf(&sb, "  - a turn of %s failed (turn %d)\n", p.Seat, p.TurnID)
			case cockpitapi.PromptBudget:
				sb.WriteString("  - the turn budget is spent\n")
			default:
				fmt.Fprintf(&sb, "  - %s\n", p.Kind)
			}
		}
	}
	var open []cockpitapi.RoomTurn
	for _, tu := range d.Turns {
		if tu.Status == cockpitapi.TurnQueued || tu.Status == cockpitapi.TurnRunning || tu.Status == cockpitapi.TurnFailed {
			open = append(open, tu)
		}
	}
	if len(open) > 0 {
		sb.WriteString("Turns:\n")
		for _, tu := range open {
			fmt.Fprintf(&sb, "  - #%d %s %s", tu.ID, tu.Seat, tu.Status)
			if tu.Reason != "" {
				fmt.Fprintf(&sb, " (%s)", SanitizePeerText(tu.Reason))
			}
			sb.WriteByte('\n')
		}
	}
	more := ""
	if t.Page.HasMoreBefore {
		more = ", older ones exist"
	}
	fmt.Fprintf(&sb, "Messages (%d shown%s):\n", len(t.Page.Messages), more)
	if len(t.Page.Messages) == 0 {
		sb.WriteString("  (none)\n")
	}
	for _, m := range t.Page.Messages {
		sb.WriteString(FormatMessage(m))
	}
	return strings.TrimRight(sb.String(), "\n")
}

// FormatIntro is what a seat is told of a room the first time it reads it in a
// session: the room, its purpose and its members with who each is, the reader's
// own seat marked. The briefing is not in it: the seat's read carries it.
func FormatIntro(d cockpitapi.RoomDetailResponse, self string) string {
	return roomTitle(d, self) + memberLines(d, self) + roomInvites(d)
}

// roomInvites lists the room's pending and open invites (contract 1.7), one line
// each, without codes; "" for none.
func roomInvites(d cockpitapi.RoomDetailResponse) string {
	if len(d.Invites) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("Invited:\n")
	for _, inv := range d.Invites {
		fmt.Fprintf(&sb, "  - @%s %s", redact.OneLine(inv.Seat), inviteState(inv))
		if inv.AskedBy != "" {
			fmt.Fprintf(&sb, ", asked by @%s", redact.OneLine(inv.AskedBy))
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// roomTitle is the room's first line (id, name, state, turns used, newest seq),
// its purpose and its lead, each line ending in a newline. The lead's line is
// for a person when self is "", else for the seat self.
func roomTitle(d cockpitapi.RoomDetailResponse, self string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Room %s  %s [%s]", d.Room.ID, redact.OneLine(d.Room.Name), nonEmptyOr(d.Room.State, d.Room.Status))
	if d.TurnBudget != nil && d.TurnsUsed != nil {
		fmt.Fprintf(&sb, "  turns %d of %d used", *d.TurnsUsed, *d.TurnBudget)
	}
	if d.LastSeq > 0 {
		fmt.Fprintf(&sb, "  last #%d", d.LastSeq)
	}
	sb.WriteByte('\n')
	if d.Room.Purpose != "" {
		fmt.Fprintf(&sb, "Purpose: %s\n", peerBlock(d.Room.Purpose))
	}
	switch lead := redact.OneLine(d.Room.Lead); {
	case lead == "":
	case self == "":
		fmt.Fprintf(&sb, "Lead: @%s (members' @owner questions go to the lead)\n", lead)
	case strings.EqualFold(self, d.Room.Lead):
		fmt.Fprintf(&sb, "Lead: @%s (you)\n", lead)
	default:
		fmt.Fprintf(&sb, memberAsks, lead)
	}
	if self == "" {
		sb.WriteString(discussionState(d.Room.Discussion))
	}
	return sb.String()
}

// discussionEnded says why a discussion ended, by RoomDiscussion.EndedReason.
var discussionEnded = map[string]string{
	cockpitapi.DiscussionEndedTime:   "its time ran out",
	cockpitapi.DiscussionEndedAway:   fmt.Sprintf("no word from you in the browser for %d minutes", cockpitapi.RoomDiscussionAwayMinutes),
	cockpitapi.DiscussionEndedTurns:  fmt.Sprintf("it reached %d turns", cockpitapi.RoomMaxDiscussionTurns),
	cockpitapi.DiscussionEndedOff:    "you turned it off",
	cockpitapi.DiscussionEndedPaused: "the room was paused",
	cockpitapi.DiscussionEndedClosed: "the room was closed",
}

// clock is an RFC 3339 time as a seat or a person reads it ("14:20 UTC"), or the
// text itself, kept to one line, when it is not one.
func clock(at string) string {
	t, err := time.Parse(time.RFC3339, at)
	if err != nil {
		return redact.OneLine(at)
	}
	return t.UTC().Format("15:04 UTC")
}

// discussionState is a room's discussion for a person watching it (contract
// 1.8): on, until when, its turns and when the away limit ends it, or why it
// ended; "" when the room never had one.
func discussionState(d *cockpitapi.RoomDiscussion) string {
	switch {
	case d == nil:
		return ""
	case d.EndedReason != "":
		why := discussionEnded[d.EndedReason]
		if why == "" {
			why = redact.OneLine(d.EndedReason)
		}
		return fmt.Sprintf("Discussion: ended (%s).\n", why)
	}
	line := fmt.Sprintf("Discussion: on until %s, %d of %d turns", clock(d.Until), d.TurnsUsed, cockpitapi.RoomMaxDiscussionTurns)
	if d.AwayAt != "" {
		line += fmt.Sprintf("; it ends at %s unless you write in the room from the browser", clock(d.AwayAt))
	}
	return line + ".\n"
}

// DiscussionLine is what every read of a seat says while the room's
// discussion is active (ReadRoomResponse.Discussion, contract 1.8); "" when
// none is.
func DiscussionLine(d *cockpitapi.RoomDiscussion) string {
	if d == nil || d.EndedReason != "" {
		return ""
	}
	return fmt.Sprintf("Discussion is on until %s: every message reaches every seat; reply only when it adds something, otherwise pass.\n", clock(d.Until))
}

// memberLines lists the room's members, one line each: the handle, "(you)" for
// self, who the seat is (runtime, repository, lane, alias, each kept to one line),
// its state and what it is doing. "" when the room reports none.
func memberLines(d cockpitapi.RoomDetailResponse, self string) string {
	members := d.Members
	if len(members) == 0 {
		members = d.Room.Members
	}
	if len(members) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("Members:\n")
	for _, m := range members {
		fmt.Fprintf(&sb, "  - %s", m.Handle)
		if self != "" && strings.EqualFold(m.Handle, self) {
			sb.WriteString(" (you)")
		}
		var who []string
		for _, v := range []string{m.Runtime, m.Repo, labelled("lane", m.Lane), labelled("alias", m.Alias)} {
			if v = redact.OneLine(v); v != "" {
				who = append(who, v)
			}
		}
		if len(who) > 0 {
			fmt.Fprintf(&sb, " (%s)", strings.Join(who, ", "))
		}
		if m.State != "" {
			fmt.Fprintf(&sb, " [%s", m.State)
			if m.StateDetail != "" {
				fmt.Fprintf(&sb, ": %s", m.StateDetail)
			}
			sb.WriteByte(']')
		}
		if m.BusyUntil != "" {
			fmt.Fprintf(&sb, " busy until %s", m.BusyUntil)
		}
		if m.Doing != "" {
			fmt.Fprintf(&sb, " — %s", SanitizePeerText(m.Doing))
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

func labelled(label, v string) string {
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return label + " " + v
}

// briefLine is a room's briefing as the detail view and room_read show it, its
// later lines indented so peer text cannot start a line; "" for none.
func briefLine(b *cockpitapi.RoomBrief) string {
	if b == nil || b.Summary == "" {
		return ""
	}
	by := ""
	if b.Author != "" {
		by = " by " + b.Author
	}
	return fmt.Sprintf("Briefing%s (%d message(s) since): %s\n", by, b.MessagesSince, peerBlock(b.Summary))
}

// OwnerAsked is what a seat is told when its turn was forced by the owner
// (cockpitapi.TurnTriggerOwner, contract 1.6): the room may hold nothing new,
// and that is no reason to pass. The daemon's wake and room_read both say it.
const OwnerAsked = "The owner asked you to take this turn now, even if nothing in the room is new: act on the room rather than passing."
