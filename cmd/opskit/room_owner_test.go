package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/proctree"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

// ownerStub is a Cockpit that advertises caps and records every owner action.
type ownerStub struct {
	mu     sync.Mutex
	caps   []string
	calls  []string
	auth   []string
	bodies []cockpitapi.RoomOwnerRequest
	status int
	answer string
}

func (s *ownerStub) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.URL.Path == cockpitapi.RouteMeta:
		_ = json.NewEncoder(w).Encode(fullMetaWith(s.caps...))
	case strings.HasPrefix(r.URL.Path, cockpitapi.RouteRoomsOwner+"/"):
		var in cockpitapi.RoomOwnerRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		s.calls = append(s.calls, r.Method+" "+r.URL.Path)
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		s.bodies = append(s.bodies, in)
		status, answer := s.status, s.answer
		if status == 0 {
			status, answer = http.StatusOK, `{"room":"r1","seq":7,"turn_id":5}`
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	default:
		http.NotFound(w, r)
	}
}

func (s *ownerStub) sent() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

func withAdmin(env func(string) (string, bool)) func(string) (string, bool) {
	return func(k string) (string, bool) {
		if k == "OPSKIT_COCKPIT_ADMIN_TOKEN" {
			return "owner-admin-token", true
		}
		return env(k)
	}
}

func personGate(answer string) humanGate {
	return humanGate{isTTY: func() bool { return true }, ancestry: humanAncestryFn, answers: strings.NewReader(answer)}
}

var ownerNow = func() time.Time { return time.Unix(1700000000, 42) }

func (fx *readFx) owner(env func(string) (string, bool), gate humanGate, args ...string) verbResult {
	return runVerb(fx.t, "room owner", func(a []string, out, errw *bytes.Buffer) int {
		return runRoomOwnerWithDeps(fx.res, a, out, errw, env, nil, gate, ownerNow, os.ReadFile)
	}, args...)
}

// ownerSample is a value for each input, so a test can call every action from the table.
var ownerSample = map[string][]string{
	rooms.InRoom: {"--room", "r1"}, rooms.InSeat: {"--seat", "alpha"}, rooms.InName: {"--name", "Review"},
	rooms.InText: {"--text", "hello @alpha"}, rooms.InBudget: {"--budget", "3"}, rooms.InRequest: {"--request", "q1"},
	rooms.InInvite: {"--invite", "inv-1"}, rooms.InMinutes: {"--minutes", "0"},
}

// allOwnerCaps is a Cockpit of contract 1.8 that offers every owner action.
var allOwnerCaps = []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsInvites,
	cockpitapi.CapabilityRoomsDiscussion, cockpitapi.CapabilityRoomsAlias, cockpitapi.CapabilityRoomsAll}

func ownerArgs(a rooms.OwnerAction) []string {
	args := []string{a.Verb}
	for _, in := range a.Required {
		args = append(args, ownerSample[in]...)
	}
	if a.Verb == "dismiss" {
		args = append(args, "--seq", "2")
	}
	if a.Verb == "invite" {
		args = append(args, "--machine", "m-1")
	}
	return args
}

func TestRoomOwnerEveryActionFromTheTable(t *testing.T) {
	for _, a := range rooms.OwnerActions {
		t.Run(a.Verb, func(t *testing.T) {
			fx := newReadFx(t)
			stub := &ownerStub{caps: allOwnerCaps}
			env := withAdmin(fx.withCockpit(stub.handler))
			res := fx.owner(env, personGate("yes\n"), ownerArgs(a)...)
			if res.code != 0 {
				t.Fatalf("exit %d\nstdout=%s\nstderr=%s", res.code, res.stdout, res.err)
			}
			if got := stub.sent(); len(got) != 1 || got[0] != "POST /v1/rooms/owner/"+a.Action || stub.auth[0] != "Bearer owner-admin-token" {
				t.Fatalf("sent %v with %v, want one POST /v1/rooms/owner/%s with the admin token", got, stub.auth, a.Action)
			}
			if strings.TrimSpace(res.stdout) == "" {
				t.Error("no line says what was done")
			}
			if !strings.Contains(res.err, "opskit room owner "+a.Verb+" will:") || !strings.Contains(res.err, "Type yes to do it") {
				t.Errorf("did not show the plan and ask for a typed yes (stderr %q)", res.err)
			}
		})
	}
}

func TestRoomOwnerHelpIsMadeFromTheTable(t *testing.T) {
	fx := newReadFx(t)
	res := fx.owner(noEnv, humanGate{}, "--help")
	if res.code != 0 {
		t.Fatalf("help: exit %d", res.code)
	}
	for _, a := range rooms.OwnerActions {
		if !strings.Contains(res.stdout, "  "+a.Verb+" ") || !strings.Contains(res.stdout, ownerSynopsis(a)) {
			t.Errorf("help lacks %s (%s):\n%s", a.Verb, ownerSynopsis(a), res.stdout)
		}
	}
	if top := fx.room(noEnv, "--help"); !strings.Contains(top.stdout, "opskit room owner <action>") {
		t.Errorf("opskit room --help does not name the owner verbs:\n%s", top.stdout)
	}
}

// A person runs it: no terminal, or an agent among the parent processes, and nothing reaches the Cockpit.
func TestRoomOwnerRefusesWithoutAPerson(t *testing.T) {
	agent := func() ([]proctree.Ancestor, error) { return []proctree.Ancestor{{PID: 100, Name: "claude"}}, nil }
	for name, tc := range map[string]struct {
		gate humanGate
		want string
	}{
		"no terminal":  {humanGate{isTTY: func() bool { return false }, ancestry: humanAncestryFn, answers: strings.NewReader("yes\n")}, "not a terminal"},
		"agent parent": {humanGate{isTTY: func() bool { return true }, ancestry: agent, answers: strings.NewReader("yes\n")}, "under the agent program"},
		"no ancestry":  {humanGate{isTTY: func() bool { return true }, answers: strings.NewReader("yes\n")}, "cannot be checked"},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newReadFx(t)
			stub := &ownerStub{caps: allOwnerCaps}
			env := withAdmin(fx.withCockpit(stub.handler))
			res := fx.owner(env, tc.gate, "send", "--room", "r1", "--text", "hi")
			if res.code != 1 || !strings.Contains(res.err, tc.want) {
				t.Fatalf("exit %d, stderr %q; want exit 1 saying %q", res.code, res.err, tc.want)
			}
			if fx.requests.Load() != 0 {
				t.Fatalf("%d request(s) reached the Cockpit", fx.requests.Load())
			}
		})
	}
	// The command reached through `opskit room` checks the real standard input.
	if !isStdinTTY(os.Stdin) {
		fx := newReadFx(t)
		stub := &ownerStub{caps: allOwnerCaps}
		res := fx.room(withAdmin(fx.withCockpit(stub.handler)), "owner", "pause", "--room", "r1")
		if res.code != 1 || !strings.Contains(res.err, "not a terminal") || fx.requests.Load() != 0 {
			t.Fatalf("opskit room owner with no terminal: exit %d, stderr %q, %d request(s)", res.code, res.err, fx.requests.Load())
		}
	}
}

// Every owner action, not only close and delete-seat, is sent only after the
// person types yes; anything else sends nothing.
func TestRoomOwnerEveryActionNeedsATypedYes(t *testing.T) {
	for _, a := range rooms.OwnerActions {
		for _, answer := range []string{"", "no\n", "y\n", "YES please\n"} {
			fx := newReadFx(t)
			stub := &ownerStub{caps: allOwnerCaps}
			res := fx.owner(withAdmin(fx.withCockpit(stub.handler)), personGate(answer), ownerArgs(a)...)
			if res.code != 1 || len(stub.sent()) != 0 || !strings.Contains(res.err, "not confirmed; nothing was sent") {
				t.Errorf("%s answered %q: exit %d, sent %v, stderr %q; want nothing sent", a.Verb, answer, res.code, stub.sent(), res.err)
			}
		}
	}
}

// The reviewer's case: a script started in a console of its own, whose parent
// has exited. Its standard input is a terminal and the parent chain ends at
// once, so no agent is found among the parents; what stops it is the question,
// which nobody answers.
func TestRoomOwnerStopsAtTheQuestionWhenTheParentIsGone(t *testing.T) {
	orphan := humanGate{isTTY: func() bool { return true }, ancestry: func() ([]proctree.Ancestor, error) { return nil, nil }, answers: strings.NewReader("")}
	if !orphan.admit("room owner send", io.Discard) {
		t.Fatal("the model of the case is wrong: such a process passes the terminal and parent checks")
	}
	for _, a := range rooms.OwnerActions {
		fx := newReadFx(t)
		stub := &ownerStub{caps: allOwnerCaps}
		orphan.answers = strings.NewReader("")
		res := fx.owner(withAdmin(fx.withCockpit(stub.handler)), orphan, ownerArgs(a)...)
		if res.code != 1 || len(stub.sent()) != 0 || !strings.Contains(res.err, "Type yes to do it") {
			t.Errorf("%s from an orphaned console: exit %d, sent %v, stderr %q; want it stopped at the question", a.Verb, res.code, stub.sent(), res.err)
		}
	}
}

func TestRoomOwnerSendPrintsItsIDAndReusesAGivenOne(t *testing.T) {
	fx := newReadFx(t)
	stub := &ownerStub{caps: allOwnerCaps}
	env := withAdmin(fx.withCockpit(stub.handler))
	made := rooms.NewOwnerMessageID(ownerNow())
	res := fx.owner(env, personGate("yes\n"), "send", "--room", "r1", "--text", "hello")
	if res.code != 0 || !strings.Contains(res.stdout, "(id "+made+")") || stub.bodies[0].ID != made {
		t.Fatalf("send: exit %d, stdout %q, sent id %q; want the made id %q printed and sent", res.code, res.stdout, stub.bodies[0].ID, made)
	}
	res = fx.owner(env, personGate("yes\n"), "send", "--room", "r1", "--text", "hello", "--id", "own-given", "--json")
	if res.code != 0 || stub.bodies[1].ID != "own-given" {
		t.Fatalf("send --id: exit %d, sent id %q", res.code, stub.bodies[1].ID)
	}
	var data roomOwnerResult
	if err := json.Unmarshal(res.env.Data, &data); err != nil || data.ID != "own-given" || data.Action != cockpitapi.RoomOwnerSend || data.Response.Seq != 7 {
		t.Fatalf("json: %s (%v)", res.env.Data, err)
	}
	// A send that failed says which id to retry with.
	stub.status, stub.answer = http.StatusBadGateway, `{"error":"upstream gone"}`
	res = fx.owner(env, personGate("yes\n"), "send", "--room", "r1", "--text", "hello")
	if res.code == 0 || !strings.Contains(res.err, "--id "+made) {
		t.Fatalf("a failed send: exit %d, stderr %q; want the retry id %q", res.code, res.err, made)
	}
	// The text can come from a file.
	file := filepath.Join(t.TempDir(), "msg.txt")
	if err := os.WriteFile(file, []byte("from a file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stub.status = 0
	if res := fx.owner(env, personGate("yes\n"), "send", "--room", "r1", "--text-file", file); res.code != 0 || stub.bodies[len(stub.bodies)-1].Text != "from a file\n" {
		t.Fatalf("--text-file: exit %d, text %q", res.code, stub.bodies[len(stub.bodies)-1].Text)
	}
}

func TestRoomOwnerSaysPlainlyWhenTheCockpitDoesNotOfferIt(t *testing.T) {
	fx := newReadFx(t)
	stub := &ownerStub{caps: []string{cockpitapi.CapabilityRooms}}
	res := fx.owner(withAdmin(fx.withCockpit(stub.handler)), personGate("yes\n"), "pause", "--room", "r1", "--json")
	res.failure(t, errCodeCockpitNotServed)
	if !strings.Contains(res.err, `does not advertise capability "rooms.owner"`) || len(stub.sent()) != 0 {
		t.Fatalf("stderr %q, sent %v", res.err, stub.sent())
	}
}

func TestRoomOwnerPrintsTheServersErrorAndHint(t *testing.T) {
	fx := newReadFx(t)
	stub := &ownerStub{caps: []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner}, status: http.StatusConflict,
		answer: `{"error":"the seat is already a member","hint":"look at the room's members"}`}
	res := fx.owner(withAdmin(fx.withCockpit(stub.handler)), personGate("yes\n"), "add-member", "--room", "r1", "--seat", "alpha")
	if res.code != 1 || !strings.Contains(res.err, "the seat is already a member") || !strings.Contains(res.err, "look at the room's members") {
		t.Fatalf("exit %d, stderr %q", res.code, res.err)
	}
	// With no admin token, the hint names it.
	fx = newReadFx(t)
	stub = &ownerStub{caps: []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner}}
	res = fx.owner(fx.withCockpit(stub.handler), personGate("yes\n"), "pause", "--room", "r1", "--json")
	res.failure(t, errCodeCockpitAuth)
	if !strings.Contains(res.err, "admin_token_ref") {
		t.Fatalf("no admin token: stderr %q", res.err)
	}
}

// The usage names, for each capability an action needs, the actions that need
// it, from the rows of rooms.OwnerActions.
func TestRoomOwnerUsageNamesEachActionsCapability(t *testing.T) {
	usage := strings.Join(strings.Fields(roomOwnerUsage()), " ")
	for _, want := range []string{
		"invite, show-invite, revoke-invite and set-lead need rooms.invites",
		"discuss needs rooms.discussion",
		"set-alias needs rooms.alias",
	} {
		if !strings.Contains(usage, want) {
			t.Errorf("the usage does not say %q:\n%s", want, roomOwnerUsage())
		}
	}
}

func TestRoomOwnerUsageErrorsReachNothing(t *testing.T) {
	cases := [][]string{
		{"close", "--room", "r1", "--seat", "alpha"},
		{"add-member", "--room", "r1"},
		{"dismiss", "--room", "r1", "--seq", "2", "--turn", "3"},
		{"set-budget", "--room", "r1", "--budget", fmt.Sprint(cockpitapi.RoomMaxTurnBudget + 1)},
		{"send", "--room", "r1", "--text", "a", "--text-file", "x"},
		{"send", "--room", "--text", "a"},
		{"pause", "r1"},
		{"discuss", "--room", "r1", "--minutes", "30"},
		{"discuss", "--room", "r1", "--minutes", fmt.Sprint(cockpitapi.RoomMaxDiscussionMinutes + 1)},
		{"discuss", "--room", "r1"},
		{"set-alias", "--seat", "alpha", "--alias", "owner-helper"},
		{"--json"},
	}
	for _, args := range cases {
		fx := newReadFx(t)
		stub := &ownerStub{caps: allOwnerCaps}
		res := fx.owner(withAdmin(fx.withCockpit(stub.handler)), personGate("yes\n"), append(args, "--json")...)
		res.failure(t, errCodeUsage)
		if res.code != 2 || fx.requests.Load() != 0 {
			t.Errorf("%v: exit %d, %d request(s)", args, res.code, fx.requests.Load())
		}
	}
	fx := newReadFx(t)
	if res := fx.owner(noEnv, humanGate{}, "no-such-action"); res.code != 2 || !strings.Contains(res.err, "unknown action") {
		t.Errorf("unknown action: exit %d, stderr %q", res.code, res.err)
	}
}

// roomOwnerSurfaceCase is the --json surface of room owner: one pause against a
// Cockpit that offers the owner actions, run by a person.
func roomOwnerSurfaceCase() surfaceCase {
	return surfaceCase{name: "room-owner", fn: "runRoomOwnerWithDeps", kind: kindRoomOwner, golden: true, run: func(fx *surfaceFx) (int, string) {
		stub := &ownerStub{caps: []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner}, status: http.StatusOK, answer: `{"room":"surface-room"}`}
		srv := httptest.NewServer(http.HandlerFunc(stub.handler))
		defer srv.Close()
		var out, errBuf bytes.Buffer
		code := runRoomOwnerWithDeps(paths.Default(), []string{"pause", "--room", "surface-room", "--json"}, &out, &errBuf,
			withAdmin(surfaceCockpitEnv(srv.URL)), nil, personGate("yes\n"), ownerNow, os.ReadFile)
		return code, out.String()
	}}
}

// The line that says what was done carries the server's room id: it is printed
// as one filtered line, whatever the server put in it.
func TestRoomOwnerDoneLineIsOneFilteredLine(t *testing.T) {
	fx := newReadFx(t)
	stub := &ownerStub{caps: []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner},
		status: http.StatusOK, answer: `{"room":"r9\nDone: forged \u001b[2J\u202e","seq":7}`}
	res := fx.owner(withAdmin(fx.withCockpit(stub.handler)), personGate("yes\n"), "create", "--name", "Review")
	if res.code != 0 {
		t.Fatalf("create: exit %d\n%s", res.code, res.err)
	}
	if strings.Count(res.stdout, "\n") != 1 || strings.ContainsAny(res.stdout, "\x1b\u202e") || !strings.Contains(res.stdout, "r9") {
		t.Errorf("stdout is not one filtered line: %q", res.stdout)
	}
}

// invite runs on this machine unless --machine names another: the configured
// cockpit.machine_id fills it, and with none the command says to give --machine.
func TestRoomOwnerInviteDefaultsTheMachine(t *testing.T) {
	fx := newReadFx(t)
	stub := &ownerStub{caps: allOwnerCaps}
	base := withAdmin(fx.withCockpit(stub.handler))
	env := func(k string) (string, bool) {
		if k == "OPSKIT_COCKPIT_MACHINE_ID" {
			return "ws-example-01", true
		}
		return base(k)
	}
	res := fx.owner(env, personGate("yes\n"), "invite", "--room", "r1", "--seat", "alpha", "--brief", "write the tests", "--repo", "ops-kit")
	if res.code != 0 || len(stub.bodies) != 1 {
		t.Fatalf("exit %d, stderr %q", res.code, res.err)
	}
	got := stub.bodies[0].Invites
	if len(got) != 1 || got[0] != (cockpitapi.InviteSpec{Seat: "alpha", Brief: "write the tests", MachineID: "ws-example-01", Repo: "ops-kit"}) {
		t.Errorf("invite sent %+v", got)
	}
	if !strings.Contains(res.err, "on machine ws-example-01, repo ops-kit") {
		t.Errorf("the plan does not name the machine: %q", res.err)
	}

	fx = newReadFx(t)
	stub = &ownerStub{caps: allOwnerCaps}
	res = fx.owner(withAdmin(fx.withCockpit(stub.handler)), personGate("yes\n"), "invite", "--room", "r1", "--seat", "alpha")
	if res.code != 2 || !strings.Contains(res.err, "--machine is required") || len(stub.sent()) != 0 {
		t.Errorf("no machine id: exit %d, stderr %q, sent %v", res.code, res.err, stub.sent())
	}
}

// discuss sends minutes 0 to end a discussion, and set-alias sends the alias,
// or none to clear it; both as one owner action after a typed yes.
func TestRoomOwnerDiscussAndSetAliasBodies(t *testing.T) {
	for _, c := range []struct {
		args []string
		body string
	}{
		{[]string{"discuss", "--room", "r1", "--minutes", "0"}, `{"minutes":0,"room":"r1"}`},
		{[]string{"set-alias", "--seat", "alpha", "--alias", "reviewer"}, `{"alias":"reviewer","seat":"alpha"}`},
		{[]string{"set-alias", "--seat", "alpha"}, `{"seat":"alpha"}`},
	} {
		fx := newReadFx(t)
		stub := &ownerStub{caps: allOwnerCaps}
		res := fx.owner(withAdmin(fx.withCockpit(stub.handler)), personGate("yes\n"), c.args...)
		var got string
		if len(stub.bodies) == 1 {
			raw, _ := json.Marshal(stub.bodies[0])
			got = string(raw)
		}
		if res.code != 0 || got != c.body {
			t.Errorf("%v: exit %d, sent %d bodies (%s), want %s\n%s", c.args, res.code, len(stub.bodies), got, c.body, res.err)
		}
	}
	fx := newReadFx(t)
	res := fx.owner(noEnv, humanGate{}, "discuss", "--room", "r1", "--minutes", "30")
	if res.code != 2 || !strings.Contains(res.err, "only in the Cockpit's browser page") {
		t.Errorf("discuss --minutes 30: exit %d, stderr %q; want a usage error that sends the owner to the browser", res.code, res.err)
	}
}
