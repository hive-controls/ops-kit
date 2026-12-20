package cockpit_test

// Cockpit conformance suite (ADR-0007 Decision 3.3).
//
// The suite drives the real client of this package (the code the daemon, the
// CLI and the MCP tools call) against a Cockpit server whose address is given
// by the environment, and checks what the server does against the wire
// contract (package cockpitapi) and the decisions of ADR-0007. Every expected
// value comes from cockpitapi or the ADR, never from what a server happens to
// return. Where the contract has behaviour that no client method reaches (the
// short form of GET RouteMeta, a body over MaxRequestBytes, the status code of
// a lost claim, the sign-in route) a raw request is built from the cockpitapi
// route constants and types; no route string and no limit is written here as a
// literal.
//
// It is skipped, with one line saying why, unless OPSKIT_CONFORMANCE_URL is
// set, so `make check` never touches a server. Its authoritative run is the
// pull-request CI of the Cockpit server repository, which starts a freshly
// built server on loopback and runs this package's tests at the kit commit
// that repository pins.
//
// # Environment
//
// Every variable is read once, by loadSuite, and this is the only list.
//
//	OPSKIT_CONFORMANCE_URL             The server's base URL, for example
//	                                   http://127.0.0.1:8740. Unset: the suite is
//	                                   skipped. Set: it MUST be loopback (the
//	                                   suite creates bus messages, memory entries
//	                                   and node records) or the run fails. Both
//	                                   the read and the write base URL of the
//	                                   client are this one URL.
//	OPSKIT_CONFORMANCE_READ_TOKEN      A read-tier bearer token. Required.
//	OPSKIT_CONFORMANCE_MACHINE_TOKEN   A machine-tier bearer token bound to
//	                                   OPSKIT_CONFORMANCE_MACHINE_ID. Required.
//	OPSKIT_CONFORMANCE_MACHINE_ID      The machine id that token is bound to
//	                                   (cockpit.ValidMachineID). Required. No daemon
//	                                   may use this machine id while the suite runs:
//	                                   the rooms cases claim relay turns as this
//	                                   machine and change its epoch, which takes and
//	                                   fails a daemon's turns. The suite closes the
//	                                   rooms it made and deletes its seats when it
//	                                   ends, a failed run included (it needs
//	                                   rooms.owner to do so).
//	OPSKIT_CONFORMANCE_ADMIN_TOKEN     An admin-tier bearer token. Required (the
//	                                   tier-hierarchy and admin-write cases).
//	OPSKIT_CONFORMANCE_LOGIN_SECRET    The server's human sign-in secret. Optional:
//	                                   with it the sign-in cases are exact; without
//	                                   it they accept the 501 of a server that has
//	                                   none and skip the successful sign-in. A run
//	                                   with it needs a server that has had no
//	                                   sign-in in the last minute: the route is
//	                                   rate limited, and a rate-limited sign-in
//	                                   FAILS the run (the cases that need a session
//	                                   did not run). Use a fresh server per run, or
//	                                   wait a minute.
//	OPSKIT_CONFORMANCE_PUBLIC_ORIGIN   The origin the server treats as its own (scheme://host[:port]),
//	                                   which a cookie-authenticated request must carry as Origin
//	                                   (ADR-0007 Decision 7.3). Optional: it defaults to the origin of
//	                                   OPSKIT_CONFORMANCE_URL, which is the server's default on a
//	                                   loopback bind with no proxy. A server started on port 0
//	                                   reports ":0" as its public origin, so the runner must give
//	                                   it a fixed port (or its public-origin setting).
//	OPSKIT_CONFORMANCE_REQUIRE         Comma-separated capability strings this run
//	                                   requires the server to advertise. Unset: the
//	                                   delivery-step-3 set (bus, memory,
//	                                   memory.search.fts, stream.typed, fleet.nodes).
//	                                   Set but empty is an error. A required
//	                                   capability the server does not advertise, or
//	                                   one this suite has no cases for, fails the
//	                                   run. A capability the server advertises
//	                                   without the run requiring it is still tested;
//	                                   one it advertises that the suite has no cases
//	                                   for also fails the run (it would otherwise be
//	                                   green and untested). "rooms" and "rooms.owner"
//	                                   have families (conformance_rooms_test.go); the
//	                                   room cases arrange their rooms with the owner
//	                                   actions, so against a server that advertises
//	                                   rooms alone they are skipped as "needs
//	                                   rooms.owner" and only the seat cases run.
//	                                   "rooms.invites" (contract 1.7) has the
//	                                   rooms-invites family
//	                                   (conformance_rooms_invites_test.go); a 1.6
//	                                   server skips it as "needs rooms.invites".
//	                                   "rooms.discussion", "rooms.alias" and
//	                                   "rooms.all" (contract 1.8) have the
//	                                   rooms-discussion, rooms-alias and rooms-all
//	                                   families (conformance_rooms18_test.go); a
//	                                   1.7 server skips each as "needs <capability>".
//	                                   A server with rooms.discussion needs the
//	                                   login secret: only a person starts one.
//	                                   "approvals" (contract 1.9) has the approvals
//	                                   family (conformance_approvals_test.go); a 1.8
//	                                   server skips it as "needs approvals". A
//	                                   server with approvals needs the login secret
//	                                   (only a person approves, denies or completes
//	                                   an enrolment), and takes three runs an hour:
//	                                   each run makes three uploads as the conformance
//	                                   machine, which a server limits to ten an hour.
//
// Run it locally against a server built from the sibling repository:
//
//	ops-cockpit token issue --machine-id conf-1 --data-dir D     (prints the machine token)
//	OPS_COCKPIT_READ_TOKEN=... OPS_COCKPIT_ADMIN_TOKEN=... OPS_COCKPIT_LOGIN_SECRET=... \
//	    ops-cockpit serve --data-dir D --listen 127.0.0.1:8740
//	OPSKIT_CONFORMANCE_URL=http://127.0.0.1:8740 OPSKIT_CONFORMANCE_READ_TOKEN=... \
//	    OPSKIT_CONFORMANCE_MACHINE_TOKEN=... OPSKIT_CONFORMANCE_MACHINE_ID=conf-1 \
//	    OPSKIT_CONFORMANCE_ADMIN_TOKEN=... OPSKIT_CONFORMANCE_LOGIN_SECRET=... \
//	    go test -count=1 -run TestCockpitConformance ./internal/cockpit
//
// # Independence
//
// Each case creates its own ids, projects and search terms from a per-run id,
// asserts only about them, and tolerates a server that already holds data from
// an earlier case or an earlier run. The nodes family shares the one machine id
// of the machine token, so each of its cases pushes its own complete state
// before it asserts. Nothing sleeps for synchronisation: a case that waits for
// an event polls with a deadline.
//
// # Coverage: route -> client method -> cases
//
// A recording transport sees every request the suite sends, and the final
// "route-coverage" subtest fails when a route the server's advertised
// capabilities imply was never exercised, so this table is checked, not just
// written. (family/case; the family name is the name of its first-level subtest.)
//
//	GET    RouteMeta               GetMeta, FetchHandshake    meta/*, session/signed-in-meta-full-form
//	POST   RouteSession            (none: browser sign-in)    session/*
//	DELETE RouteSession            (none)                     session/*
//	POST   RouteBusMessages        SendBusMessages            bus/*, tiers/*, identity/*, errors/*
//	GET    RouteBusMessages        ListBusMessages,           bus/send-list-get-roundtrip, bus/paging-*,
//	                               ListBusMessagesPage,       bus/agent-and-status-filters,
//	                                                          bus/open-status-and-include-read,
//	                               GetBusMessage,             bus/read-receipts-*, tiers/*
//	                               ResolveBusMessageID
//	POST   RouteBusClaim           ClaimBusMessage            bus/claim-*, bus/release-*
//	POST   RouteBusComplete        CompleteBusMessage         bus/complete-*, bus/claim-complete-*
//	POST   RouteBusRelease         ReleaseBusMessage          bus/release-*
//	POST   RouteBusRead            MarkBusRead                bus/read-receipts-and-batching
//	POST   RouteMemory             PushMemory                 memory/*, tiers/*, identity/*
//	GET    RouteMemory/{id}        GetMemoryEntry             memory/push-and-read-entry, memory/truncated-*
//	GET    RouteMemorySearch       SearchFleetMemory          memory/search-*, memory/truncated-*
//	POST   RouteFleetNodes         PushNode                   nodes/*, identity/*
//	GET    RouteFleetNodes         ListNodes                  nodes/push-then-visible, nodes/second-push-replaces
//	GET    RouteFleetNodes/{id}    GetNode                    nodes/*
//	GET    RouteFleetEventsStream  StreamURL, NewStreamAuth,  stream/*
//	                               NewStreamRequest,
//	                               StreamHTTPClient,
//	                               ParseSSEStream (the one
//	                               request and the one parser
//	                               the daemon runs)
//	GET    RouteFleetIndex         GetFleetIndex              fleet-index/* (only when fleet.index is
//	                                                          advertised; a 404 is a recorded skip)
//	POST   RouteRoomsSeatsTake     TakeSeat                   rooms/seat-take-*, rooms/seat-routes-*, tiers/rooms-*
//	POST   RouteRoomsPost          PostRoom                   rooms/post-*, rooms/size-limits
//	POST   RouteRoomsRead          ReadRoom                   rooms/only-a-seats-own-read-*, rooms/a-seat-read-*, rooms/wait-*
//	POST   RouteRoomsBrief         BriefRoom                  rooms/size-limits
//	POST   RouteRoomsBusy          BusyRoom                   rooms/seat-routes-*
//	POST   RouteRoomsWait          WaitRoom                   rooms/wait-*, rooms/seat-routes-*
//	POST   RouteRoomsRelayClaim    RelayClaim                 rooms/relay-*
//	POST   RouteRoomsRelayDone     RelayDone                  rooms/relay-claim-and-done
//	GET    RouteRooms              ListRooms, ListClosedRooms rooms/*, rooms-owner/*
//	GET    RouteRooms/{id}         GetRoom                    rooms/detail-*, rooms/only-a-seats-own-read-*
//	GET    RouteRooms/{id}/messages GetRoomMessages           rooms/messages-pages, rooms/size-limits
//	POST   RouteRoomsRequest       RequestRoom                rooms/a-create-request-shows-what-it-proposes
//	GET    RouteRoomsRequests      ListRoomRequests           rooms/a-create-request-shows-what-it-proposes
//	POST   RouteRoomsOwner/{action} (raw: no client method)  rooms-owner/*, rooms-discussion/*, rooms-alias/*, rooms-all/*,
//	                               and the arrangement of every room case
//	POST   RouteRoomsAccept        (raw: no client method)    rooms-invites/*
//	POST   RouteRoomsSeatInvites   (raw: no client method)    rooms-invites/*
//	POST   RouteRoomsRelayStarted  (raw: no client method)    rooms-invites/a-daemon-start-*
//	POST   RouteRoomsRequestConfirm (raw: always 403 in 1.7)  rooms-invites/a-daemon-start-*
//	POST   RouteApprovals          (raw: no client method)    approvals/*
//	GET    RouteApprovals          (raw)                      approvals/every-route-*, approvals/the-list-*
//	GET    RouteApprovals/{id}     (raw)                      approvals/*
//	POST   RouteApprovals/{id}/approve, /deny (raw, person)   approvals/*
//	POST   RouteApprovals/{id}/status (raw)                   approvals/every-route-*, approvals/a-status-*
//	POST   RouteApprovalEnrolments (raw)                      approvals/every-route-*, approvals/an-enrolment-*
//	GET    RouteApprovalEnrolments/{id} (raw)                 approvals/every-route-*, approvals/an-enrolment-*
//	POST   RouteApprovalEnrolments/{id}/complete (raw, person) approvals/every-route-*, approvals/an-enrolment-*
//	rooms routes not exercised: RouteRoomsListed, RouteRoomsJoin, RouteRoomsLeave, RouteRoomsPass, RouteRoomsPin,
//	                               RouteRoomsReact
//	                               (see conformance_rooms_test.go for what the rooms families leave out)
//	RouteEvents                    the client never calls it; not part of the contract
//
// Every case starts through suite.sub and every skip goes through suite.skip: the run ends with one line listing each
// skipped case and why (-v shows it in a passing run), and a skip whose reason is
// not on permittedSkips fails the run.
//
// What is not covered, and why: a 429 or 503 with Retry-After cannot be
// provoked deterministically (a sign-in rate limit's threshold is not in the
// contract, and exhausting it would lock this address out of sign-in for the
// next run; a busy store or a search cap cannot be forced). The client's
// parsing of Retry-After is unit-tested in this package. Supersession
// (MemoryEntry.SupersededBy) cannot be provoked: a push cannot express it.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/formats"
)

const (
	confURL         = "OPSKIT_CONFORMANCE_URL"
	confReadToken   = "OPSKIT_CONFORMANCE_READ_TOKEN"
	confMachineTok  = "OPSKIT_CONFORMANCE_MACHINE_TOKEN"
	confMachineID   = "OPSKIT_CONFORMANCE_MACHINE_ID"
	confAdminToken  = "OPSKIT_CONFORMANCE_ADMIN_TOKEN"
	confLoginSecret = "OPSKIT_CONFORMANCE_LOGIN_SECRET"
	confRequire     = "OPSKIT_CONFORMANCE_REQUIRE"
	confOrigin      = "OPSKIT_CONFORMANCE_PUBLIC_ORIGIN"
)

// The environment names the client reads its configuration from (client.go).
// The suite builds each client through cockpit.ResolveConfig with these, so the
// real configuration path is part of what runs.
const (
	clientEnvAPIURL     = "OPSKIT_COCKPIT_API_URL"
	clientEnvIngestURL  = "OPSKIT_COCKPIT_INGEST_URL"
	clientEnvMachineID  = "OPSKIT_COCKPIT_MACHINE_ID"
	clientEnvLabel      = "OPSKIT_COCKPIT_LABEL"
	clientEnvReadToken  = "OPSKIT_COCKPIT_READ_TOKEN"
	clientEnvIngestTok  = "OPSKIT_COCKPIT_INGEST_TOKEN"
	clientEnvAdminToken = "OPSKIT_COCKPIT_ADMIN_TOKEN"
	clientEnvTestMode   = "OPSKIT_TEST_MODE"
)

// Bus lifecycle states and outcomes, as the contract names them (cockpitapi
// doc.go, "Bus status values": the lifecycle states of the local message store).
const (
	statusUnread     = "unread"
	statusInProgress = "in_progress"
	statusDone       = "done"
	statusFailed     = "failed"
)

// step3Capabilities is the default of OPSKIT_CONFORMANCE_REQUIRE: what a
// delivery-step-3 server advertises (ADR-0007 Decision 3.4).
var step3Capabilities = []string{
	cockpitapi.CapabilityBus,
	cockpitapi.CapabilityMemory,
	cockpitapi.CapabilityMemorySearchFTS,
	cockpitapi.CapabilityStreamTyped,
	cockpitapi.CapabilityFleetNodes,
}

// knownCapabilities is every capability string a run may name in REQUIRE.
var knownCapabilities = map[string]bool{
	cockpitapi.CapabilityBus:             true,
	cockpitapi.CapabilityMemory:          true,
	cockpitapi.CapabilityMemorySearchFTS: true,
	cockpitapi.CapabilityStreamTyped:     true,
	cockpitapi.CapabilityFleetNodes:      true,
	cockpitapi.CapabilityFleetIndex:      true,
	cockpitapi.CapabilityRooms:           true,
	cockpitapi.CapabilityRoomsOwner:      true,
	cockpitapi.CapabilityRoomsInvites:    true,
	cockpitapi.CapabilityRoomsDiscussion: true,
	cockpitapi.CapabilityRoomsAlias:      true,
	cockpitapi.CapabilityRoomsAll:        true,
	cockpitapi.CapabilityApprovals:       true,
}

// testedCapabilities is the capabilities this suite has cases for. A capability
// not in it fails the run when it is required, and when a server advertises it.
var testedCapabilities = map[string]bool{
	cockpitapi.CapabilityBus:             true,
	cockpitapi.CapabilityMemory:          true,
	cockpitapi.CapabilityMemorySearchFTS: true,
	cockpitapi.CapabilityStreamTyped:     true,
	cockpitapi.CapabilityFleetNodes:      true,
	cockpitapi.CapabilityFleetIndex:      true,
	cockpitapi.CapabilityRooms:           true,
	cockpitapi.CapabilityRoomsOwner:      true,
	cockpitapi.CapabilityRoomsInvites:    true,
	cockpitapi.CapabilityRoomsDiscussion: true,
	cockpitapi.CapabilityRoomsAlias:      true,
	cockpitapi.CapabilityRoomsAll:        true,
	cockpitapi.CapabilityApprovals:       true,
}

// parseRequire reads OPSKIT_CONFORMANCE_REQUIRE. set says whether the variable
// exists at all.
func parseRequire(raw string, set bool) ([]string, error) {
	if !set {
		return append([]string(nil), step3Capabilities...), nil
	}
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s is set but empty: list the required capabilities, or leave it unset for the step-3 set (%s)", confRequire, strings.Join(step3Capabilities, ","))
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			return nil, fmt.Errorf("%s has an empty entry: %q", confRequire, raw)
		}
		if !knownCapabilities[p] {
			return nil, fmt.Errorf("%s names %q, which is not a capability this suite knows", confRequire, p)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// evalCapabilities compares what the server advertises with what the run
// requires and with what the suite can test. Every returned line is a failure:
// a capability that silently stops being advertised, or one that is advertised
// and never tested, must not leave the run green.
func evalCapabilities(advertised, required []string) []string {
	var problems []string
	adv := map[string]int{}
	for _, a := range advertised {
		adv[a]++
	}
	for _, r := range required {
		if adv[r] == 0 {
			problems = append(problems, fmt.Sprintf("required capability %q is not advertised by the server", r))
		}
		if !testedCapabilities[r] {
			problems = append(problems, fmt.Sprintf("required capability %q has no conformance cases in this suite version", r))
		}
	}
	names := make([]string, 0, len(adv))
	for a := range adv {
		names = append(names, a)
	}
	sort.Strings(names)
	for _, a := range names {
		if adv[a] > 1 {
			problems = append(problems, fmt.Sprintf("capability %q is advertised %d times", a, adv[a]))
		}
		if strings.TrimSpace(a) == "" {
			problems = append(problems, "the server advertises an empty capability string")
			continue
		}
		if !testedCapabilities[a] {
			problems = append(problems, fmt.Sprintf("the server advertises %q, which this suite has no cases for (add them, or the capability is untested)", a))
		}
	}
	return problems
}

// requireLoopback is the suite's own guard: the client's test mode refuses a
// non-loopback URL, and the raw requests of the suite are held to the same rule.
func requireLoopback(raw string) error {
	if !cockpit.IsLoopbackURL(raw) {
		return fmt.Errorf("%s=%s is not a loopback http(s) URL: the suite creates bus messages, memory entries and node records and refuses to run against anything but a throwaway local server", confURL, redactedURL(raw))
	}
	return nil
}

// redactedURL is scheme://host of raw, for a message: userinfo, path and query
// (which can carry a credential) are never echoed.
func redactedURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "<not a URL>"
	}
	return u.Scheme + "://" + u.Hostname() + portSuffix(u)
}

// errWithoutURL is err's text without the URL a *url.Error carries: the base
// URL may hold userinfo or a query with a credential.
func errWithoutURL(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + ": " + ue.Err.Error()
	}
	return err.Error()
}

func portSuffix(u *url.URL) string {
	if p := u.Port(); p != "" {
		return ":" + p
	}
	return ""
}

// suite is one run against one server.
type suite struct {
	url       string
	read      string
	machine   string
	machineID string
	admin     string
	login     string
	required  []string
	origin    string // the server's public origin, for Origin headers
	run       string // unique per run: every id, project and search term carries it

	rec  *recorder
	raw  *http.Client
	seq  atomic.Int64
	meta cockpitapi.Meta // the full form, read at start
	caps map[string]bool

	skipMu sync.Mutex
	skips  []skipRecord

	families []family

	// waitCap is the longest a held room wait may take; zero is the contract's
	// cockpitapi.RoomWaitMaxSeconds. Only the negative controls set it, so a
	// server that ignores the cap fails in under a second.
	waitCap   time.Duration
	waitSlack time.Duration

	// The rooms and seats the run made, which cleanupRooms closes and deletes.
	madeMu    sync.Mutex
	madeRooms []string
	madeSeats []string

	sessMu   sync.Mutex
	sessDone bool
	sess     sessionState
}

// testT is what a case body needs of *testing.T. A case written against it can
// be run by the negative controls (conformance_rooms_selftest_test.go) against a
// server that breaks one rule, and observed to fail, without failing the test
// that runs the control.
type testT interface {
	Helper()
	Name() string
	Cleanup(func())
	Error(args ...any)
	Errorf(format string, args ...any)
	Fatal(args ...any)
	Fatalf(format string, args ...any)
	Log(args ...any)
	Logf(format string, args ...any)
	Skip(args ...any)
}

// skipRecord is one skipped case and why.
type skipRecord struct{ name, reason string }

// The reasons of the cases that cannot be provoked deterministically, and the
// other skips a run may make. Every reason is a fixed string: a skip whose reason
// is not exactly one of them fails the run (permittedSkips), so a new way of not
// testing something has to be added here, in review.
const (
	skipRetryAfter            = "not covered: a 429 or 503 with Retry-After cannot be provoked deterministically (the sign-in rate limit's threshold is not in the contract and exhausting it locks this address out of sign-in for the next run; a busy store or a full search cap cannot be forced). The client's Retry-After parsing is unit-tested in this package."
	skipSignInRateLimit       = "not covered: the contract says a rate-limited sign-in answers 429 with Retry-After seconds but fixes no threshold, and provoking it locks this address out of sign-in for the next run"
	skipSupersession          = "not covered: MemoryEntry.SupersededBy (and FleetMemoryHit.SupersededBy) exists on the read type, but a push cannot express it (\"only a server sets that\"), so no push sequence is defined that makes a server set it"
	skipNoRegistrylessMachine = "not covered: an entry of a machine with no node registry record cannot be produced: a machine token writes only as its own machine, and a node push for it creates the record"
	skipNoLoginSecret         = confLoginSecret + " is not set"
	skipSubtestFilter         = "a subtest filter is in use: the route-coverage check needs the whole run"
	skipNoFleetIndex          = "the server answered 404 for the fleet index, which is legal before one is published, so there is nothing to check"
)

// needs is the reason of a case that needs a capability the server does not
// advertise.
func needs(capability string) string { return "needs " + capability }

// permittedSkips is every reason a case may be skipped for, matched exactly.
var permittedSkips = func() map[string]bool {
	m := map[string]bool{
		skipRetryAfter: true, skipSignInRateLimit: true, skipSupersession: true, skipNoRegistrylessMachine: true,
		skipNoLoginSecret: true, skipSubtestFilter: true, skipNoFleetIndex: true,
	}
	for c := range knownCapabilities {
		m[needs(c)] = true
	}
	return m
}()

func skipPermitted(reason string) bool { return permittedSkips[reason] }

// skip records the case and the reason, then skips.
func (s *suite) skip(t testT, reason string) {
	t.Helper()
	s.skipMu.Lock()
	s.skips = append(s.skips, skipRecord{name: t.Name(), reason: reason})
	s.skipMu.Unlock()
	t.Skip(reason) // skip-ok: the recorder itself
}

func (s *suite) skipRecorded(name string) bool {
	s.skipMu.Lock()
	defer s.skipMu.Unlock()
	for _, k := range s.skips {
		if k.name == name {
			return true
		}
	}
	return false
}

// unrecordedSkip says whether a case was skipped by something other than
// suite.skip (a bare t.Skip, tb.Skip or t.SkipNow, which the summary and the
// allowlist would never see).
func unrecordedSkip(skipped bool, name string, recorded func(string) bool) bool {
	return skipped && !recorded(name)
}

// sub runs a case. Every case goes through it, so each one registers the check
// that a skip was recorded.
func (s *suite) sub(t *testing.T, name string, fn func(t *testing.T)) bool {
	t.Helper()
	return t.Run(name, func(t *testing.T) { // skip-ok: the one place cases are started
		t.Cleanup(func() {
			if unrecordedSkip(t.Skipped(), t.Name(), s.skipRecorded) {
				t.Errorf("%s was skipped without going through suite.skip, so the summary and the allowlist never saw it", t.Name())
			}
		})
		fn(t)
	})
}

// skipSummary is the one line a CI log shows of what was not tested, and the
// reasons it does not allow. A summary line is kept short: the cases, each with
// the first words of its reason.
func skipSummary(skips []skipRecord) (line string, rejected []skipRecord) {
	if len(skips) == 0 {
		return "conformance: no case was skipped", nil
	}
	parts := make([]string, 0, len(skips))
	for _, k := range skips {
		short := k.reason
		if len(short) > 90 {
			short = short[:90] + "..."
		}
		parts = append(parts, k.name+" ("+short+")")
		if !skipPermitted(k.reason) {
			rejected = append(rejected, k)
		}
	}
	sort.Strings(parts)
	return fmt.Sprintf("conformance: %d case(s) skipped, not tested: %s", len(skips), strings.Join(parts, "; ")), rejected
}

// checkSkips runs last: it prints the skip summary and fails on a skip that is
// not permitted. Run with -v to see the line in a passing run.
func (s *suite) checkSkips(t *testing.T) {
	s.skipMu.Lock()
	skips := append([]skipRecord(nil), s.skips...)
	s.skipMu.Unlock()
	line, rejected := skipSummary(skips)
	t.Log(line)
	for _, k := range rejected {
		t.Errorf("%s was skipped for a reason that is not on the allowlist (permittedSkips): %q", k.name, k.reason)
	}
}

// family is one group of cases, with everything the rest of the suite needs to
// know about it: the capabilities that gate it, the routes those capabilities
// imply (the final route-coverage check), the typed wake events a server with
// them publishes (the stale-cursor answer), and the tier probes of its routes.
type family struct {
	name       string
	caps       []string                // advertised, or the family is skipped; nil: always runs
	routes     []string                // "METHOD route": exercised when the capabilities are advertised
	events     []string                // typed wake events published when the capabilities are advertised
	tierOps    func(s *suite) []tierOp // client calls for the tier matrix
	tierProbes []tierProbe             // raw requests for the error-body probes
	// machineWrites are the routes that store a machine_id from their body, for the
	// identity cases that must hold on every one of them.
	machineWrites func(s *suite) []machineWrite
	run           func(s *suite, t *testing.T)
}

// suiteFamilies is the order the cases run in.
func suiteFamilies() []family {
	return []family{
		{name: "meta", routes: []string{
			http.MethodGet + " " + cockpitapi.RouteMeta,
			http.MethodPost + " " + cockpitapi.RouteSession,
			http.MethodDelete + " " + cockpitapi.RouteSession,
		}, run: (*suite).metaFamily},
		{name: "tiers", run: (*suite).tiersFamily},
		{name: "identity", run: (*suite).identityFamily},
		{name: "errors", run: (*suite).errorsFamily},
		{name: "session", run: (*suite).sessionFamily},
		{name: "bus", caps: []string{cockpitapi.CapabilityBus},
			routes: []string{
				http.MethodPost + " " + cockpitapi.RouteBusMessages,
				http.MethodGet + " " + cockpitapi.RouteBusMessages,
				http.MethodPost + " " + cockpitapi.RouteBusClaim,
				http.MethodPost + " " + cockpitapi.RouteBusComplete,
				http.MethodPost + " " + cockpitapi.RouteBusRelease,
				http.MethodPost + " " + cockpitapi.RouteBusRead,
			},
			events:  []string{cockpitapi.StreamEventBus},
			tierOps: (*suite).busTierOps,
			tierProbes: []tierProbe{
				{http.MethodGet, cockpitapi.RouteBusMessages, nil, false},
				{http.MethodPost, cockpitapi.RouteBusMessages, []byte(`[]`), true},
				{http.MethodPost, cockpitapi.RouteBusClaim, []byte(`{}`), true},
			},
			machineWrites: func(s *suite) []machineWrite { return []machineWrite{s.busMachineWrite()} },
			run:           (*suite).busFamily},
		{name: "memory", caps: []string{cockpitapi.CapabilityMemory},
			routes: []string{
				http.MethodPost + " " + cockpitapi.RouteMemory,
				http.MethodGet + " " + cockpitapi.RouteMemory + "/{id}",
				http.MethodGet + " " + cockpitapi.RouteMemorySearch,
			},
			tierOps: (*suite).memoryTierOps,
			tierProbes: []tierProbe{
				{http.MethodGet, cockpitapi.RouteMemorySearch + "?" + cockpitapi.QuerySearch + "=x", nil, false},
				{http.MethodGet, cockpitapi.RouteMemory + "/conformance-probe", nil, false},
				{http.MethodPost, cockpitapi.RouteMemory, []byte(`[]`), true},
			},
			machineWrites: func(s *suite) []machineWrite { return []machineWrite{s.memoryMachineWrite()} },
			run:           (*suite).memoryFamily},
		{name: "nodes", caps: []string{cockpitapi.CapabilityFleetNodes},
			routes: []string{
				http.MethodPost + " " + cockpitapi.RouteFleetNodes,
				http.MethodGet + " " + cockpitapi.RouteFleetNodes,
				http.MethodGet + " " + cockpitapi.RouteFleetNodes + "/{machine_id}",
			},
			events:  []string{cockpitapi.StreamEventFleetNodes},
			tierOps: (*suite).nodeTierOps,
			tierProbes: []tierProbe{
				{http.MethodGet, cockpitapi.RouteFleetNodes, nil, false},
				{http.MethodPost, cockpitapi.RouteFleetNodes, []byte(`{}`), true},
			},
			machineWrites: func(s *suite) []machineWrite { return []machineWrite{s.nodeMachineWrite()} },
			run:           (*suite).nodesFamily},
		{name: "stream", caps: []string{cockpitapi.CapabilityStreamTyped},
			routes: []string{http.MethodGet + " " + cockpitapi.RouteFleetEventsStream},
			run:    (*suite).streamFamily},
		{name: "fleet-index", caps: []string{cockpitapi.CapabilityFleetIndex}, routes: nil, run: (*suite).fleetIndexFamily},
		{name: "rooms", caps: []string{cockpitapi.CapabilityRooms},
			routes: []string{
				http.MethodPost + " " + cockpitapi.RouteRoomsSeatsTake,
				http.MethodPost + " " + cockpitapi.RouteRoomsPost,
				http.MethodPost + " " + cockpitapi.RouteRoomsRead,
				http.MethodPost + " " + cockpitapi.RouteRoomsBrief,
				http.MethodPost + " " + cockpitapi.RouteRoomsBusy,
				http.MethodPost + " " + cockpitapi.RouteRoomsWait,
				http.MethodPost + " " + cockpitapi.RouteRoomsRelayClaim,
				http.MethodPost + " " + cockpitapi.RouteRoomsRelayDone,
				http.MethodGet + " " + cockpitapi.RouteRooms,
				http.MethodPost + " " + cockpitapi.RouteRoomsRequest,
				http.MethodGet + " " + cockpitapi.RouteRoomsRequests,
			},
			events:  []string{cockpitapi.StreamEventRooms, cockpitapi.StreamEventRelay},
			tierOps: (*suite).roomsTierOps,
			// The probes reach every route of the family that only a case needing a room
			// would otherwise call, with no credential, an unknown one and the read tier, so
			// the route-coverage check holds on a server that advertises rooms and not
			// rooms.owner (the cases that need a room are skipped).
			tierProbes: roomTierProbes(),
			run:        (*suite).roomsFamily},
		{name: "rooms-owner", caps: []string{cockpitapi.CapabilityRoomsOwner},
			routes: []string{http.MethodPost + " " + cockpitapi.RouteRoomsOwner + "/{action}"},
			run:    (*suite).roomsOwnerFamily},
		{name: "rooms-invites", caps: []string{cockpitapi.CapabilityRoomsInvites},
			routes: []string{
				http.MethodPost + " " + cockpitapi.RouteRoomsAccept,
				http.MethodPost + " " + cockpitapi.RouteRoomsSeatInvites,
				http.MethodPost + " " + cockpitapi.RouteRoomsRelayStarted,
			},
			tierProbes: invitesTierProbes(),
			run:        (*suite).roomsInvitesFamily},
		{name: "rooms-discussion", caps: []string{cockpitapi.CapabilityRoomsDiscussion},
			tierProbes: ownerActionTierProbes(cockpitapi.RoomOwnerDiscuss), run: (*suite).roomsDiscussionFamily},
		{name: "rooms-alias", caps: []string{cockpitapi.CapabilityRoomsAlias},
			tierProbes: ownerActionTierProbes(cockpitapi.RoomOwnerSetAlias), run: (*suite).roomsAliasFamily},
		{name: "rooms-all", caps: []string{cockpitapi.CapabilityRoomsAll}, run: (*suite).roomsAllFamily},
		{name: "approvals", caps: []string{cockpitapi.CapabilityApprovals},
			routes:     approvalsRoutes(),
			events:     []string{cockpitapi.StreamEventApprovals},
			tierProbes: approvalsTierProbes(),
			run:        (*suite).approvalsFamily},
		{name: "session-end", run: (*suite).sessionEndFamily},
	}
}

func TestCockpitConformance(t *testing.T) {
	s := loadSuite(t)
	s.runFamilies(t, suiteFamilies())
}

// runFamilies runs the families in order, then the route-coverage check and the
// skip summary.
func (s *suite) runFamilies(t *testing.T, families []family) {
	s.families = families
	t.Cleanup(s.cleanupRooms) // after the last subtest, a failed or a panicking one included
	for _, f := range s.families {
		s.sub(t, f.name, func(t *testing.T) {
			if missing := s.missing(f.caps); len(missing) > 0 {
				// A required capability that is missing fails meta/capabilities.
				s.skip(t, needs(missing[0]))
			}
			f.run(s, t)
		})
	}
	s.sub(t, "route-coverage", s.coverage)
	s.sub(t, "skips", s.checkSkips)
}

func loadSuite(t *testing.T) *suite {
	t.Helper()
	base, ok := os.LookupEnv(confURL)
	if !ok || strings.TrimSpace(base) == "" {
		t.Skipf("%s is not set: the Cockpit conformance suite needs a server on loopback", confURL) // skip-ok: no suite exists yet
	}
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if err := requireLoopback(base); err != nil {
		t.Fatal(err)
	}
	need := func(name string) string {
		v := strings.TrimSpace(os.Getenv(name))
		if v == "" {
			t.Fatalf("%s is required when %s is set", name, confURL)
		}
		return v
	}
	s := &suite{
		url:       base,
		read:      need(confReadToken),
		machine:   need(confMachineTok),
		machineID: need(confMachineID),
		admin:     need(confAdminToken),
		login:     strings.TrimSpace(os.Getenv(confLoginSecret)),
		rec:       &recorder{},
		caps:      map[string]bool{},
	}
	s.origin = strings.TrimRight(strings.TrimSpace(os.Getenv(confOrigin)), "/")
	if s.origin == "" {
		u, err := url.Parse(base)
		if err != nil {
			t.Fatalf("%s: %s", confURL, errWithoutURL(err))
		}
		s.origin = u.Scheme + "://" + u.Host
	}
	if err := cockpit.ValidMachineID(s.machineID); err != nil {
		t.Fatalf("%s: %v", confMachineID, err)
	}
	rawReq, set := os.LookupEnv(confRequire)
	required, err := parseRequire(rawReq, set)
	if err != nil {
		t.Fatal(err)
	}
	s.required = required
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		t.Fatal(err)
	}
	s.run = hex.EncodeToString(buf[:])
	s.raw = &http.Client{
		Transport:     s.rec.transport("raw"),
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	// The capability list the whole run gates on is read the way the daemon reads
	// it: through the client, on the read tier.
	meta, err := s.client(clientSpec{tag: "boot", read: s.read}).GetMeta(s.ctx(t))
	if err != nil {
		t.Fatalf("GET %s on %s failed: %s", cockpitapi.RouteMeta, redactedURL(base), errWithoutURL(err))
	}
	s.meta = meta
	for _, c := range meta.Capabilities {
		s.caps[c] = true
	}
	return s
}

func (s *suite) missing(caps []string) []string {
	var out []string
	for _, c := range caps {
		if !s.caps[c] {
			out = append(out, c)
		}
	}
	return out
}

func (s *suite) has(capability string) bool { return s.caps[capability] }

// uniq returns an id unique to this run and call, safe as a bus message id,
// project name, memory id or search term (letters, digits and dashes).
func (s *suite) uniq(prefix string) string {
	return fmt.Sprintf("conf-%s-%s-%d", s.run, prefix, s.seq.Add(1))
}

// term returns a single-token search term unique to this run and call.
func (s *suite) term(prefix string) string {
	return fmt.Sprintf("cfq%s%s%d", s.run, prefix, s.seq.Add(1))
}

func (s *suite) ctx(t testT) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// clientSpec says which credentials a client holds. read fills the client's
// read slot (read_token_ref), ingest its machine slot (ingest_token_ref).
type clientSpec struct {
	tag       string
	read      string
	ingest    string
	admin     string
	machineID string
	label     string
	// wrap, when set, wraps the recording transport (a case that needs the network
	// to misbehave).
	wrap func(http.RoundTripper) http.RoundTripper
}

func (s *suite) client(spec clientSpec) *cockpit.Client {
	env := map[string]string{
		clientEnvAPIURL:    s.url,
		clientEnvIngestURL: s.url,
		clientEnvTestMode:  "1",
	}
	set := func(k, v string) {
		if v != "" {
			env[k] = v
		}
	}
	set(clientEnvReadToken, spec.read)
	set(clientEnvIngestTok, spec.ingest)
	set(clientEnvAdminToken, spec.admin)
	set(clientEnvMachineID, spec.machineID)
	set(clientEnvLabel, spec.label)
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	cfg := cockpit.ResolveConfig(formats.ProfileConfig{}, lookup)
	if !cfg.TestMode {
		panic("conformance: the client must run in test mode (the loopback guard)")
	}
	tag := spec.tag
	if tag == "" {
		tag = "client"
	}
	var rt http.RoundTripper = s.rec.transport(tag)
	if spec.wrap != nil {
		rt = spec.wrap(rt)
	}
	cfg.HTTPClient = &http.Client{Transport: rt, Timeout: 30 * time.Second}
	return cockpit.NewClient(cfg)
}

// machineClient is a client as the daemon has it: read and machine credentials,
// the machine id its token is bound to.
func (s *suite) machineClient() *cockpit.Client {
	return s.client(clientSpec{tag: "machine", read: s.read, ingest: s.machine, machineID: s.machineID})
}

// readClient holds only the read credential.
func (s *suite) readClient() *cockpit.Client {
	return s.client(clientSpec{tag: "read", read: s.read})
}

// recorder is the one HTTP transport of the suite. It remembers every request
// (for the route-coverage check and for counting requests a client made).
type recorder struct {
	mu   sync.Mutex
	seen []seenReq
}

type seenReq struct {
	tag    string
	method string
	route  string
	bytes  int64
	status int
}

func (r *recorder) transport(tag string) http.RoundTripper {
	base := http.DefaultTransport.(*http.Transport).Clone()
	return &recTransport{r: r, tag: tag, base: base}
}

type recTransport struct {
	r    *recorder
	tag  string
	base http.RoundTripper
}

func (rt *recTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := rt.base.RoundTrip(req)
	status := 0
	if err == nil {
		status = resp.StatusCode
	}
	rt.r.mu.Lock()
	rt.r.seen = append(rt.r.seen, seenReq{tag: rt.tag, method: req.Method, route: normalizeRoute(req.URL.Path), bytes: req.ContentLength, status: status})
	rt.r.mu.Unlock()
	return resp, err
}

// roomStaticSegments are the first path segments under RouteRooms that are routes
// of their own, never room ids (the reserved ids of RouteRooms).
var roomStaticSegments = map[string]bool{
	"listed": true, "requests": true, "seats": true, "relay": true, "owner": true, "read": true, "post": true,
	"brief": true, "join": true, "leave": true, "pass": true, "busy": true, "pin": true, "request": true,
	"react": true, "wait": true,
}

// normalizeRoute maps a request path to the route constant it belongs to.
func normalizeRoute(path string) string {
	switch {
	case path == cockpitapi.RouteMemorySearch:
		return path
	case strings.HasPrefix(path, cockpitapi.RouteMemory+"/"):
		return cockpitapi.RouteMemory + "/{id}"
	case strings.HasPrefix(path, cockpitapi.RouteFleetNodes+"/"):
		return cockpitapi.RouteFleetNodes + "/{machine_id}"
	case strings.HasPrefix(path, cockpitapi.RouteApprovals+"/"):
		return normalizeIDRoute(cockpitapi.RouteApprovals, path)
	case strings.HasPrefix(path, cockpitapi.RouteApprovalEnrolments+"/"):
		return normalizeIDRoute(cockpitapi.RouteApprovalEnrolments, path)
	case strings.HasPrefix(path, cockpitapi.RouteRoomsOwner+"/"):
		return cockpitapi.RouteRoomsOwner + "/{action}"
	case strings.HasPrefix(path, cockpitapi.RouteRooms+"/"):
		rest := strings.TrimPrefix(path, cockpitapi.RouteRooms+"/")
		first, tail, _ := strings.Cut(rest, "/")
		if roomStaticSegments[first] {
			return path
		}
		if tail == "" {
			return cockpitapi.RouteRooms + "/{id}"
		}
		if "/"+tail == cockpitapi.RoomsMessagesSuffix {
			return cockpitapi.RouteRooms + "/{id}" + cockpitapi.RoomsMessagesSuffix
		}
	}
	return path
}

// normalizeIDRoute maps base + "/<id>" and base + "/<id>/<action>" to
// base + "/{id}" and base + "/{id}/<action>".
func normalizeIDRoute(base, path string) string {
	rest := strings.TrimPrefix(path, base+"/")
	_, action, found := strings.Cut(rest, "/")
	if !found {
		return base + "/{id}"
	}
	return base + "/{id}/" + action
}

// mark returns how many requests have been recorded; since returns those
// recorded after a mark with the tag.
func (r *recorder) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.seen)
}

func (r *recorder) since(mark int, tag, method, route string) []seenReq {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []seenReq
	for _, q := range r.seen[mark:] {
		if q.tag == tag && q.method == method && q.route == route {
			out = append(out, q)
		}
	}
	return out
}

// expectedRoutes lists the routes (method and normalized path) the server's
// capabilities imply, which the run must have exercised.
func (s *suite) expectedRoutes() []string {
	var r []string
	for _, f := range s.families {
		if len(s.missing(f.caps)) == 0 {
			r = append(r, f.routes...)
		}
	}
	return r
}

func (s *suite) coverage(t *testing.T) {
	if f := flag.Lookup("test.run"); f != nil && strings.Contains(f.Value.String(), "/") {
		s.skip(t, skipSubtestFilter)
	}
	s.rec.mu.Lock()
	seen := map[string]bool{}
	for _, q := range s.rec.seen {
		if exercises(q.status) {
			seen[q.method+" "+q.route] = true
		}
	}
	s.rec.mu.Unlock()
	for _, want := range s.expectedRoutes() {
		if !seen[want] {
			t.Errorf("no case exercised %s although the server advertises the capability that serves it (or a case that does was skipped)", want)
		}
	}
}

// exercises says whether an answer shows a route was reached and served: a 429 or
// 503 is a server saying "not now", and no answer at all shows nothing.
func exercises(status int) bool {
	return status != 0 && status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable
}

// rawResp is the answer to a raw request.
type rawResp struct {
	Status int
	Header http.Header
	Body   []byte
}

// doRaw sends one request that no client method can: token "" sends no
// Authorization header, and hdr adds headers. body nil sends none.
func (s *suite) doRaw(t testT, token, method, route string, body []byte, hdr map[string]string) rawResp {
	t.Helper()
	target := s.url + route
	if err := requireLoopback(target); err != nil {
		t.Fatal(err)
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(s.ctx(t), method, target, rd)
	if err != nil {
		t.Fatal(errWithoutURL(err))
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := s.raw.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %s", method, route, errWithoutURL(err))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		t.Fatalf("%s %s: read body: %v", method, route, err)
	}
	return rawResp{Status: resp.StatusCode, Header: resp.Header, Body: raw}
}

func mustJSON(t testT, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// errorBody checks a refused raw answer against the contract's error shape
// (cockpitapi.ErrorBody: a refusal from a contract-versioned server is
// application/json, a JSON object with a non-empty "error"; "hint" is optional;
// unknown keys are ignored) and that the bearer is never echoed. It returns the
// body. secrets are values that must not appear in it.
func (s *suite) errorBody(t testT, r rawResp, secrets ...string) cockpitapi.ErrorBody {
	t.Helper()
	problems, eb := errorBodyProblems(r.Status, r.Header.Get("Content-Type"), r.Body, secrets...)
	for _, p := range problems {
		t.Error(p)
	}
	return eb
}

// errorBodyProblems is the rule of errorBody as a function of the answer.
func errorBodyProblems(status int, contentType string, body []byte, secrets ...string) ([]string, cockpitapi.ErrorBody) {
	var problems []string
	if status >= 200 && status < 300 {
		return []string{fmt.Sprintf("status %d: wanted a refusal", status)}, cockpitapi.ErrorBody{}
	}
	if !strings.HasPrefix(strings.ToLower(contentType), "application/json") {
		problems = append(problems, fmt.Sprintf("status %d: Content-Type %q, want application/json (body %q)", status, contentType, clip(body)))
	}
	var eb cockpitapi.ErrorBody
	if err := json.Unmarshal(body, &eb); err != nil {
		problems = append(problems, fmt.Sprintf("status %d: body is not a JSON object: %v (body %q)", status, err, clip(body)))
	} else if strings.TrimSpace(eb.Error) == "" {
		problems = append(problems, fmt.Sprintf("status %d: error body has no \"error\" text (body %q)", status, clip(body)))
	}
	for _, sec := range secrets {
		if sec != "" && bytes.Contains(body, []byte(sec)) {
			problems = append(problems, fmt.Sprintf("status %d: the error body echoes a credential", status))
		}
	}
	return problems, eb
}

func clip(b []byte) string {
	if len(b) > 200 {
		return string(b[:200]) + "..."
	}
	return string(b)
}

// apiErr requires err to be a Cockpit refusal with status and returns it.
func refusedWith(t testT, err error, status int) *cockpit.APIError {
	t.Helper()
	var ae *cockpit.APIError
	if !errors.As(err, &ae) {
		t.Fatalf("want a *cockpit.APIError with status %d, got %v", status, err)
	}
	if status != 0 && ae.StatusCode != status {
		t.Fatalf("status = %d (%s), want %d", ae.StatusCode, ae.ErrMsg, status)
	}
	if strings.TrimSpace(ae.ErrMsg) == "" {
		t.Errorf("status %d: the client read no error text from the body", ae.StatusCode)
	}
	return ae
}

// classified asserts how the client reads a refusal: the disposition of the
// status (Classify), and what a row queue does with it (ClassifyRow).
func classified(t testT, err error, disp cockpit.Disposition, verdict cockpit.Verdict) {
	t.Helper()
	gotDisp, status := cockpit.DispositionOf(err)
	if gotDisp != disp {
		t.Errorf("DispositionOf(status %d) = %q, want %q", status, gotDisp, disp)
	}
	if got := cockpit.ClassifyRow(err); got.Verdict != verdict {
		t.Errorf("ClassifyRow(status %d).Verdict = %d, want %d", status, got.Verdict, verdict)
	}
}

// dispositionOnly asserts only the disposition, for a refusal whose exact
// status the contract leaves open.
func dispositionOnly(t testT, err error, disp cockpit.Disposition) {
	t.Helper()
	if got, status := cockpit.DispositionOf(err); got != disp {
		t.Errorf("DispositionOf(status %d) = %q, want %q", status, got, disp)
	}
}

// sameInstant reports whether two RFC 3339 timestamps are the same instant.
func sameInstant(a, b string) bool {
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	return errA == nil && errB == nil && ta.Equal(tb)
}

func nowUTC() string { return time.Now().UTC().Format(time.RFC3339) }

func mustUnmarshal(t testT, raw []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode %q: %v", clip(raw), err)
	}
}
