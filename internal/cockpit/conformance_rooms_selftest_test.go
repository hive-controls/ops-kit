package cockpit_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// These are the negative controls of the rooms families: every case is run
// against the in-memory server of conformance_roomsfake_selftest_test.go with no
// rule broken (it must pass) and with each of the rules it asserts broken, one at
// a time (it must fail). A case that cannot fail proves nothing about a server.

// stopCase unwinds a case body after Fatal or Skip, as testing.T does.
type stopCase struct{}

// recT is a testT that records instead of failing the test that runs it.
type recT struct {
	name     string
	mu       sync.Mutex
	errs     []string
	skipped  bool
	cleanups []func()
}

func (r *recT) Helper()      {}
func (r *recT) Name() string { return r.name }
func (r *recT) Cleanup(f func()) {
	r.mu.Lock()
	r.cleanups = append(r.cleanups, f)
	r.mu.Unlock()
}
func (r *recT) Error(a ...any)            { r.fail(fmt.Sprint(a...)) }
func (r *recT) Errorf(f string, a ...any) { r.fail(fmt.Sprintf(f, a...)) }
func (r *recT) Log(...any)                {}
func (r *recT) Logf(string, ...any)       {}
func (r *recT) Fatal(a ...any)            { r.fail(fmt.Sprint(a...)); panic(stopCase{}) }
func (r *recT) Fatalf(f string, a ...any) { r.fail(fmt.Sprintf(f, a...)); panic(stopCase{}) }
func (r *recT) Skip(...any)               { r.skipped = true; panic(stopCase{}) }
func (r *recT) fail(msg string) {
	r.mu.Lock()
	r.errs = append(r.errs, msg)
	r.mu.Unlock()
}
func (r *recT) failed() bool { return len(r.errs) > 0 }

// runRecorded runs one case body to the end or to its first Fatal or Skip.
func runRecorded(s *suite, c roomCase) *recT {
	rt := &recT{name: c.name}
	func() {
		defer func() {
			if x := recover(); x != nil {
				if _, ok := x.(stopCase); !ok {
					panic(x)
				}
			}
			for i := len(rt.cleanups) - 1; i >= 0; i-- {
				rt.cleanups[i]()
			}
		}()
		c.run(s, rt)
	}()
	return rt
}

// fakeSuite is a suite wired to a fake server, as loadSuite wires one to a real
// server, with the capabilities the fake serves.
func fakeSuite(t *testing.T, f *roomsFake, caps ...string) *suite {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.origin = srv.URL
	s := &suite{
		url: srv.URL, read: fkRead, machine: fkMachine, machineID: fkMachineID, admin: fkAdmin, login: fkLogin,
		origin: srv.URL, run: "selftest", rec: &recorder{}, caps: map[string]bool{},
		waitCap: f.waitCap, waitSlack: 300 * time.Millisecond,
	}
	for _, c := range caps {
		s.caps[c] = true
	}
	s.raw = &http.Client{Transport: s.rec.transport("raw"), Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s
}

func allRoomCases(s *suite) []roomCase {
	return append(append(append(s.roomCases(), s.roomsOwnerCases()...), s.roomsInvitesCases()...), s.rooms18Cases()...)
}

// rooms17Caps is the rooms capabilities of contract 1.7.
var rooms17Caps = []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner, cockpitapi.CapabilityRoomsInvites}

// allRoomsCaps is what the fake serves in full: the capabilities of contract 1.8.
var allRoomsCaps = append(slices.Clone(rooms17Caps),
	cockpitapi.CapabilityRoomsDiscussion, cockpitapi.CapabilityRoomsAlias, cockpitapi.CapabilityRoomsAll)

func TestConformanceRoomsCasesPassAgainstACorrectServer(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: every rooms conformance case passes against a correct fake server")
	}
	f := newRoomsFake()
	s := fakeSuite(t, f, allRoomsCaps...)
	for _, c := range allRoomCases(s) {
		rt := runRecorded(s, c)
		if rt.failed() || rt.skipped {
			t.Errorf("%s: failed=%v skipped=%v against a server that keeps every rule: %s", c.name, rt.failed(), rt.skipped, strings.Join(rt.errs, " | "))
		}
	}
}

// brokenRules maps every rule a fake can break to the case that must then fail.
var brokenRules = []struct{ rule, caseName string }{
	{"take-no-resume", "seat-take-resumes-per-session"},
	{"take-steals-live-handle", "seat-take-resumes-per-session"},
	{"take-unbound-machine", "seat-take-resumes-per-session"},
	{"take-reserved-you", "reserved-handles-are-refused"},
	{"claim-skips-forced", "a-forced-turn-starts-with-nothing-unread"},
	{"read-skips-forced", "a-forced-turn-starts-with-nothing-unread"},
	{"claim-no-trigger", "a-forced-turn-starts-with-nothing-unread"},
	{"read-no-trigger", "a-forced-turn-starts-with-nothing-unread"},
	{"never-skips", "a-forced-turn-starts-with-nothing-unread"},
	{"add-member-repeat-ok", "owner-arranges-rooms-and-sends"},
	{"dismiss-repeat-409", "an-ask-to-the-owner-is-answered-by-a-mention-or-dismissed"},
	{"dismiss-turn-noop", "relay-claim-and-done"},
	{"take-reserved-alias", "reserved-handles-are-refused"},
	{"take-default-reserved", "reserved-handles-are-refused"},
	{"requests-hide-proposal", "a-create-request-shows-what-it-proposes"},
	{"owner-request-hides-proposal", "a-create-request-shows-what-it-proposes"},
	{"seat-unbound", "seat-routes-refuse-the-wrong-tier-and-machine"},
	{"post-dup-stores", "post-is-idempotent"},
	{"post-dup-other-content-ok", "post-is-idempotent"},
	{"peek-moves-cursor", "only-a-seats-own-read-moves-its-cursor"},
	{"read-never-moves-cursor", "only-a-seats-own-read-moves-its-cursor"},
	{"get-moves-cursor", "only-a-seats-own-read-moves-its-cursor"},
	{"read-no-cap", "a-seat-read-returns-the-newest-unread-and-counts-the-rest"},
	{"paging-descending", "messages-pages"},
	{"has-more-before-missing", "messages-pages"},
	{"since-has-more-before", "messages-pages"},
	{"limit-uncapped", "messages-pages"},
	{"both-cursors-ok", "messages-pages"},
	{"detail-no-budget", "detail-carries-seat-state-and-budget"},
	{"seat-working-for-queued", "relay-claim-and-done"},
	{"ask-answered-by-any-owner-message", "an-ask-to-the-owner-is-answered-by-a-mention-or-dismissed"},
	{"dismiss-noop", "an-ask-to-the-owner-is-answered-by-a-mention-or-dismissed"},
	{"send-no-id-ok", "owner-arranges-rooms-and-sends"},
	{"claim-twice", "relay-claim-and-done"},
	{"claim-poll-seats", "relay-claim-and-done"},
	{"done-stale-409", "relay-claim-and-done"},
	{"done-unknown-ok", "relay-claim-and-done"},
	{"done-no-machine-check", "relay-claim-and-done"},
	{"epoch-ignored", "relay-claim-epoch-and-skew"},
	{"skew-422-missing", "relay-claim-epoch-and-skew"},
	{"epoch-vs-clock", "relay-claim-epoch-and-skew"},
	{"wait-no-hold", "wait-is-held-and-capped"},
	{"wait-no-cap", "wait-is-held-and-capped"},
	{"wait-stale-after-read", "wait-is-held-and-capped"},
	{"no-size-limits", "size-limits"},
	{"truncates", "size-limits"},
	{"bytes-as-chars", "size-limits"},
	{"owner-accepts-machine", "owner-actions-are-admin-or-human-only"},
	{"create-dup-ok", "owner-arranges-rooms-and-sends"},
	{"unknown-action-ok", "owner-arranges-rooms-and-sends"},
	{"owner-send-dup-stores", "owner-arranges-rooms-and-sends"},
	{"pause-noop-409", "owner-pause-and-close"},
	{"post-closed-ok", "owner-pause-and-close"},
	{"human-no-origin-check", "owner-actions-with-a-human-session"},
	{"closed-room-owner-ok", "a-closed-room-refuses-owner-actions-but-close-and-dismiss"},
	{"closed-room-dismiss-409", "a-closed-room-refuses-owner-actions-but-close-and-dismiss"},
	{"end-keeps-running", "close-remove-and-leave-end-a-running-turn"},
	{"end-always-silent", "close-remove-and-leave-end-a-running-turn"},
	{"confirm-create-needs-every-seat", "confirming-a-create-skips-seats-deleted-since"},
	{"delete-seat-keeps-requests", "deleting-a-seat-denies-its-pending-requests"},
	{"approve-join-queues-nothing", "approving-a-request-wakes-the-seat-that-asked"},
	{"approve-create-queues-nothing", "approving-a-request-wakes-the-seat-that-asked"},
	{"approve-queues-mention", "approving-a-request-wakes-the-seat-that-asked"},
	{"deny-queues-turn", "approving-a-request-wakes-the-seat-that-asked"},

	// contract 1.7
	{"show-invite-new-code", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"invite-code-in-detail", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"take-invite-handle", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"accept-repeat-404", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"accept-reuses-code", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"accept-second-seat", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"accept-revoked", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"revoke-noop", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"accept-any-machine", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"invite-reserved-ok", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"approve-opens-no-invites", "one-approval-opens-exactly-the-invites-it-lists"},
	{"approve-no-lead", "one-approval-opens-exactly-the-invites-it-lists"},
	{"pending-invite-has-code", "one-approval-opens-exactly-the-invites-it-lists"},
	{"invite-request-any-member", "one-approval-opens-exactly-the-invites-it-lists"},
	{"deny-keeps-invites", "one-approval-opens-exactly-the-invites-it-lists"},
	{"ask-to-owner-in-lead-room", "a-members-ask-goes-to-the-lead-who-answers-or-forwards"},
	{"lead-gets-no-turn", "a-members-ask-goes-to-the-lead-who-answers-or-forwards"},
	{"forward-any-seat", "a-members-ask-goes-to-the-lead-who-answers-or-forwards"},
	{"forward-no-asker-turn", "a-members-ask-goes-to-the-lead-who-answers-or-forwards"},
	{"owner-turn-ask-to-lead", "a-members-ask-goes-to-the-lead-who-answers-or-forwards"},
	{"set-lead-nonmember-ok", "the-owner-sets-and-takes-the-lead-and-a-lead-that-goes-hands-back-its-asks"},
	{"lead-outlives-its-seat", "the-owner-sets-and-takes-the-lead-and-a-lead-that-goes-hands-back-its-asks"},
	{"lead-asks-stay", "the-owner-sets-and-takes-the-lead-and-a-lead-that-goes-hands-back-its-asks"},
	{"auto-start-unchecked", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"admin-approves-start", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"start-to-any-claim", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"start-handed-twice", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"start-result-ignored", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"budget-cap-10", "the-turn-budget-goes-up-to-the-new-maximum"},
	{"dup-invite-handle-ok", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"accept-repeat-after-delete", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"close-keeps-invites", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"closed-room-invite-409", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"join-with-invites-ok", "one-approval-opens-exactly-the-invites-it-lists"},
	{"invite-request-empty-ok", "one-approval-opens-exactly-the-invites-it-lists"},
	{"auto-start-no-repo-ok", "one-approval-opens-exactly-the-invites-it-lists"},
	{"request-dup-new", "one-approval-opens-exactly-the-invites-it-lists"},
	{"request-dup-changes", "one-approval-opens-exactly-the-invites-it-lists"},
	{"confirm-reply-has-code", "one-approval-opens-exactly-the-invites-it-lists"},
	{"delete-seat-keeps-invites", "one-approval-opens-exactly-the-invites-it-lists"},
	{"lead-own-ask-to-lead", "a-members-ask-goes-to-the-lead-who-answers-or-forwards"},
	{"forward-outlives-ask", "a-members-ask-goes-to-the-lead-who-answers-or-forwards"},
	{"ask-waits-on-muted-lead", "the-owner-sets-and-takes-the-lead-and-a-lead-that-goes-hands-back-its-asks"},
	{"mute-keeps-asks", "the-owner-sets-and-takes-the-lead-and-a-lead-that-goes-hands-back-its-asks"},
	{"silent-lead-keeps-asks", "the-owner-sets-and-takes-the-lead-and-a-lead-that-goes-hands-back-its-asks"},
	{"quiet-ignores-other-seats", "an-ask-to-the-lead-becomes-the-owners-when-no-turn-is-left"},
	{"lead-answers-handed-back", "an-ask-to-the-lead-becomes-the-owners-when-no-turn-is-left"},
	{"forward-answers", "a-forwarded-ask-is-one-prompt-and-a-forward-answers-nothing"},
	{"forward-twice-ok", "a-forwarded-ask-is-one-prompt-and-a-forward-answers-nothing"},
	{"forwarded-ask-is-prompt", "a-forwarded-ask-is-one-prompt-and-a-forward-answers-nothing"},
	{"deleted-forward-ends-ask", "a-forwarded-ask-is-one-prompt-and-a-forward-answers-nothing"},
	{"deleted-seat-keeps-asks", "a-forwarded-ask-is-one-prompt-and-a-forward-answers-nothing"},
	{"late-result-needs-open", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"lead-answers-owner-asks", "the-lead-answers-only-the-asks-that-went-to-it"},
	{"lead-answers-forwarded", "the-lead-answers-only-the-asks-that-went-to-it"},
	{"lead-answers-handed-back", "the-lead-answers-only-the-asks-that-went-to-it"},
	{"read-lead-only-to-lead", "every-read-of-every-member-names-the-lead"},
	{"read-lead-only-with-news", "every-read-of-every-member-names-the-lead"},
	{"accept-repeat-any-holder", "an-invite-is-accepted-once-by-one-session-on-its-machine"},
	{"seat-confirms", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"waiting-start-code-to-seat", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"claim-change-not-stored", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"restart-keeps-starts", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"asks-only-in-first-read", "every-read-of-the-lead-carries-its-open-asks"},
	{"asks-to-any-member", "every-read-of-the-lead-carries-its-open-asks"},
	{"asks-stay-after-answer", "every-read-of-the-lead-carries-its-open-asks"},
	{"asks-uncut", "every-read-of-the-lead-carries-its-open-asks"},
	{"asks-newest-first", "every-read-of-the-lead-carries-its-open-asks"},
	{"asks-keep-forwarded", "every-read-of-the-lead-carries-its-open-asks"},
	{"provider-without-model-ok", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"ask-waits-on-spent-budget", "the-owner-sets-and-takes-the-lead-and-a-lead-that-goes-hands-back-its-asks"},
	{"accepted-start-result-dropped", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},
	{"late-start-result-dropped", "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported"},

	// contract 1.8
	{"discuss-admin-starts", "a-discussion-is-started-by-a-person-and-checked"},
	{"discuss-minutes-optional", "a-discussion-is-started-by-a-person-and-checked"},
	{"discuss-no-max", "a-discussion-is-started-by-a-person-and-checked"},
	{"discussion-not-in-summary", "a-discussion-is-started-by-a-person-and-checked"},
	{"discuss-off-ignored", "a-discussion-is-started-by-a-person-and-checked"},
	{"discuss-off-repeat-409", "a-discussion-is-started-by-a-person-and-checked"},
	{"closed-room-discuss-ok", "a-discussion-is-started-by-a-person-and-checked"},
	{"discussion-no-fanout", "a-discussion-wakes-every-other-seat-and-spends-no-budget"},
	{"discussion-wakes-author", "a-discussion-wakes-every-other-seat-and-spends-no-budget"},
	{"discussion-turns-not-counted", "a-discussion-wakes-every-other-seat-and-spends-no-budget"},
	{"discussion-spends-budget", "a-discussion-wakes-every-other-seat-and-spends-no-budget"},
	{"discussion-per-turn-line", "a-discussion-wakes-every-other-seat-and-spends-no-budget"},
	{"read-no-discussion", "a-discussion-wakes-every-other-seat-and-spends-no-budget"},
	{"read-keeps-ended-discussion", "a-discussion-wakes-every-other-seat-and-spends-no-budget"},
	{"end-keeps-discussion-turns", "a-discussion-wakes-every-other-seat-and-spends-no-budget"},
	{"pause-keeps-discussion", "a-discussion-wakes-every-other-seat-and-spends-no-budget"},
	{"alias-unknown-seat-ok", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-not-stored", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-no-line", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-repeat-line", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-reserved-ok", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-reserved-prefix-ok", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-other-handle-ok", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-handle-prefix-ok", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-is-mention", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-clear-ignored", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"seat-all-no-note", "the-owners-at-all-wakes-every-member-and-a-seats-wakes-none"},
	{"seat-all-wakes", "the-owners-at-all-wakes-every-member-and-a-seats-wakes-none"},
	{"all-wakes-nobody", "the-owners-at-all-wakes-every-member-and-a-seats-wakes-none"},
	{"all-wakes-muted", "the-owners-at-all-wakes-every-member-and-a-seats-wakes-none"},
	{"all-in-mentions", "the-owners-at-all-wakes-every-member-and-a-seats-wakes-none"},
	{"all-no-line", "the-owners-at-all-wakes-every-member-and-a-seats-wakes-none"},
	{"here-ignored", "the-owners-at-all-wakes-every-member-and-a-seats-wakes-none"},

	// contract 1.8, the review fixes
	{"discuss-accepts-machine", "a-discussion-is-started-by-a-person-and-checked"},
	{"discuss-unknown-room-ok", "a-discussion-is-started-by-a-person-and-checked"},
	{"discuss-negative-ok", "a-discussion-is-started-by-a-person-and-checked"},
	{"paused-room-discuss-ok", "a-discussion-is-started-by-a-person-and-checked"},
	{"discussion-start-no-line", "a-discussion-is-started-by-a-person-and-checked"},
	{"discussion-end-no-line", "a-discussion-is-started-by-a-person-and-checked"},
	{"extend-resets-turns", "an-extension-keeps-the-count-and-closing-ends-a-discussion"},
	{"close-keeps-discussion", "an-extension-keeps-the-count-and-closing-ends-a-discussion"},
	{"discussion-close-second-line", "an-extension-keeps-the-count-and-closing-ends-a-discussion"},
	{"away-not-moved-by-person", "only-a-word-from-a-person-moves-the-away-limit"},
	{"away-moved-by-admin-token", "only-a-word-from-a-person-moves-the-away-limit"},
	{"discussion-mention-not-counted", "seat-mentions-in-a-discussion-count-and-a-folded-turn-stays"},
	{"discussion-fold-counted", "seat-mentions-in-a-discussion-count-and-a-folded-turn-stays"},
	{"folded-mention-cancelled", "seat-mentions-in-a-discussion-count-and-a-folded-turn-stays"},
	{"end-cancels-mention-turns", "seat-mentions-in-a-discussion-count-and-a-folded-turn-stays"},
	{"discussion-lead-turn-not-counted", "a-leads-turn-from-an-ask-counts-in-a-discussion"},
	{"discussion-ask-to-owner", "a-leads-turn-from-an-ask-counts-in-a-discussion"},
	{"set-alias-accepts-machine", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-other-alias-ok", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-clear-no-line", "the-owner-sets-and-clears-a-seats-shown-name"},
	{"alias-line-in-one-room", "an-alias-change-writes-a-line-in-each-open-room-of-the-seat"},
	{"alias-line-in-closed-room", "an-alias-change-writes-a-line-in-each-open-room-of-the-seat"},
	{"alias-note-no-handle", "a-mention-of-a-shown-name-names-the-seat"},
	{"alias-repeat-judged", "an-alias-in-effect-is-not-judged-again"},
	{"alias-invite-handle-ok", "an-alias-may-not-pass-for-an-open-invites-handle"},
	{"seat-all-drops-mentions", "the-owners-at-all-wakes-every-member-and-a-seats-wakes-none"},
	{"all-wakes-in-paused-room", "the-owners-at-all-wakes-every-member-and-a-seats-wakes-none"},
}

func TestConformanceRoomsCasesFailWhenTheirRuleIsBroken(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: every rooms conformance case fails against a fake that breaks its rule")
	}
	for _, b := range brokenRules {
		t.Run(b.rule, func(t *testing.T) {
			f := newRoomsFake(b.rule)
			s := fakeSuite(t, f, allRoomsCaps...)
			var target *roomCase
			for _, c := range allRoomCases(s) {
				if c.name == b.caseName {
					target = &c
				}
			}
			if target == nil {
				t.Fatalf("no case named %q", b.caseName)
			}
			rt := runRecorded(s, *target)
			if !rt.failed() {
				t.Fatalf("%s passed against a server that breaks %q: the case cannot fail on that rule", b.caseName, b.rule)
			}
			t.Logf("fails as it should: %s", clipStr(strings.Join(rt.errs, " | ")))
		})
	}
}

// A server that advertises rooms.invites is run with its login secret: without
// one the daemon-start case fails rather than skips.
func TestConformanceInvitesFailWithoutALoginSecret(t *testing.T) {
	s := fakeSuite(t, newRoomsFake(), allRoomsCaps...)
	s.login = ""
	for _, c := range allRoomCases(s) {
		if c.name == "a-daemon-start-is-checked-approved-by-a-person-handed-out-once-and-reported" {
			if rt := runRecorded(s, c); !rt.failed() || rt.skipped {
				t.Fatalf("without a login secret the daemon-start case: failed=%v skipped=%v, want a failure", rt.failed(), rt.skipped)
			}
			return
		}
	}
	t.Fatal("no daemon-start case")
}

// The tier probes of the rooms routes are what refuses the read tier and no
// credential on the seat routes: they pass against a server that does and fail
// against one that does not.
func TestConformanceRoomTierProbesFailWhenATierIsNotChecked(t *testing.T) {
	run := func(rule string) (failed bool) {
		f := newRoomsFake(rule)
		s := fakeSuite(t, f, allRoomsCaps...)
		for _, p := range append(roomTierProbes(), invitesTierProbes()...) {
			rt := &recT{name: p.route}
			s.checkTierProbe(rt, p)
			failed = failed || rt.failed()
		}
		return failed
	}
	if run("") {
		t.Fatal("the tier probes failed against a server that checks every tier")
	}
	for _, rule := range []string{"seat-routes-accept-read", "seat-routes-accept-anonymous"} {
		if !run(rule) {
			t.Errorf("the tier probes passed against a server that breaks %q", rule)
		}
	}
	if got := len(roomTierProbes()); got != 9 {
		t.Errorf("%d rooms probes, want the nine routes a seat or the read tier calls", got)
	}
}

// A server that advertises rooms and not rooms.owner passes the whole run (the
// families, the route-coverage check and the skip summary): the cases that need a
// room are skipped, as "needs rooms.owner", and no other case is.
func TestConformanceARoomsOnlyServerRunsGreenAndNamesWhatItSkipped(t *testing.T) {
	s := fakeSuite(t, newRoomsFake(), cockpitapi.CapabilityRooms)
	s.runFamilies(t, familiesNamed("tiers", "rooms", "rooms-owner"))
	skipped := map[string]string{}
	for _, k := range s.skips {
		skipped[k.name[strings.LastIndex(k.name, "/")+1:]] = k.reason
	}
	for _, c := range s.roomCases() {
		reason, wasSkipped := skipped[c.name]
		if needsRoom := len(c.caps) > 1; wasSkipped != needsRoom || wasSkipped && reason != needs(cockpitapi.CapabilityRoomsOwner) {
			t.Errorf("%s: skipped=%v (%q) on a server with rooms alone, want skipped=%v as %q", c.name, wasSkipped, reason, needsRoom, needs(cockpitapi.CapabilityRoomsOwner))
		}
	}
	if reason := skipped["rooms-owner"]; reason != needs(cockpitapi.CapabilityRoomsOwner) {
		t.Errorf("the rooms-owner family: skipped for %q, want %q", reason, needs(cockpitapi.CapabilityRoomsOwner))
	}
	line, rejected := skipSummary(s.skips)
	if len(rejected) != 0 || !strings.Contains(line, "needs rooms.owner") {
		t.Errorf("skip summary %q, rejected %v", line, rejected)
	}
}

func TestConformanceAFullRoomsServerRunsGreenAndCleansUp(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: a full rooms server runs green and is cleaned up")
	}
	f := newRoomsFake()
	s := fakeSuite(t, f, allRoomsCaps...)
	s.runFamilies(t, familiesNamed("tiers", "rooms", "rooms-owner", "rooms-invites", "rooms-discussion", "rooms-alias", "rooms-all"))
	s.cleanupRooms()
	assertNothingLeft(t, f)
}

// A contract 1.7 server (no capability of 1.8) passes the whole run: the three
// 1.8 families are skipped as needing their capability, each of their cases needs
// only that one, and no action of 1.8 is asked for.
func TestConformanceA17ServerSkipsThe18FamiliesCleanly(t *testing.T) {
	f := newRoomsFake()
	s := fakeSuite(t, f, rooms17Caps...)
	s.runFamilies(t, familiesNamed("tiers", "rooms", "rooms-owner", "rooms-invites", "rooms-discussion", "rooms-alias", "rooms-all"))
	skipped := map[string]string{}
	for _, k := range s.skips {
		skipped[k.name[strings.LastIndex(k.name, "/")+1:]] = k.reason
	}
	for family, capability := range map[string]string{
		"rooms-discussion": cockpitapi.CapabilityRoomsDiscussion,
		"rooms-alias":      cockpitapi.CapabilityRoomsAlias,
		"rooms-all":        cockpitapi.CapabilityRoomsAll,
	} {
		if reason := skipped[family]; reason != needs(capability) {
			t.Errorf("the %s family: skipped for %q, want %q", family, reason, needs(capability))
		}
	}
	for _, c := range s.rooms18Cases() {
		if m := s.missing(c.caps); len(m) != 1 {
			t.Errorf("%s needs %v of a 1.7 server, want only its 1.8 capability", c.name, m)
		}
	}
	for _, a := range f.actions {
		if a == cockpitapi.RoomOwnerDiscuss || a == cockpitapi.RoomOwnerSetAlias {
			t.Errorf("a run against a 1.7 server asked for the owner action %s", a)
		}
	}
	if line, rejected := skipSummary(s.skips); len(rejected) != 0 {
		t.Errorf("skip summary %q, rejected %v", line, rejected)
	}
}

// A contract 1.6 server (rooms and rooms.owner, no rooms.invites) passes the whole
// run: the rooms-invites family and each of its cases are skipped as "needs
// rooms.invites", the route-coverage check expects none of the 1.7 routes, and no
// 1.7 route is called.
func TestConformanceA16ServerSkipsTheInvitesFamilyCleanly(t *testing.T) {
	f := newRoomsFake()
	s := fakeSuite(t, f, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	s.runFamilies(t, familiesNamed("tiers", "rooms", "rooms-owner", "rooms-invites"))
	skipped := map[string]string{}
	for _, k := range s.skips {
		skipped[k.name[strings.LastIndex(k.name, "/")+1:]] = k.reason
	}
	if reason := skipped["rooms-invites"]; reason != needs(cockpitapi.CapabilityRoomsInvites) {
		t.Errorf("the rooms-invites family: skipped for %q, want %q", reason, needs(cockpitapi.CapabilityRoomsInvites))
	}
	for _, c := range s.roomsInvitesCases() {
		if m := s.missing(c.caps); len(m) != 1 || m[0] != cockpitapi.CapabilityRoomsInvites {
			t.Errorf("%s needs %v of a 1.6 server, want only %s", c.name, m, cockpitapi.CapabilityRoomsInvites)
		}
	}
	for _, q := range s.rec.seen {
		switch q.route {
		case cockpitapi.RouteRoomsAccept, cockpitapi.RouteRoomsSeatInvites, cockpitapi.RouteRoomsRelayStarted:
			t.Errorf("a run against a 1.6 server called %s %s", q.method, q.route)
		}
	}
	if line, rejected := skipSummary(s.skips); len(rejected) != 0 {
		t.Errorf("skip summary %q, rejected %v", line, rejected)
	}
}

// The cleanup does not depend on the cases having finished: a case that stopped
// with a turn still running leaves nothing behind either.
func TestConformanceCleanupEndsRunningTurnsAfterAFailedCase(t *testing.T) {
	f := newRoomsFake()
	s := fakeSuite(t, f, cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	rt := &recT{name: "stopped-case"}
	func() {
		defer func() { _ = recover() }()
		seat := s.newSeat(rt, cockpitapi.WakeKindT3)
		room := s.newRoom(rt, seat)
		s.say(rt, room, "@"+seat+" go")
		if turns, err := s.claim(rt, "2026-01-02T03:04:05Z"); err != nil || len(turns) == 0 {
			t.Fatalf("claim: %v %v", turns, err)
		}
		rt.Fatal("the case stops here, with the turn running")
	}()
	if !rt.failed() {
		t.Fatal("the case did not stop")
	}
	s.cleanupRooms()
	assertNothingLeft(t, f)
}

func assertNothingLeft(t *testing.T, f *roomsFake) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.seats) != 0 {
		t.Errorf("%d seat(s) left on the server", len(f.seats))
	}
	for id, r := range f.rooms {
		if r.status != cockpitapi.RoomStatusClosed {
			t.Errorf("room %s is %q, want closed", id, r.status)
		}
	}
	if len(f.rooms) == 0 {
		t.Error("the run made no room, so the cleanup was not exercised")
	}
}

func familiesNamed(names ...string) []family {
	var out []family
	for _, f := range suiteFamilies() {
		for _, n := range names {
			if f.name == n {
				out = append(out, f)
			}
		}
	}
	return out
}

// Every case has at least one negative control, so none is a case that cannot fail.
func TestConformanceEveryRoomsCaseHasANegativeControl(t *testing.T) {
	controlled := map[string]bool{}
	for _, b := range brokenRules {
		controlled[b.caseName] = true
	}
	for _, c := range allRoomCases(&suite{}) {
		if !controlled[c.name] {
			t.Errorf("case %q has no negative control in brokenRules", c.name)
		}
	}
}

// A server that does not advertise rooms is not asked: every case is skipped, as
// "needs rooms", through the allowlist. One that advertises rooms alone runs the
// cases that need no room and skips the rest as "needs rooms.owner".
func TestConformanceRoomsFamiliesSkipWhatTheServerDoesNotAdvertise(t *testing.T) {
	cases := func(s *suite, name string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			s.runRoomCases(t, allRoomCases(s))
		})
	}
	none := fakeSuite(t, newRoomsFake())
	cases(none, "none")
	if len(none.skips) != len(allRoomCases(none)) {
		t.Fatalf("%d of %d cases skipped on a server with no rooms", len(none.skips), len(allRoomCases(none)))
	}
	for _, k := range none.skips {
		if !skipPermitted(k.reason) || !strings.HasPrefix(k.reason, "needs ") {
			t.Errorf("%s skipped for %q, which is not a permitted capability skip", k.name, k.reason)
		}
	}
	roomsOnly := fakeSuite(t, newRoomsFake(), cockpitapi.CapabilityRooms)
	cases(roomsOnly, "rooms-only")
	skipped := map[string]string{}
	for _, k := range roomsOnly.skips {
		skipped[k.name] = k.reason
	}
	for _, c := range allRoomCases(roomsOnly) {
		reason, wasSkipped := skipped["TestConformanceRoomsFamiliesSkipWhatTheServerDoesNotAdvertise/rooms-only/"+c.name]
		needsRoom := len(c.caps) > 1 || c.caps[0] == cockpitapi.CapabilityRoomsOwner
		if wasSkipped != needsRoom || wasSkipped && reason != needs(cockpitapi.CapabilityRoomsOwner) {
			t.Errorf("%s: skipped=%v (%q) on a server with rooms alone, want skipped=%v as %q", c.name, wasSkipped, reason, needsRoom, needs(cockpitapi.CapabilityRoomsOwner))
		}
	}
}

// The real-server run knows rooms and rooms.owner now: a server that advertises
// either is tested, and requiring either is allowed.
func TestConformanceRoomsCapabilitiesAreTested(t *testing.T) {
	adv := append(append([]string(nil), step3Capabilities...), cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner)
	if p := evalCapabilities(adv, adv); len(p) != 0 {
		t.Errorf("a server with rooms and rooms.owner has problems: %v", p)
	}
	if got, err := parseRequire("bus,rooms,rooms.owner", true); err != nil || len(got) != 3 {
		t.Errorf("parseRequire = %v, %v", got, err)
	}
}

func TestConformanceNormalizesRoomRoutes(t *testing.T) {
	for in, want := range map[string]string{
		"/v1/rooms":                         "/v1/rooms",
		"/v1/rooms/some-room":               "/v1/rooms/{id}",
		"/v1/rooms/some-room/messages":      "/v1/rooms/{id}/messages",
		"/v1/rooms/listed":                  "/v1/rooms/listed",
		"/v1/rooms/seats/take":              "/v1/rooms/seats/take",
		"/v1/rooms/relay/claim":             "/v1/rooms/relay/claim",
		"/v1/rooms/owner/send":              "/v1/rooms/owner/{action}",
		"/v1/rooms/post":                    "/v1/rooms/post",
		"/v1/bus/messages":                  "/v1/bus/messages",
		"/v1/rooms/some-room/messages/more": "/v1/rooms/some-room/messages/more",
	} {
		if got := normalizeRoute(in); got != want {
			t.Errorf("normalizeRoute(%q) = %q, want %q", in, got, want)
		}
	}
}
