package approvals

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
)

// A link that runs out is offered again at the terminal: the tests here drive Enrol with a terminal that has an
// input buffer, a Cockpit that answers each enrolment as the test says, and a clock the test moves.

// bufTerm is a terminal with an input buffer: what the person typed and opskit has not read yet. When the buffer is
// empty, a read takes the person's next answer from answers, worked out then: what they type once the prompt that
// reads it is shown, newlines included. With none left the input ends. ahead puts text in the buffer as typed
// ahead; discard empties it, as proctree.DiscardTypedInput empties a terminal's input queue.
type bufTerm struct {
	buf      []byte
	answers  []func() string
	discards int
}

func (b *bufTerm) Read(p []byte) (int, error) {
	for len(b.buf) == 0 {
		if len(b.answers) == 0 {
			return 0, io.EOF
		}
		b.buf, b.answers = []byte(b.answers[0]()), b.answers[1:]
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	return n, nil
}

func (b *bufTerm) ahead(s string) { b.buf = append(b.buf, s...) }

func (b *bufTerm) discard() error {
	b.discards++
	b.buf = nil
	return nil
}

// linkServer stores every enrolment it is asked to make, in order, and answers a read of the n-th (from 0) with
// what on makes of it. createErr, when set, refuses to make the n-th.
type linkServer struct {
	made      []cockpitapi.EnrolmentIntent
	on        func(n int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion)
	createErr func(n int) error
}

func (s *linkServer) CreateEnrolment(_ context.Context, in cockpitapi.EnrolmentIntent) (cockpitapi.Enrolment, error) {
	if s.createErr != nil {
		if err := s.createErr(len(s.made)); err != nil {
			return cockpitapi.Enrolment{}, err
		}
	}
	s.made = append(s.made, in)
	return cockpitapi.Enrolment{EnrolmentIntent: in, State: cockpitapi.EnrolmentOpen, ReceivedAt: vNow.Format(time.RFC3339)}, nil
}

func (s *linkServer) GetEnrolment(_ context.Context, id string) (cockpitapi.Enrolment, error) {
	for n, in := range s.made {
		if in.EnrolmentID == id {
			state, c := s.on(n, in)
			return cockpitapi.Enrolment{EnrolmentIntent: in, State: state, ReceivedAt: vNow.Format(time.RFC3339), Completion: c}, nil
		}
	}
	return cockpitapi.Enrolment{}, errors.New("404")
}

// code is the code the page of the n-th enrolment shows once k registered on it.
func (s *linkServer) code(n int, k pk.Key) string {
	reg, _ := base64.RawURLEncoding.DecodeString(s.made[n].RegChallenge)
	var ch [32]byte
	copy(ch[:], reg)
	return EnrolmentCode(ch, k.SPKI)
}

type linkRun struct {
	srv        *linkServer
	term       *bufTerm
	clock      time.Time
	dataDir    string
	shown      []string // the links shown another way (the QR code), in order
	noDiscard  bool     // DiscardTypedAhead not set
	discardErr error
	loc        *time.Location
}

func newLinkRun(t *testing.T) *linkRun {
	t.Helper()
	dataDir := t.TempDir()
	writeTrustFile(t, dataDir, sentinelTrust)
	return &linkRun{srv: &linkServer{}, term: &bufTerm{}, clock: vNow, dataDir: dataDir, loc: time.UTC}
}

// runOut is the Cockpit's answer for an enrolment nobody completed, read once this machine's clock reached its end.
func (r *linkRun) runOut(in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
	r.clock = expiryOf(in)
	return cockpitapi.EnrolmentOpen, nil
}

func expiryOf(in cockpitapi.EnrolmentIntent) time.Time {
	exp, _ := time.Parse(time.RFC3339, in.ExpiresAt)
	return exp
}

func (r *linkRun) run(t *testing.T) (Credential, string, error) {
	t.Helper()
	var out bytes.Buffer
	o := EnrolOptions{
		DataDir: r.dataDir, MachineID: testMachineID, MachineLabel: "build box", DeviceLabel: "my phone", CockpitURL: enrolURL,
		Server: r.srv, Terminal: r.term, Out: &out, Now: func() time.Time { return r.clock }, Poll: time.Millisecond,
		Wait:     func(context.Context, time.Duration) error { return nil },
		ShowLink: func(link string) { r.shown = append(r.shown, link) },
		Location: r.loc,
	}
	if !r.noDiscard {
		o.DiscardTypedAhead = func() error {
			if r.discardErr != nil {
				return r.discardErr
			}
			return r.term.discard()
		}
	}
	cred, err := Enrol(context.Background(), o)
	return cred, out.String(), err
}

func (r *linkRun) unchanged(t *testing.T, name string) {
	t.Helper()
	if got := string(trustBytes(t, r.dataDir)); got != sentinelTrust {
		t.Errorf("%s: the trust file changed: %s", name, got)
	}
}

// pinnedOnly says the trust file holds exactly one passkey, k's, from the enrolment with id.
func pinnedOnly(t *testing.T, dataDir string, k pk.Key, id string) {
	t.Helper()
	tr, err := LoadTrust(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	entries := tr.CredentialEntries()
	if len(entries) != 1 || entries[0].Err != nil || entries[0].Credential.ID != pk.B64(k.ID) || entries[0].Credential.EnrolmentID != id {
		t.Fatalf("pinned %+v, want only %s from enrolment %s", entries, pk.B64(k.ID), id)
	}
}

func enter() string { return "\n" }

// An enrolment link lives as long as the contract allows, and this machine's clock refuses it at exactly that age.
func TestEnrolmentTTLIsTheContractMaximum(t *testing.T) {
	ttl, most := EnrolmentTTL, time.Duration(cockpitapi.EnrolmentMaxTTLSeconds)*time.Second
	if ttl != most || ttl != 10*time.Minute {
		t.Fatalf("EnrolmentTTL %v, the contract allows %d seconds", EnrolmentTTL, cockpitapi.EnrolmentMaxTTLSeconds)
	}
	s, err := NewEnrolment(testMachineID, "build box", testOrigin, testRPID, vNow)
	if err != nil {
		t.Fatal(err)
	}
	if s.Intent.ExpiresAt != vNow.Add(10*time.Minute).Format(time.RFC3339) {
		t.Fatalf("expires %s", s.Intent.ExpiresAt)
	}
	k := pk.New(cockpitapi.ApprovalAlgES256)
	state, c := completedBy(k, uvFlags)(s.Intent)
	got := cockpitapi.Enrolment{EnrolmentIntent: s.Intent, State: state, Completion: c}
	if _, err := CheckEnrolment(s, got, Trust{}, "phone", vNow.Add(10*time.Minute-time.Second)); err != nil {
		t.Fatalf("a second before the end: %v", err)
	}
	_, err = CheckEnrolment(s, got, Trust{}, "phone", vNow.Add(10*time.Minute))
	if !errors.Is(err, ErrEnrolmentExpired) || !strings.Contains(err.Error(), "expired by this machine's clock") {
		t.Fatalf("at the end: %v", err)
	}
}

// The time line says how long the link works and until when on this computer's clock, in the zone given; no bare
// UTC time is printed.
func TestLinkTimeLine(t *testing.T) {
	exp := time.Date(2026, 12, 22, 21, 11, 1, 0, time.UTC)
	for _, c := range []struct {
		loc  *time.Location
		want string
	}{
		{time.FixedZone("east", 2*3600), "This link works for 10 minutes, until 23:11 (this computer's time)."},
		{time.FixedZone("west", -(5*3600 + 30*60)), "This link works for 10 minutes, until 15:41 (this computer's time)."},
	} {
		if got := LinkTimeLine(EnrolmentTTL, exp, c.loc); got != c.want {
			t.Errorf("%s: %q, want %q", c.loc, got, c.want)
		}
	}
	r := newLinkRun(t)
	r.loc = time.FixedZone("east", 2*3600)
	r.srv.on = func(_ int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		return cockpitapi.EnrolmentExpired, nil
	}
	_, out, _ := r.run(t)
	if !strings.Contains(out, "This link works for 10 minutes, until 14:10 (this computer's time). Waiting for it to be completed...\n") ||
		strings.Contains(out, "Z.") || strings.Contains(out, "T12:") || strings.Contains(out, "expires at") {
		t.Fatalf("the time line, from 12:00 UTC in UTC+2:\n%s", out)
	}
}

// A link that runs out before a passkey was registered: the terminal says so and offers a new one; Enter makes a
// second enrolment with a new id and new challenges, shown as the first was, which completes and is pinned.
func TestEnrolNewLinkAfterOneRanOutWaiting(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	r := newLinkRun(t)
	r.srv.on = func(n int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		if n == 0 {
			return r.runOut(in)
		}
		return completedBy(k, uvFlags)(in)
	}
	r.term.answers = []func() string{enter, func() string { return r.srv.code(1, k) + "\n" }, func() string { return "yes\n" }}
	cred, out, err := r.run(t)
	if err != nil {
		t.Fatalf("enrol: %v\n%s", err, out)
	}
	if len(r.srv.made) != 2 {
		t.Fatalf("%d enrolments made", len(r.srv.made))
	}
	first, second := r.srv.made[0], r.srv.made[1]
	if first.EnrolmentID == second.EnrolmentID || first.RegChallenge == second.RegChallenge || first.PopChallenge == second.PopChallenge ||
		first.RegChallenge == second.PopChallenge || first.PopChallenge == second.RegChallenge {
		t.Fatalf("the second enrolment reuses the first's values:\n%+v\n%+v", first, second)
	}
	if !expiryOf(second).Equal(expiryOf(first).Add(EnrolmentTTL)) {
		t.Fatalf("the second link does not get its own ten minutes: %s, %s", first.ExpiresAt, second.ExpiresAt)
	}
	links := []string{EnrolmentLink(testOrigin, first.EnrolmentID), EnrolmentLink(testOrigin, second.EnrolmentID)}
	if len(r.shown) != 2 || r.shown[0] != links[0] || r.shown[1] != links[1] {
		t.Fatalf("links shown as a QR code: %q, want %q", r.shown, links)
	}
	for i, until := range []string{"12:10", "12:20"} {
		block := "register a passkey:\n  " + links[i] + "\nThis link works for 10 minutes, until " + until + " (this computer's time). Waiting for it to be completed...\n"
		if !strings.Contains(out, block) {
			t.Errorf("link %d is not shown as the first one was:\n%s", i+1, out)
		}
	}
	ranOut := strings.Index(out, "The link ran out before a passkey was registered on it, so nothing was pinned.\nPress Enter for a new link, or type no to stop: ")
	if ranOut < 0 || ranOut > strings.Index(out, links[1]) || r.term.discards != 1 {
		t.Fatalf("the offer (at %d, %d discards) must come before the second link:\n%s", ranOut, r.term.discards, out)
	}
	if cred.EnrolmentID != second.EnrolmentID {
		t.Fatalf("pinned from enrolment %s", cred.EnrolmentID)
	}
	pinnedOnly(t, r.dataDir, k, second.EnrolmentID)
}

// Once a link is renewed the first one's secrets are gone: the first enrolment's registration, delivered as the
// second's, is refused, and nothing is pinned.
func TestEnrolNewLinkRefusesTheFirstLinksRegistration(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	r := newLinkRun(t)
	var firstReg *cockpitapi.EnrolmentCompletion
	r.srv.on = func(n int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		if n == 0 {
			_, firstReg = completedBy(k, uvFlags)(in) // registered on the first page, which this machine read too late
			return r.runOut(in)
		}
		return cockpitapi.EnrolmentCompleted, firstReg
	}
	r.term.answers = []func() string{enter, func() string { return r.srv.code(0, k) + "\n" }, func() string { return "yes\n" }}
	_, out, err := r.run(t)
	if !errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), "the registration is not for this enrollment's challenge") || len(r.srv.made) != 2 {
		t.Fatalf("err %v, %d enrolments\n%s", err, len(r.srv.made), out)
	}
	r.unchanged(t, "replay")
}

// A link that runs out after a passkey was registered and before the person confirmed it here: nothing is pinned,
// the terminal says the passkey just made will not be used, and a new link completes. It holds wherever the clock
// passes the end: when this machine reads the completion, while the person types the code, while they type yes.
func TestEnrolNewLinkAfterOneRanOutConfirming(t *testing.T) {
	old, k := pk.New(cockpitapi.ApprovalAlgES256), pk.New(cockpitapi.ApprovalAlgRS256)
	for _, when := range []string{"completion read late", "while typing the code", "while typing yes"} {
		t.Run(when, func(t *testing.T) {
			r := newLinkRun(t)
			r.srv.on = func(n int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
				if n == 0 {
					if when == "completion read late" {
						r.clock = expiryOf(in)
					}
					return completedBy(old, uvFlags)(in)
				}
				return completedBy(k, uvFlags)(in)
			}
			late := func(s string, now bool) func() string {
				return func() string {
					if now {
						r.clock = expiryOf(r.srv.made[0])
					}
					return s
				}
			}
			var firstLink []func() string
			switch when {
			case "while typing the code":
				firstLink = []func() string{func() string { return late(r.srv.code(0, old)+"\n", true)() }}
			case "while typing yes":
				firstLink = []func() string{func() string { return r.srv.code(0, old) + "\n" }, late("yes\n", true)}
			}
			r.term.answers = append(firstLink, enter, func() string { return r.srv.code(1, k) + "\n" }, func() string { return "yes\n" })
			_, out, err := r.run(t)
			if err != nil {
				t.Fatalf("enrol: %v\n%s", err, out)
			}
			if !strings.Contains(out, "The link ran out before the code and the fingerprint were confirmed here, so nothing was pinned. The passkey just made on the phone will not be used; you can delete it there.\nPress Enter for a new link") {
				t.Fatalf("the terminal does not say the passkey just made is not used:\n%s", out)
			}
			if when == "while typing the code" && strings.Count(out, "type yes to pin the passkey") != 1 {
				t.Fatalf("the fingerprint was asked for on a link that ran out:\n%s", out)
			}
			pinnedOnly(t, r.dataDir, k, r.srv.made[1].EnrolmentID)
		})
	}
}

// Only Enter alone makes a new link. no, the end of input, and any other answer stop: one enrolment, nothing pinned,
// and the error names what happened.
func TestEnrolNewLinkNeedsEnterAlone(t *testing.T) {
	for _, answers := range [][]func() string{
		{func() string { return "no\n" }},
		{},
		{func() string { return "yes\n" }},
		{func() string { return " \n" }},
		{func() string { return "y\n" }},
		{func() string { return strings.Repeat("x", 300) + "\n" }, enter},
	} {
		r := newLinkRun(t)
		r.srv.on = func(_ int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
			return r.runOut(in)
		}
		r.term.answers = answers
		_, out, err := r.run(t)
		if !errors.Is(err, ErrNotPinned) || !errors.Is(err, ErrEnrolmentExpired) || !strings.Contains(err.Error(), "the enrollment expired before a passkey was registered, and no new link was made; nothing was pinned") {
			t.Errorf("err %v\n%s", err, out)
		}
		if len(r.srv.made) != 1 {
			t.Errorf("%d enrolments made", len(r.srv.made))
		}
		r.unchanged(t, "stop")
	}
}

// What was typed ahead when a link runs out is never the answer to the offer: an Enter pressed while waiting, the
// page's code, a yes, several lines. It is dropped right before the question, so only what the person types after
// it counts; here they type nothing more, and no second enrolment is made. With a fresh Enter it is.
func TestEnrolTypedAheadIsNeverTheAnswer(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	for _, c := range []struct {
		name    string
		confirm bool // the link runs out after the registration, while the person types the code
		ahead   func(r *linkRun) string
	}{
		{"an Enter while waiting", false, func(*linkRun) string { return "\n" }},
		{"three Enters while waiting", false, func(*linkRun) string { return "\n\n\n" }},
		{"the code while waiting", false, func(r *linkRun) string { return r.srv.code(0, k) + "\n" }},
		{"the code and yes while waiting", false, func(r *linkRun) string { return r.srv.code(0, k) + "\nyes\n\n" }},
		{"a line still being typed", false, func(*linkRun) string { return "ab12" }},
		{"yes and Enter after the code", true, func(*linkRun) string { return "yes\n\n" }},
		{"Enter after the code", true, func(*linkRun) string { return "\n" }},
	} {
		for _, fresh := range []bool{false, true} {
			r := newLinkRun(t)
			r.srv.on = func(n int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
				if n > 0 {
					return completedBy(k, uvFlags)(in)
				}
				if c.confirm {
					return completedBy(k, uvFlags)(in)
				}
				st, comp := r.runOut(in)
				r.term.ahead(c.ahead(r))
				return st, comp
			}
			if c.confirm {
				r.term.answers = []func() string{func() string {
					r.clock = expiryOf(r.srv.made[0])
					return r.srv.code(0, k) + "\n" + c.ahead(r) // typed in one go: the code, then more
				}}
			}
			if fresh {
				r.term.answers = append(r.term.answers, enter, func() string { return r.srv.code(1, k) + "\n" }, func() string { return "yes\n" })
			}
			_, out, err := r.run(t)
			switch {
			case !fresh && (len(r.srv.made) != 1 || !errors.Is(err, ErrNotPinned)):
				t.Errorf("%s: typed ahead made %d enrolments (err %v)\n%s", c.name, len(r.srv.made), err, out)
				r.unchanged(t, c.name)
			case !fresh:
				r.unchanged(t, c.name)
			case err != nil || len(r.srv.made) != 2:
				t.Errorf("%s, then a fresh Enter: err %v, %d enrolments\n%s", c.name, err, len(r.srv.made), out)
			}
		}
	}
}

// Without a way to drop what was typed ahead, or when dropping it fails, no new link is offered: the run stops and
// says to run the command again.
func TestEnrolNoOfferWithoutDiscard(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(r *linkRun)
	}{
		{"not set", func(r *linkRun) { r.noDiscard = true }},
		{"fails", func(r *linkRun) { r.discardErr = errors.New("not a console") }},
	} {
		r := newLinkRun(t)
		c.set(r)
		r.srv.on = func(_ int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
			return r.runOut(in)
		}
		r.term.answers = []func() string{enter}
		_, out, err := r.run(t)
		if !errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), "run the command again for a new link") || len(r.srv.made) != 1 || strings.Contains(out, "Press Enter") {
			t.Errorf("%s: err %v, %d enrolments\n%s", c.name, err, len(r.srv.made), out)
		}
		r.unchanged(t, c.name)
	}
}

// A run makes at most EnrolmentLinksPerRun links, each after an Enter: the sixth is not made, though the person
// pressed Enter again.
func TestEnrolMakesAtMostFiveLinks(t *testing.T) {
	r := newLinkRun(t)
	r.srv.on = func(_ int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		return r.runOut(in)
	}
	for range 10 {
		r.term.answers = append(r.term.answers, enter)
	}
	_, out, err := r.run(t)
	if EnrolmentLinksPerRun != 5 || len(r.srv.made) != 5 || len(r.shown) != 5 {
		t.Fatalf("%d links made, %d shown, the limit is %d\n%s", len(r.srv.made), len(r.shown), EnrolmentLinksPerRun, out)
	}
	if !errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), "this run already made 5 links, the most it makes; run the command again for a new link") {
		t.Fatalf("err %v", err)
	}
	if strings.Count(out, "Press Enter for a new link") != 4 || len(r.term.answers) != 6 {
		t.Fatalf("offered %d times, %d Enters left unread\n%s", strings.Count(out, "Press Enter for a new link"), len(r.term.answers), out)
	}
	r.unchanged(t, "limit")
}

// The Cockpit refusing the new enrolment (its limit, an outage) stops the run with its reason.
func TestEnrolStopsWhenTheCockpitRefusesANewLink(t *testing.T) {
	r := newLinkRun(t)
	r.srv.on = func(_ int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		return r.runOut(in)
	}
	r.srv.createErr = func(n int) error {
		if n > 0 {
			return errors.New("the Cockpit answered 429: too many enrollments of this machine in the last hour")
		}
		return nil
	}
	r.term.answers = []func() string{enter, enter}
	_, out, err := r.run(t)
	if !errors.Is(err, ErrNotPinned) || err.Error() != "the Cockpit did not make a new link: the Cockpit answered 429: too many enrollments of this machine in the last hour; nothing was pinned" {
		t.Fatalf("err %v\n%s", err, out)
	}
	if len(r.srv.made) != 1 {
		t.Fatalf("%d enrolments made", len(r.srv.made))
	}
	r.unchanged(t, "refused")
}
