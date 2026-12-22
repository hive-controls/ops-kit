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
	ctx        context.Context
	ranOut     func()              // when set, called as runOut moves the clock to a link's end
	said       func(text string)   // when set, called with each text Enrol writes to the terminal
	wait       func()              // when set, called for each poll's wait (it may move the clock)
	failDrop   func(call int) bool // when set, the call-th drop (from 1) fails
	drops      int
}

// sayWriter is the terminal's output, which tells the test what Enrol writes as it writes it.
type sayWriter struct {
	buf  bytes.Buffer
	said func(string)
}

func (w *sayWriter) Write(p []byte) (int, error) {
	if w.said != nil {
		w.said(string(p))
	}
	return w.buf.Write(p)
}

func newLinkRun(t *testing.T) *linkRun {
	t.Helper()
	dataDir := t.TempDir()
	writeTrustFile(t, dataDir, sentinelTrust)
	return &linkRun{srv: &linkServer{}, term: &bufTerm{}, clock: vNow, dataDir: dataDir, loc: time.UTC}
}

// runOut is the Cockpit's answer for an enrolment nobody completed, on clocks that agree: the first read finds it open
// and moves this machine's clock to its end; a read from then on finds it expired.
func (r *linkRun) runOut(in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
	if !r.clock.Before(expiryOf(in)) {
		return cockpitapi.EnrolmentExpired, nil
	}
	r.clock = expiryOf(in)
	if r.ranOut != nil {
		r.ranOut()
	}
	return cockpitapi.EnrolmentOpen, nil
}

func expiryOf(in cockpitapi.EnrolmentIntent) time.Time {
	exp, _ := time.Parse(time.RFC3339, in.ExpiresAt)
	return exp
}

func (r *linkRun) run(t *testing.T) (Credential, string, error) {
	t.Helper()
	out := &sayWriter{said: r.said}
	o := EnrolOptions{
		DataDir: r.dataDir, MachineID: testMachineID, MachineLabel: "build box", DeviceLabel: "my phone", CockpitURL: enrolURL,
		Server: r.srv, Terminal: r.term, Out: out, Now: func() time.Time { return r.clock }, Poll: time.Millisecond,
		Wait: func(context.Context, time.Duration) error {
			if r.wait != nil {
				r.wait()
			}
			return nil
		},
		ShowLink: func(link string) { r.shown = append(r.shown, link) },
		Location: r.loc,
	}
	if !r.noDiscard {
		o.DiscardTypedAhead = func() error {
			r.drops++
			if r.discardErr != nil {
				return r.discardErr
			}
			if r.failDrop != nil && r.failDrop(r.drops) {
				return errors.New("the input could not be dropped")
			}
			return r.term.discard()
		}
	}
	ctx := r.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	cred, err := Enrol(ctx, o)
	return cred, out.buf.String(), err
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

// cockpitTooFarAhead is a copy of the Cockpit's rule for a new enrolment (ops-cockpit, internal/approvals, tooFarAhead):
// an expires_at more than the contract's maximum after the Cockpit's own clock is refused.
func cockpitTooFarAhead(expiresAt string, cockpitNow time.Time) bool {
	e, err := time.Parse(time.RFC3339, expiresAt)
	return err != nil || e.Sub(cockpitNow) > time.Duration(cockpitapi.EnrolmentMaxTTLSeconds)*time.Second
}

// An enrolment link lives 8 minutes: the contract's maximum less a 2-minute allowance for this machine's clock running
// ahead of the Cockpit's. An intent made on a clock 119 seconds ahead passes the Cockpit's rule, one made 121 seconds
// ahead does not; and this machine's clock refuses the link at exactly its age.
func TestEnrolmentTTLLeavesTheClockAllowance(t *testing.T) {
	ttl, allowance, most := EnrolmentTTL, EnrolmentClockAllowance, time.Duration(cockpitapi.EnrolmentMaxTTLSeconds)*time.Second
	if ttl+allowance != most || ttl != 8*time.Minute || allowance != 2*time.Minute {
		t.Fatalf("EnrolmentTTL %v and allowance %v, the contract allows %d seconds", ttl, allowance, cockpitapi.EnrolmentMaxTTLSeconds)
	}
	cockpitNow := vNow.Add(250 * time.Millisecond) // the Cockpit's clock when the intent arrives
	for ahead, refused := range map[time.Duration]bool{0: false, -time.Hour: false, 119 * time.Second: false, 120 * time.Second: false, 121 * time.Second: true} {
		s, err := NewEnrolment(testMachineID, "build box", testOrigin, testRPID, cockpitNow.Add(ahead))
		if err != nil {
			t.Fatal(err)
		}
		if got := cockpitTooFarAhead(s.Intent.ExpiresAt, cockpitNow); got != refused {
			t.Errorf("a clock %v ahead: refused %v, want %v", ahead, got, refused)
		}
	}
	s, err := NewEnrolment(testMachineID, "build box", testOrigin, testRPID, vNow)
	if err != nil {
		t.Fatal(err)
	}
	if s.Intent.ExpiresAt != vNow.Add(8*time.Minute).Format(time.RFC3339) {
		t.Fatalf("expires %s", s.Intent.ExpiresAt)
	}
	k := pk.New(cockpitapi.ApprovalAlgES256)
	state, c := completedBy(k, uvFlags)(s.Intent)
	got := cockpitapi.Enrolment{EnrolmentIntent: s.Intent, State: state, Completion: c}
	if _, err := CheckEnrolment(s, got, Trust{}, "phone", vNow.Add(8*time.Minute-time.Second)); err != nil {
		t.Fatalf("a second before the end: %v", err)
	}
	_, err = CheckEnrolment(s, got, Trust{}, "phone", vNow.Add(8*time.Minute))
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
		{time.FixedZone("east", 2*3600), "This link works for 8 minutes, until 23:11 (this computer's time)."},
		{time.FixedZone("west", -(5*3600 + 30*60)), "This link works for 8 minutes, until 15:41 (this computer's time)."},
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
	if !strings.Contains(out, "This link works for 8 minutes, until 14:08 (this computer's time). Waiting for it to be completed...\n") ||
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
	for i, until := range []string{"12:08", "12:16"} {
		block := "register a passkey:\n  " + links[i] + "\nThis link works for 8 minutes, until " + until + " (this computer's time). Waiting for it to be completed...\n"
		if !strings.Contains(out, block) {
			t.Errorf("link %d is not shown as the first one was:\n%s", i+1, out)
		}
	}
	ranOut := strings.Index(out, "The link ran out before a passkey was registered on it, so nothing was pinned.\nPress Enter for a new link, or type no to stop: ")
	if strings.Contains(out, waitingLine) {
		t.Errorf("the clocks agree, yet the terminal says it waits for the Cockpit:\n%s", out)
	}
	if ranOut < 0 || ranOut > strings.Index(out, links[1]) || r.term.discards != 2 {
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
				return r.runOut(in)
			}
			r.ranOut = func() { r.term.ahead(c.ahead(r)) }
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
	if !errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), "this run made 5 links, the most one run makes; the Cockpit allows 5 links an hour, so run the command again later") {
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

const waitingLine = "The link ran out on this computer. Waiting for the Cockpit to close it as well (at most 2 minutes)...\n"

// On clocks in step, the read that is in flight as the link ends still finds it open and the next finds it expired:
// the terminal does not say it waits for the Cockpit, and the offer follows.
func TestEnrolSaysNoWaitWhenTheClocksAgree(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	r := newLinkRun(t)
	r.wait = func() { r.clock = r.clock.Add(10 * time.Second) }
	r.srv.on = func(n int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		end := expiryOf(in)
		switch {
		case n > 0:
			return completedBy(k, uvFlags)(in)
		case !r.clock.Before(end):
			return cockpitapi.EnrolmentExpired, nil
		case r.clock.Add(10 * time.Second).Before(end):
			return cockpitapi.EnrolmentOpen, nil
		}
		r.clock = end.Add(time.Second) // asked just before the end, answered just after it
		return cockpitapi.EnrolmentOpen, nil
	}
	r.term.answers = []func() string{enter, func() string { return r.srv.code(1, k) + "\n" }, func() string { return "yes\n" }}
	_, out, err := r.run(t)
	if err != nil {
		t.Fatalf("enrol: %v\n%s", err, out)
	}
	if strings.Contains(out, waitingLine) || !strings.Contains(out, "Press Enter for a new link") || len(r.srv.made) != 2 {
		t.Fatalf("on clocks in step the offer follows with no word of waiting (%d enrolments):\n%s", len(r.srv.made), out)
	}
	pinnedOnly(t, r.dataDir, k, r.srv.made[1].EnrolmentID)
}

// When the link runs out by this machine's clock while the Cockpit still reads it open (its clock is behind), the
// terminal says it waits, and the new link is asked for only once the Cockpit reads the old one expired; a passkey
// registered in that wait is not pinned.
func TestEnrolWaitsForTheCockpitToCloseALinkPastItsEnd(t *testing.T) {
	old, k := pk.New(cockpitapi.ApprovalAlgES256), pk.New(cockpitapi.ApprovalAlgEdDSA)
	for _, completes := range []bool{false, true} {
		r := newLinkRun(t)
		r.wait = func() { r.clock = r.clock.Add(10 * time.Second) }
		var secondMadeAt time.Time
		r.srv.createErr = func(n int) error {
			if n == 1 {
				secondMadeAt = r.clock
			}
			return nil
		}
		r.srv.on = func(n int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
			switch {
			case n > 0:
				return completedBy(k, uvFlags)(in)
			case r.clock.Before(expiryOf(in).Add(30 * time.Second)):
				return cockpitapi.EnrolmentOpen, nil // the Cockpit's clock is 30 seconds behind
			case completes:
				return completedBy(old, uvFlags)(in) // registered on the page in that wait
			}
			return cockpitapi.EnrolmentExpired, nil
		}
		r.term.answers = []func() string{enter, func() string { return r.srv.code(1, k) + "\n" }, func() string { return "yes\n" }}
		_, out, err := r.run(t)
		if err != nil {
			t.Fatalf("completes %v: %v\n%s", completes, err, out)
		}
		if strings.Count(out, waitingLine) != 1 {
			t.Errorf("completes %v: the wait is not said once:\n%s", completes, out)
		}
		if secondMadeAt.Before(expiryOf(r.srv.made[0]).Add(30 * time.Second)) {
			t.Errorf("completes %v: the new link was asked for at %s, while the Cockpit still had the old one open", completes, secondMadeAt)
		}
		if completes != strings.Contains(out, "The passkey just made on the phone will not be used") {
			t.Errorf("completes %v: what the terminal says of the passkey:\n%s", completes, out)
		}
		pinnedOnly(t, r.dataDir, k, r.srv.made[1].EnrolmentID)
	}
}

// A Cockpit that still reads the link open the allowance after its end: no new link is offered, the run stops and
// says the two clocks differ, and nothing is pinned.
func TestEnrolStopsWhenTheCockpitKeepsALinkOpenPastTheAllowance(t *testing.T) {
	r := newLinkRun(t)
	polls := 0
	r.wait = func() {
		// The stop comes at the 60th poll (8 minutes and the 2 of the allowance, 10 seconds a poll): a run still
		// polling at the 100th never stops by itself.
		if polls++; polls > 100 {
			t.Fatalf("still polling %s after the link's end: the run does not stop once the allowance has passed", r.clock.Sub(expiryOf(r.srv.made[0])))
		}
		r.clock = r.clock.Add(10 * time.Second)
	}
	r.srv.on = func(int, cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		return cockpitapi.EnrolmentOpen, nil
	}
	r.term.answers = []func() string{enter}
	_, out, err := r.run(t)
	if !errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), "this computer's clock and the Cockpit's differ by more than 2 minutes; check this computer's clock") {
		t.Fatalf("err %v\n%s", err, out)
	}
	if len(r.srv.made) != 1 || strings.Contains(out, "Press Enter") || !r.clock.Before(expiryOf(r.srv.made[0]).Add(EnrolmentClockAllowance+time.Minute)) {
		t.Fatalf("%d enrolments, stopped at %s\n%s", len(r.srv.made), r.clock, out)
	}
	r.unchanged(t, "open past the allowance")
}

// A run-out the Cockpit reports by its own state, before this machine's clock reaches the end, leads to the offer.
func TestEnrolOffersANewLinkWhenTheCockpitSaysExpired(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	r := newLinkRun(t)
	r.srv.on = func(n int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		if n == 0 {
			return cockpitapi.EnrolmentExpired, nil
		}
		return completedBy(k, uvFlags)(in)
	}
	r.term.answers = []func() string{enter, func() string { return r.srv.code(1, k) + "\n" }, func() string { return "yes\n" }}
	_, out, err := r.run(t)
	if err != nil || len(r.srv.made) != 2 || !strings.Contains(out, "The link ran out before a passkey was registered on it") {
		t.Fatalf("err %v, %d enrolments\n%s", err, len(r.srv.made), out)
	}
	pinnedOnly(t, r.dataDir, k, r.srv.made[1].EnrolmentID)
}

// The run stopped (Ctrl-C) while the offer waits for an answer: the Enter that follows makes no new link.
func TestEnrolCancelledAtTheOffer(t *testing.T) {
	r := newLinkRun(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.ctx = ctx
	r.srv.on = func(_ int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		return r.runOut(in)
	}
	r.term.answers = []func() string{func() string { cancel(); return "\n" }}
	_, out, err := r.run(t)
	if !errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), "no new link was made") || len(r.srv.made) != 1 {
		t.Fatalf("err %v, %d enrolments\n%s", err, len(r.srv.made), out)
	}
	r.unchanged(t, "cancelled")
}

// What is typed while the question is being shown is dropped as well (the second drop, after the question is on
// screen): an Enter typed then is not the answer. When that second drop fails, no new link is made.
func TestEnrolDropsWhatIsTypedAsTheQuestionIsShown(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	for _, c := range []struct {
		name     string
		failDrop bool
		fresh    bool
		links    int
	}{
		{"an Enter typed as the question is shown", false, false, 1},
		{"then an Enter typed after", false, true, 2},
		{"the second drop fails", true, true, 1},
	} {
		r := newLinkRun(t)
		r.srv.on = func(n int, in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
			if n > 0 {
				return completedBy(k, uvFlags)(in)
			}
			return r.runOut(in)
		}
		r.said = func(text string) {
			if strings.Contains(text, "Press Enter for a new link") {
				r.term.ahead("\n") // typed between the first drop and the second
			}
		}
		if c.failDrop {
			r.failDrop = func(call int) bool { return call == 2 }
		}
		if c.fresh {
			r.term.answers = []func() string{enter, func() string { return r.srv.code(1, k) + "\n" }, func() string { return "yes\n" }}
		}
		_, out, err := r.run(t)
		if len(r.srv.made) != c.links {
			t.Errorf("%s: %d enrolments, want %d (err %v)\n%s", c.name, len(r.srv.made), c.links, err, out)
		}
		switch {
		case c.links == 2 && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.failDrop && (!errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), "what was typed could not be set aside, so no new link was made")):
			t.Errorf("%s: err %v", c.name, err)
		}
		if c.links == 1 {
			r.unchanged(t, c.name)
		}
	}
}
