package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
)

// renewPageServer is a Cockpit in memory whose first runOut enrolments nobody completes: the first read of one moves
// the test's clock to its end, and a read from then on finds it expired. Every later one is completed by the
// person's passkey, as the enrolment page would.
type renewPageServer struct {
	made   []cockpitapi.EnrolmentIntent
	key    pk.Key
	clock  *time.Time
	runOut int
}

func (p *renewPageServer) CreateEnrolment(_ context.Context, in cockpitapi.EnrolmentIntent) (cockpitapi.Enrolment, error) {
	p.made = append(p.made, in)
	return cockpitapi.Enrolment{EnrolmentIntent: in, State: cockpitapi.EnrolmentOpen}, nil
}

func (p *renewPageServer) GetEnrolment(_ context.Context, id string) (cockpitapi.Enrolment, error) {
	n := len(p.made) - 1
	in := p.made[n]
	if in.EnrolmentID != id {
		return cockpitapi.Enrolment{}, os.ErrNotExist
	}
	if n < p.runOut {
		exp, _ := time.Parse(time.RFC3339, in.ExpiresAt)
		if !p.clock.Before(exp) {
			return cockpitapi.Enrolment{EnrolmentIntent: in, State: cockpitapi.EnrolmentExpired}, nil
		}
		*p.clock = exp
		return cockpitapi.Enrolment{EnrolmentIntent: in, State: cockpitapi.EnrolmentOpen}, nil
	}
	reg, _ := base64.RawURLEncoding.DecodeString(in.RegChallenge)
	pop, _ := base64.RawURLEncoding.DecodeString(in.PopChallenge)
	c := p.key.Complete(reg, pop, cliCockpitURL, "cockpit.example.test", pk.FlagUP|pk.FlagUV)
	return cockpitapi.Enrolment{EnrolmentIntent: in, State: cockpitapi.EnrolmentCompleted, Completion: &c}, nil
}

func (p *renewPageServer) code() string {
	reg, _ := base64.RawURLEncoding.DecodeString(p.made[len(p.made)-1].RegChallenge)
	var ch [32]byte
	copy(ch[:], reg)
	return approvals.EnrolmentCode(ch, p.key.SPKI)
}

// personTypingWithDiscard is personTyping on a terminal whose typed-ahead input can be dropped, as stdinGate's is.
func personTypingWithDiscard(answers ...func() string) (humanGate, *int) {
	term := &typedInTurn{answers: answers}
	discards := 0
	g := humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: term, discard: func() error {
		discards++
		term.cur = nil
		return nil
	}}
	return g, &discards
}

// on with trust written and the link running out: when the person stops at the offer (no, or the end of input) on
// exits non-zero and reports trust switched on and no phone; when they press Enter, the new link completes and on
// finishes. on has no code of its own for this: it goes through enroll, whose gate drops what was typed ahead.
func TestApprovalsOnLinkRunsOut(t *testing.T) {
	for _, c := range []struct {
		name  string
		offer []func() string // what the person types from the offer on
		ok    bool
	}{
		{"no", []func() string{says("no")}, false},
		{"end of input", nil, false},
		{"Enter, then the new link", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			data := t.TempDir()
			clock := time.Date(2026, 12, 22, 21, 1, 1, 0, time.UTC)
			srv := &renewPageServer{key: pk.New(cockpitapi.ApprovalAlgES256), clock: &clock, runOut: 1}
			offer := c.offer
			if c.ok {
				offer = []func() string{says(""), srv.code, says("yes")}
			}
			gate, discards := personTypingWithDiscard(append([]func() string{says("git-force-push"), says("yes")}, offer...)...)
			var stdout, stderr bytes.Buffer
			calls := 0
			now := func() time.Time { return clock }
			code := runApprovalsOn(nil, data, gate, now, time.Millisecond, fixedCockpit(srv, &calls), linkCode{}, &stdout, &stderr)
			tr, err := approvals.LoadTrust(data)
			if err != nil || !tr.Enabled || !tr.HasRule("git-force-push") {
				t.Fatalf("trust %+v %v", tr, err)
			}
			if *discards != 2 || !strings.Contains(stderr.String(), "The link ran out before a passkey was registered on it, so nothing was pinned.\nPress Enter for a new link, or type no to stop: ") {
				t.Fatalf("%d discards; no offer:\n%s", *discards, stderr.String())
			}
			if !c.ok {
				for _, want := range []string{
					"\nopskit approvals enroll: the enrollment expired before a passkey was registered, and no new link was made; nothing was pinned\n",
					"opskit approvals on stopped. In place now:\n  phone approval: switched on (rules: git-force-push)\n  enrolled phones: none\n",
					"Run opskit approvals on again to enroll one, or opskit approvals off to switch it off.",
				} {
					if !strings.Contains(stderr.String(), want) {
						t.Errorf("stderr does not hold %q:\n%s", want, stderr.String())
					}
				}
				if code != 1 || len(srv.made) != 1 || len(tr.UsableCredentials()) != 0 || strings.Contains(stdout.String(), "Next: run opskit approvals test") {
					t.Fatalf("exit %d, %d enrolments, %d phones\n%s", code, len(srv.made), len(tr.UsableCredentials()), stdout.String())
				}
				return
			}
			if code != 0 || len(srv.made) != 2 || len(tr.UsableCredentials()) != 1 || tr.UsableCredentials()[0].EnrolmentID != srv.made[1].EnrolmentID {
				t.Fatalf("exit %d, %d enrolments, phones %+v\n%s", code, len(srv.made), tr.UsableCredentials(), stderr.String())
			}
			if strings.Contains(stderr.String(), "stopped") || !strings.Contains(stdout.String(), "pinned passkey \"phone\"") || !strings.Contains(stdout.String(), "Next: run opskit approvals test.") {
				t.Fatalf("on's report after a renewal:\n%s\n%s", stdout.String(), stderr.String())
			}
			// The time the line names is this computer's (time.Local), which a test does not assume.
			if strings.Count(stderr.String(), "This link works for 8 minutes, until ") != 2 || strings.Count(stderr.String(), "register a passkey:\n  "+cliCockpitURL+"/approvals/enrol/") != 2 {
				t.Fatalf("both links are not shown:\n%s", stderr.String())
			}
		})
	}
}

// The gate of a command whose standard input is a file can drop what was typed ahead on it; a reader that is not a
// file cannot, so no new link is offered on it.
func TestStdinGateDiscard(t *testing.T) {
	if g := stdinGate(strings.NewReader("")); g.discard != nil {
		t.Fatal("a reader that is not a file got a discard")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "in.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g := stdinGate(f)
	if g.discard == nil {
		t.Fatal("a file got no discard")
	}
	if err := g.discard(); err == nil {
		t.Fatal("a file is not a terminal, and dropping its typed-ahead input must fail")
	}
}

// The help says how long a link works, from the same constant the flow uses.
func TestApprovalsUsageSaysTheLinkLength(t *testing.T) {
	want := "works for " + strconv.Itoa(int(approvals.EnrolmentTTL/time.Minute)) + " minutes, and when it runs out"
	if text := approvalsUsageText(); !strings.Contains(text, want) || strings.Contains(text, "%!") || approvals.EnrolmentTTL != 8*time.Minute {
		t.Fatalf("the usage text does not hold %q:\n%s", want, text)
	}
}
