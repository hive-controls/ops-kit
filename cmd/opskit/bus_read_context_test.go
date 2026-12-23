package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/store"
)

// seedLocalBusMessage puts one message for repo-a in fx's local store, as bus send leaves it when the Cockpit did not
// take it.
func (fx *readFx) seedLocalBusMessage(id string) {
	fx.t.Helper()
	msgPath, _ := fx.res.MessagesDBPath()
	ms, err := store.OpenMessageStore(msgPath)
	if err != nil {
		fx.t.Fatal(err)
	}
	defer func() { _ = ms.Close() }()
	if _, err := ms.Send(context.Background(), store.Message{ID: id, FromProject: "ops-kit", ToProject: "repo-a", Subject: "Hello", Body: "body text", CreatedAt: "2026-01-01T00:00:00Z"}); err != nil {
		fx.t.Fatal(err)
	}
}

// withBusReadContext replaces busReadContext for one test. The tests that call it do not run in parallel: the
// parallel tests of the package, which also run bus verbs, start only after them.
func withBusReadContext(t *testing.T, parent func() context.Context, prep time.Duration) {
	t.Helper()
	saved := busReadContext
	t.Cleanup(func() { busReadContext = saved })
	if parent != nil {
		busReadContext.parent = parent
	}
	if prep > 0 {
		busReadContext.prep = prep
	}
}

// hungCockpit points fx at a Cockpit that never answers: each request waits until its own context ends.
func (fx *readFx) hungCockpit() (func(string) (string, bool), *deadlineTransport) {
	env := fx.withCockpit(func(http.ResponseWriter, *http.Request) {})
	rec := &deadlineTransport{}
	fx.http = &http.Client{Transport: rec}
	return env, rec
}

// The work before the read (opening the store, finding the project) took all but a moment of the verb's budget,
// less than the read deadline, and the Cockpit never answers. bus get and bus inbox still answer from the local
// store: each Cockpit call is ended by its own deadline, counted from the verb's start, and the local read does not
// share it. The test shortens the budget instead of making the machine slow, and reads what the code decided (the
// exit, the message, each call's deadline and what ended it), not how long it took.
func TestBusReadsAnswerLocallyWhateverTheWorkBeforeTheReadCost(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: bus get and bus inbox answer locally whatever the work before the read cost (waits for each deadline)")
	}
	withBusReadContext(t, nil, time.Millisecond)

	t.Run("bus get", func(t *testing.T) {
		fx := newReadFx(t)
		fx.seedLocalBusMessage("local-msg-0001")
		env, rec := fx.hungCockpit()
		before := time.Now()
		res := fx.bus(env, "get", "local-msg-0001", "--project", "repo-a", "--json")
		if res.code != 0 || !res.env.OK || !strings.Contains(string(res.env.Data), "local-msg-0001") {
			t.Fatalf("bus get must answer a local id from the local store: exit %d\n%s\n%s", res.code, res.stdout, res.err)
		}
		wantCallsEndedByDeadline(t, "bus get", rec.sentCalls(), 1, before, cockpit.DefaultReadTimeout)
	})

	t.Run("bus inbox", func(t *testing.T) {
		fx := newReadFx(t)
		fx.seedLocalBusMessage("local-msg-0001")
		env, rec := fx.hungCockpit()
		before := time.Now()
		res := fx.bus(env, "inbox", "--project", "repo-a", "--json")
		var data struct {
			Messages []struct{ ID string } `json:"messages"`
		}
		if res.code != 0 || !res.env.OK || json.Unmarshal(res.env.Data, &data) != nil || len(data.Messages) != 1 || data.Messages[0].ID != "local-msg-0001" {
			t.Fatalf("bus inbox must list the local message: exit %d\n%s\n%s", res.code, res.stdout, res.err)
		}
		// One Cockpit call, the list, ended by the inbox's own Cockpit deadline.
		wantCallsEndedByDeadline(t, "bus inbox", rec.sentCalls(), 1, before, busInboxFleetTimeout)
	})
}

// wantCallsEndedByDeadline is wantDeadlines, and each call was ended by its deadline, not by an answer or a cancel.
func wantCallsEndedByDeadline(t *testing.T, what string, calls []sentCall, n int, before time.Time, timeout time.Duration) {
	t.Helper()
	wantDeadlines(t, what, calls, n, before, timeout)
	for _, c := range calls {
		if !errors.Is(c.ended, context.DeadlineExceeded) {
			t.Fatalf("%s: the call to %s was ended by %v, want its deadline", what, c.path, c.ended)
		}
	}
}

// Control: the read does not outlive the person's cancellation. With the parent context canceled, bus get and bus
// inbox stop instead of waiting for the Cockpit's deadline, and no call to the Cockpit ends any other way.
func TestBusReadsStopWhenTheParentContextIsCanceled(t *testing.T) {
	canceled := func() context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}
	withBusReadContext(t, canceled, 0)

	for name, args := range map[string][]string{
		"bus get":   {"get", "local-msg-0001", "--project", "repo-a", "--json"},
		"bus inbox": {"inbox", "--project", "repo-a", "--json"},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newReadFx(t)
			fx.seedLocalBusMessage("local-msg-0001")
			env, rec := fx.hungCockpit()
			res := fx.bus(env, args...)
			if res.code == 0 || res.env.OK || res.env.Error == nil || !strings.Contains(res.env.Error.Message, context.Canceled.Error()) {
				t.Fatalf("%s must stop on the canceled parent: exit %d\n%s\n%s", name, res.code, res.stdout, res.err)
			}
			for _, c := range rec.sentCalls() {
				if !errors.Is(c.ended, context.Canceled) {
					t.Fatalf("%s: the call to %s was ended by %v, want the parent's cancel", name, c.path, c.ended)
				}
			}
		})
	}
}
