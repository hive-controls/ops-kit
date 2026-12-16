package cockpit_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/hive-controls/ops-kit/internal/cockpit"
)

func envClient(env map[string]string) *cockpit.Client {
	return cockpit.NewClient(cockpit.Config{APIURL: "http://127.0.0.1:1",
		EnvLookup: func(k string) (string, bool) { v, ok := env[k]; return v, ok }})
}

func TestMachineStreamAuthRefusals(t *testing.T) {
	ctx := context.Background()
	env := map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "tok-1"}
	// A bare machine auth is what NewStreamAuth returns once the side-by-side
	// fallback is deleted; with no admin token configured it behaves the same now.
	a := cockpit.NewStreamAuth(envClient(env))
	kind, tok, err := a.Current(ctx)
	if err != nil || kind != cockpit.StreamCredentialMachine || tok != "tok-1" {
		t.Fatalf("Current = %q, %q, %v", kind, tok, err)
	}
	// 401 with an unchanged token: nothing to retry.
	if got := a.Rejected(ctx, http.StatusUnauthorized); got != cockpit.StreamAuthGiveUp {
		t.Fatalf("a 401 that refreshes to the same token = %v, want give up", got)
	}

	env["OPSKIT_COCKPIT_INGEST_TOKEN"] = "tok-1"
	a = cockpit.NewStreamAuth(envClient(env))
	_, _, _ = a.Current(ctx)
	env["OPSKIT_COCKPIT_INGEST_TOKEN"] = "tok-2"
	if got := a.Rejected(ctx, http.StatusUnauthorized); got != cockpit.StreamAuthRetry {
		t.Fatalf("a 401 that refreshes to a new token = %v, want retry", got)
	}
	if _, tok, _ := a.Current(ctx); tok != "tok-2" {
		t.Fatalf("token after refresh = %q, want tok-2", tok)
	}
	env["OPSKIT_COCKPIT_INGEST_TOKEN"] = "tok-3"
	if got := a.Rejected(ctx, http.StatusUnauthorized); got != cockpit.StreamAuthGiveUp {
		t.Fatalf("a second 401 without an accepted request in between = %v, want give up (refresh once)", got)
	}

	// An accepted request restores the one refresh.
	a.Accepted()
	env["OPSKIT_COCKPIT_INGEST_TOKEN"] = "tok-4"
	if got := a.Rejected(ctx, http.StatusUnauthorized); got != cockpit.StreamAuthRetry {
		t.Fatalf("a 401 after an accepted request = %v, want retry", got)
	}

	// A 403 is a tier refusal: refreshing cannot help.
	b := cockpit.NewStreamAuth(envClient(map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "tok-1"}))
	_, _, _ = b.Current(ctx)
	if got := b.Rejected(ctx, http.StatusForbidden); got != cockpit.StreamAuthGiveUp {
		t.Fatalf("a 403 = %v, want give up", got)
	}
}

func TestStreamAuthWithoutAnyCredential(t *testing.T) {
	c := envClient(map[string]string{})
	a := cockpit.NewStreamAuth(c)
	if _, _, err := a.Current(context.Background()); err == nil {
		t.Fatal("a credential resolved from nothing")
	}
	if a.Configured() {
		t.Fatal("Configured() = true with no reference set")
	}
	if _, ok := cockpit.StreamCredential(context.Background(), c); ok {
		t.Fatal("StreamCredential reports a usable credential")
	}
	configured := cockpit.NewClient(cockpit.Config{APIURL: "http://127.0.0.1:1", IngestTokenRef: "file:/nonexistent/x"})
	if !cockpit.NewStreamAuth(configured).Configured() {
		t.Fatal("Configured() = false with ingest_token_ref set")
	}
}

func TestStreamCredentialPrefersTheMachineToken(t *testing.T) {
	c := envClient(map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "m", "OPSKIT_COCKPIT_ADMIN_TOKEN": "a"})
	if kind, ok := cockpit.StreamCredential(context.Background(), c); !ok || kind != cockpit.StreamCredentialMachine {
		t.Fatalf("StreamCredential = %q, %v; want machine", kind, ok)
	}
}
