package hermes_test

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
)

func TestWakeAdapterKindAndAvailability(t *testing.T) {
	ctx := context.Background()
	wk := hermes.NewWakeAdapter()
	if wk.Kind() != "hermes" {
		t.Fatalf("Kind() = %q, want hermes", wk.Kind())
	}

	wk.LookPath = func(bin string) (string, error) {
		if bin == "hermes" {
			return "/usr/local/bin/hermes", nil
		}
		return "", errors.New("missing")
	}
	if !wk.Available(ctx) {
		t.Fatal("expected Available() == true")
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if wk.Available(cancelled) {
		t.Fatal("expected Available() == false on cancelled ctx")
	}

	wk.LookPath = func(string) (string, error) { return "", errors.New("missing") }
	if wk.Available(ctx) {
		t.Fatal("expected Available() == false when binary missing")
	}
}

func TestWakeRichTargetStdinMode(t *testing.T) {
	ctx := context.Background()
	wk := hermes.NewWakeAdapter()
	wk.LookPath = func(string) (string, error) { return "/usr/local/bin/hermes", nil }

	var gotBin string
	var gotArgs []string
	var gotStdin string
	var gotDir string
	wk.Runner = func(_ context.Context, bin string, args []string, stdin io.Reader, dir string) ([]byte, error) {
		gotBin = bin
		gotArgs = append([]string(nil), args...)
		gotDir = dir
		if stdin != nil {
			b, err := io.ReadAll(stdin)
			if err != nil {
				return nil, err
			}
			gotStdin = string(b)
		}
		return []byte("sent"), nil
	}

	largeMsg := strings.Repeat("x", 30000) + "\nline2"
	res, err := wk.WakeRich(ctx, harness.WakePayload{
		Runtime:    "hermes",
		Target:     "ops-room.1_dev",
		Message:    largeMsg,
		WorkingDir: "/tmp/repo",
	})
	if err != nil {
		t.Fatalf("WakeRich() err = %v", err)
	}
	if !res.OK || res.Status != "completed" || res.Said != "sent" {
		t.Fatalf("unexpected WakeResult: %+v", res)
	}
	if gotBin != "/usr/local/bin/hermes" {
		t.Fatalf("bin = %q", gotBin)
	}
	wantArgs := []string{"send", "-t", "ops-room.1_dev", "-f", "-"}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
	}
	if gotStdin != largeMsg {
		t.Fatalf("stdin len = %d, want %d", len(gotStdin), len(largeMsg))
	}
	if gotDir != "/tmp/repo" {
		t.Fatalf("dir = %q, want /tmp/repo", gotDir)
	}
}

func TestWakeRichProfileCLIArgModeAndFlagInjectionBarrier(t *testing.T) {
	ctx := context.Background()
	wk := hermes.NewWakeAdapter()
	wk.LookPath = func(string) (string, error) { return "/usr/local/bin/hermes", nil }

	var gotArgs []string
	wk.Runner = func(_ context.Context, _ string, args []string, stdin io.Reader, _ string) ([]byte, error) {
		if stdin != nil {
			t.Fatal("expected nil stdin when Target is empty")
		}
		gotArgs = append([]string(nil), args...)
		return []byte(`{"ok":true,"status":"completed","said":"done"}`), nil
	}

	msg := "--exec rm -rf /"
	if err := wk.Wake(ctx, harness.WakePayload{
		Profile: "dev_profile.1-a",
		Message: msg,
	}); err != nil {
		t.Fatalf("Wake() err = %v", err)
	}

	wantWithProfile := []string{"-p", "dev_profile.1-a", "--accept-hooks", "-z", "--", msg}
	if !reflect.DeepEqual(gotArgs, wantWithProfile) {
		t.Fatalf("args with profile = %v, want %v", gotArgs, wantWithProfile)
	}

	if err := wk.Wake(ctx, harness.WakePayload{Message: "hello"}); err != nil {
		t.Fatalf("Wake() without profile err = %v", err)
	}
	wantNoProfile := []string{"--accept-hooks", "-z", "--", "hello"}
	if !reflect.DeepEqual(gotArgs, wantNoProfile) {
		t.Fatalf("args without profile = %v, want %v", gotArgs, wantNoProfile)
	}
}

func TestWakeOversizedCLIArgRejected(t *testing.T) {
	ctx := context.Background()
	wk := hermes.NewWakeAdapter()
	wk.LookPath = func(string) (string, error) { return "/usr/local/bin/hermes", nil }
	wk.Runner = func(_ context.Context, _ string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		t.Fatal("runner must not be invoked when CLI arg exceeds 24000 bytes")
		return nil, nil
	}

	if _, err := wk.WakeRich(ctx, harness.WakePayload{
		Profile: "ops",
		Message: strings.Repeat("a", 24001),
	}); err == nil {
		t.Fatal("expected error for >24000 byte CLI arg message")
	}

	wk.Runner = func(_ context.Context, _ string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		return []byte("ok"), nil
	}
	if _, err := wk.WakeRich(ctx, harness.WakePayload{
		Profile: "ops",
		Message: strings.Repeat("a", 24000),
	}); err != nil {
		t.Fatalf("expected exactly 24000 bytes to succeed, got %v", err)
	}
}

func TestWakeIdentifierValidation(t *testing.T) {
	ctx := context.Background()
	wk := hermes.NewWakeAdapter()
	wk.LookPath = func(string) (string, error) { return "/usr/local/bin/hermes", nil }
	wk.Runner = func(_ context.Context, _ string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		t.Fatal("runner must not be called on invalid identifiers")
		return nil, nil
	}

	badIDs := []string{
		"-flag",
		"--help",
		"has space",
		"a/b",
		`a\b`,
		"../escape",
		".leadingdot",
		"_leadingunderscore",
		strings.Repeat("a", 65),
		"semi;colon",
	}

	for _, bad := range badIDs {
		if _, err := wk.WakeRich(ctx, harness.WakePayload{Profile: bad, Message: "hi"}); err == nil {
			t.Fatalf("expected invalid profile %q to be rejected", bad)
		}
		if _, err := wk.WakeRich(ctx, harness.WakePayload{Target: bad, Message: "hi"}); err == nil {
			t.Fatalf("expected invalid target %q to be rejected", bad)
		}
	}
}

func TestWakeErrorAndDLPScrubbing(t *testing.T) {
	ctx := context.Background()
	wk := hermes.NewWakeAdapter()
	wk.LookPath = func(string) (string, error) { return "/usr/local/bin/hermes", nil }
	fakeTok := "sk-" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234"

	wk.Runner = func(_ context.Context, _ string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		return []byte("failed token=" + fakeTok), errors.New("exit 1")
	}
	res, err := wk.WakeRich(ctx, harness.WakePayload{Message: "ping"})
	if err == nil || res.OK {
		t.Fatalf("expected failure, got res=%+v err=%v", res, err)
	}
	if strings.Contains(err.Error(), fakeTok) || strings.Contains(res.Reason, fakeTok) {
		t.Fatalf("secret leaked in error/reason: err=%v reason=%q", err, res.Reason)
	}

	wk.Runner = func(_ context.Context, _ string, _ []string, _ io.Reader, _ string) ([]byte, error) {
		return []byte(`{"ok":false,"status":"failed","reason":"blocked"}`), nil
	}
	if err := wk.Wake(ctx, harness.WakePayload{Message: "ping"}); err == nil {
		t.Fatal("expected Wake() error when ok=false in JSON response")
	}
}
