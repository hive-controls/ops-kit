package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/paths"
)

type busRoundTripFunc func(*http.Request) (*http.Response, error)

func (f busRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCLIBusSendAndInboxOfflineFailClosedAndFleet(t *testing.T) {
	t.Parallel()

	base := t.TempDir()
	homeDir := filepath.Join(base, "home")
	cfgDir := filepath.Join(base, "cfg")
	dataDir := filepath.Join(base, "data")
	nonGitCWD := filepath.Join(base, "non-git-home")
	for _, d := range []string{homeDir, cfgDir, dataDir, nonGitCWD} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res := paths.Resolver{
		GOOS:    runtime.GOOS,
		HomeDir: func() (string, error) { return homeDir, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return cfgDir, true
			case "OPSKIT_DATA_DIR":
				return dataDir, true
			default:
				return "", false
			}
		},
	}

	emptyEnv := func(string) (string, bool) { return "", false }
	nonGitWD := func() (string, error) { return nonGitCWD, nil }

	// Fail closed outside git repo without --from-project or --repo.
	var out, errBuf bytes.Buffer
	if code := runBusWithDeps([]string{"send", "--to-project", "target-app", "--subject", "No sender"}, nil, &out, &errBuf, res, emptyEnv, nonGitWD, nil); code == 0 {
		t.Fatalf("expected non-zero exit outside git repo without --from-project, stdout=%s stderr=%s", out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "from_project") {
		t.Fatalf("expected clear from_project error, got: %s", errBuf.String())
	}

	// Conflicting --to-project and --to rejected with usage code 2.
	out.Reset()
	errBuf.Reset()
	if code := runBusWithDeps([]string{"send", "--to-project", "a", "--to", "b", "--from-project", "ops-kit", "--subject", "Mismatch"}, nil, &out, &errBuf, res, emptyEnv, nonGitWD, nil); code != 2 {
		t.Fatalf("expected exit 2 on mismatched --to-project/--to, got %d (%s)", code, errBuf.String())
	}

	// Mutually exclusive --body and --body-file rejected with exit 2.
	out.Reset()
	errBuf.Reset()
	if code := runBusWithDeps([]string{"send", "--to-project", "target-app", "--from-project", "ops-kit", "--subject", "Bad", "--body", "hi", "--body-file", "-"}, nil, &out, &errBuf, res, emptyEnv, nonGitWD, nil); code != 2 {
		t.Fatalf("expected exit 2 for --body + --body-file, got %d (%s)", code, errBuf.String())
	}

	// Offline send using explicit --repo git remote slug + inbox --json round-trip.
	repoDir := filepath.Join(base, "local-checkout")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"init"},
		{"remote", "add", "origin", "https://github.com/hive-controls/ops-kit.git"},
	} {
		cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
		if cmdOut, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(cmdOut))
		}
	}

	out.Reset()
	errBuf.Reset()
	if code := runBusWithDeps([]string{
		"send",
		"--to", "target-app",
		"--repo", repoDir,
		"--subject", "Offline CLI message",
		"--body", "Body text",
		"--json",
	}, nil, &out, &errBuf, res, emptyEnv, nonGitWD, nil); code != 0 {
		t.Fatalf("offline send failed (%d): %s", code, errBuf.String())
	}
	var sendRes bus.SendResult
	if err := unmarshalEnvelopeData(out.Bytes(), &sendRes); err != nil {
		t.Fatalf("decode send JSON: %v\n%s", err, out.String())
	}
	if sendRes.Message.FromProject != "ops-kit" || sendRes.Delivery != "LOCAL-ONLY" {
		t.Fatalf("unexpected send result: %+v", sendRes)
	}

	// Offline --require-fleet MUST exit 3 while persisting locally and printing status.
	bodyPath := filepath.Join(base, "nightly-digest.md")
	if err := os.WriteFile(bodyPath, []byte("line1\nline2 from file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runBusWithDeps([]string{
		"send",
		"--to", "target-app",
		"--repo", repoDir,
		"--subject", "Require fleet fail",
		"--body-file", bodyPath,
		"--require-fleet",
		"--json",
	}, nil, &out, &errBuf, res, emptyEnv, nonGitWD, nil); code != 3 {
		t.Fatalf("expected exit 3 for offline --require-fleet, got %d (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	var reqFailRes bus.SendResult
	if err := unmarshalEnvelopeData(out.Bytes(), &reqFailRes); err != nil || reqFailRes.Message.Body != "line1\nline2 from file\n" || reqFailRes.Synced {
		t.Fatalf("unexpected --require-fleet offline JSON (%v): %+v", err, reqFailRes)
	}

	// Verify inbox reads local message in text mode.
	out.Reset()
	errBuf.Reset()
	if code := runBusWithDeps([]string{"inbox", "--project", "target-app"}, nil, &out, &errBuf, res, emptyEnv, nonGitWD, nil); code != 0 {
		t.Fatalf("offline inbox failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Offline CLI message") || !strings.Contains(out.String(), "from:ops-kit") {
		t.Fatalf("unexpected inbox text:\n%s", out.String())
	}

	// Online Cockpit send & inbox via fake http.RoundTripper (also redelivers prior offline row!).
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\ndefault_profile: standard\ncockpit:\n  api_url: http://127.0.0.1:8090\n  ingest_url: http://127.0.0.1:8091\n  machine_id: test-machine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fleetEnv := func(k string) (string, bool) {
		if k == "OPSKIT_COCKPIT_READ_TOKEN" || k == "OPSKIT_COCKPIT_INGEST_TOKEN" {
			return "tok", true
		}
		return "", false
	}
	var pushed int
	storedEnvs := []map[string]any{{
		"id":           "fleet-msg-1",
		"from_project": "peer-service",
		"to_project":   "target-app",
		"kind":         "note",
		"subject":      "Fleet incoming",
		"created_at":   "2099-01-02T00:00:00Z",
		"status":       "unread",
	}}
	httpClient := &http.Client{Transport: busRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/bus/messages":
			pushed++
			var batch []map[string]any
			if r.Body != nil {
				raw, _ := io.ReadAll(r.Body)
				if json.Unmarshal(raw, &batch) == nil {
					for _, env := range batch {
						if _, ok := env["status"]; !ok {
							env["status"] = "unread"
						}
						storedEnvs = append(storedEnvs, env)
					}
				}
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			}, nil
		case r.Method == http.MethodGet && r.URL.Path == "/v1/bus/messages":
			payload, _ := json.Marshal(map[string]any{"messages": storedEnvs})
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(bytes.NewReader(payload)),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"error":"not found"}`)),
			}, nil
		}
	})}

	gitWD := func() (string, error) { return repoDir, nil }
	out.Reset()
	errBuf.Reset()
	if code := runBusWithDeps([]string{
		"send",
		"--to-project", "target-app",
		"--subject", "Online CLI message",
		"--body-file", "-",
		"--require-fleet",
	}, strings.NewReader("stdin multiline\nbody content"), &out, &errBuf, res, fleetEnv, gitWD, httpClient); code != 0 {
		t.Fatalf("online send with --body-file - and --require-fleet failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "FLEET-OK") || pushed == 0 {
		t.Fatalf("expected FLEET-OK and Cockpit POST, got %q (pushed=%d)", out.String(), pushed)
	}

	out.Reset()
	errBuf.Reset()
	if code := runBusWithDeps([]string{"inbox", "--project", "target-app", "--json"}, nil, &out, &errBuf, res, fleetEnv, gitWD, httpClient); code != 0 {
		t.Fatalf("online inbox --json failed (%d): %s", code, errBuf.String())
	}
	var inboxRes bus.InboxResult
	if err := unmarshalEnvelopeData(out.Bytes(), &inboxRes); err != nil {
		t.Fatalf("decode inbox JSON: %v\n%s", err, out.String())
	}
	if len(inboxRes.Headers) < 3 {
		t.Fatalf("expected 3 merged messages (2 local + 1 fleet), got %d (%+v)", len(inboxRes.Headers), inboxRes.Headers)
	}
}
