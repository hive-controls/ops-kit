package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestSyncRefusesPrivateTextIntoTrackedPublicFile drives the CLI: a public repository whose
// tracked AGENTS.md would receive an overlay rule. --dry-run shows the row and exits 0, --check and
// sync exit 1 with sync_refused and write nothing, and the one edit the message names clears it.
func TestSyncRefusesPrivateTextIntoTrackedPublicFile(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	ovDir := filepath.Join(tmp, "private-overlay")
	repo := filepath.Join(tmp, "pubrepo")
	for _, d := range []string{home, cfgDir, dataDir, filepath.Join(ovDir, "rules"), repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("OPSKIT_CONFIG_DIR", cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)

	write := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	const secret = "Private marker: this sentence must never reach a public file."
	write(filepath.Join(cfgDir, "profile.yaml"), "version: 1\noverlays:\n  - name: private-overlay\n    path: "+ovDir+"\nharnesses:\n  claude:\n    enabled: true\n")
	write(filepath.Join(ovDir, "rules", "private.md"), "# Overlay Rule\n\n"+secret+"\n")
	write(filepath.Join(repo, ".opskit.yaml"), "version: 1\nprofile: standard\npublic_repo: true\n")
	write(filepath.Join(repo, "AGENTS.md"), "# Project\n")
	git("init", "-q")
	git("add", "--", ".opskit.yaml", "AGENTS.md")

	agentsUnchanged := func(step string) {
		t.Helper()
		got, _ := os.ReadFile(filepath.Join(repo, "AGENTS.md"))
		if string(got) != "# Project\n" {
			t.Fatalf("%s wrote AGENTS.md:\n%s", step, got)
		}
	}

	// --dry-run: the row is shown, exit 0 (a preview), nothing written.
	var out, errOut bytes.Buffer
	if code := run([]string{"sync", "--repo", repo, "--repo-only", "--dry-run"}, &out, &errOut); code != 0 {
		t.Fatalf("sync --dry-run = %d, want 0\n%s%s", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "refuse_private") || !strings.Contains(out.String(), "refused=1") {
		t.Fatalf("dry-run does not show the refusal:\n%s", out.String())
	}
	agentsUnchanged("--dry-run")

	// --check --json: exit 1, error code sync_refused, the hint is the fix.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"sync", "--repo", repo, "--repo-only", "--check", "--json"}, &out, &errOut); code != 1 {
		t.Fatalf("sync --check = %d, want 1\n%s%s", code, out.String(), errOut.String())
	}
	var env struct {
		OK    bool `json:"ok"`
		Error struct {
			Code string `json:"code"`
			Hint string `json:"hint"`
		} `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v\n%s", err, out.String())
	}
	if env.OK || env.Error.Code != "sync_refused" || !strings.Contains(env.Error.Hint, "preserve_paths") {
		t.Fatalf("unexpected --check envelope: %+v", env)
	}
	agentsUnchanged("--check")

	// sync: exit 1, stderr names the file, what it protects and the fix; AGENTS.md untouched.
	out.Reset()
	errOut.Reset()
	if code := run([]string{"sync", "--repo", repo, "--repo-only"}, &out, &errOut); code != 1 {
		t.Fatalf("sync = %d, want 1\n%s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"AGENTS.md", "public_repo: true", "would publish that text", "add AGENTS.md to preserve_paths"} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("stderr lacks %q:\n%s", want, errOut.String())
		}
	}
	agentsUnchanged("sync")

	// The one-step fix: list AGENTS.md under preserve_paths. sync then succeeds and the private
	// rule goes to the untracked CLAUDE.local.md only.
	write(filepath.Join(repo, ".opskit.yaml"), "version: 1\nprofile: standard\npublic_repo: true\npreserve_paths:\n  - AGENTS.md\n")
	out.Reset()
	errOut.Reset()
	if code := run([]string{"sync", "--repo", repo, "--repo-only"}, &out, &errOut); code != 0 {
		t.Fatalf("sync after the fix = %d, want 0\n%s%s", code, out.String(), errOut.String())
	}
	agentsUnchanged("sync after the fix")
	if got, _ := os.ReadFile(filepath.Join(repo, "CLAUDE.local.md")); !strings.Contains(string(got), secret) {
		t.Fatalf("rules did not reach CLAUDE.local.md:\n%s", got)
	}
}
