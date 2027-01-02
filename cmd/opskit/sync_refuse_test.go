package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/repos"
)

// The commands' guard asks git with its bound lifted in this package's tests: no result here may
// depend on how fast this machine starts git (the bound's own path is proven in internal/syncer
// with a fake git).
func init() {
	guardGit = func() repos.Git { return repos.NewGit(2 * time.Minute) }
}

// refuseCLIFixture is a public repository whose tracked AGENTS.md would receive private rules,
// with a config folder, data folder and home of its own; git reads no global or system config.
type refuseCLIFixture struct {
	t                        *testing.T
	tmp, home, cfgDir, ovDir string
	repo                     string
}

const refuseSecret = "Private marker: this sentence must never reach a public file."

func newRefuseCLIFixture(t *testing.T, overlayRule bool) *refuseCLIFixture {
	t.Helper()
	tmp := t.TempDir()
	f := &refuseCLIFixture{t: t, tmp: tmp, home: filepath.Join(tmp, "home"), cfgDir: filepath.Join(tmp, "cfg"),
		ovDir: filepath.Join(tmp, "private-overlay"), repo: filepath.Join(tmp, "pubrepo")}
	dataDir := filepath.Join(tmp, "data")
	for _, d := range []string{f.home, f.cfgDir, dataDir, filepath.Join(f.ovDir, "rules"), f.repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	gitCfg := filepath.Join(tmp, "gitconfig")
	f.write(gitCfg, "")
	t.Setenv("GIT_CONFIG_GLOBAL", gitCfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("HOME", f.home)
	t.Setenv("USERPROFILE", f.home)
	t.Setenv("OPSKIT_CONFIG_DIR", f.cfgDir)
	t.Setenv("OPSKIT_DATA_DIR", dataDir)
	f.write(filepath.Join(f.cfgDir, "profile.yaml"), "version: 1\noverlays:\n  - name: private-overlay\n    path: "+f.ovDir+"\nharnesses:\n  claude:\n    enabled: true\n")
	if overlayRule {
		f.write(filepath.Join(f.ovDir, "rules", "private.md"), "# Overlay Rule\n\n"+refuseSecret+"\n")
	}
	f.write(filepath.Join(f.repo, ".opskit.yaml"), "version: 1\nprofile: standard\npublic_repo: true\n")
	f.write(filepath.Join(f.repo, "AGENTS.md"), "# Project\n")
	f.git("init", "-q")
	f.git("add", "--", ".opskit.yaml", "AGENTS.md")
	return f
}

func (f *refuseCLIFixture) write(p, body string) {
	f.t.Helper()
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *refuseCLIFixture) git(args ...string) {
	f.t.Helper()
	if out, err := exec.Command("git", append([]string{"-C", f.repo}, args...)...).CombinedOutput(); err != nil {
		f.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// agentsUnchanged fails when step wrote the tracked AGENTS.md.
func (f *refuseCLIFixture) agentsUnchanged(step string) {
	f.t.Helper()
	got, _ := os.ReadFile(filepath.Join(f.repo, "AGENTS.md"))
	if string(got) != "# Project\n" {
		f.t.Fatalf("%s wrote AGENTS.md:\n%s", step, got)
	}
}

// TestSyncRefusesPrivateTextIntoTrackedPublicFile drives the CLI: a public repository whose
// tracked AGENTS.md would receive an overlay rule. --dry-run shows the row and exits 0, --check and
// sync exit 1 with sync_refused and write nothing, and the one edit the message names clears it.
func TestSyncRefusesPrivateTextIntoTrackedPublicFile(t *testing.T) {
	f := newRefuseCLIFixture(t, true)
	repo, write, agentsUnchanged, secret := f.repo, f.write, f.agentsUnchanged, refuseSecret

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
	if !strings.Contains(out.String(), "refused=1") || strings.Contains(out.String(), "sync complete") {
		t.Fatalf("the summary must name the refusal and not say sync complete:\n%s", out.String())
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

// TestLocalAddReportsRefusal: `opskit local add` syncs after scaffolding. A local rule is private
// until git tracks it, so in a public repository with a tracked AGENTS.md that sync refuses, and
// local add prints the reason and exits 1 like sync, in text and in JSON.
func TestLocalAddReportsRefusal(t *testing.T) {
	f := newRefuseCLIFixture(t, false)
	var out, errOut bytes.Buffer
	if code := run([]string{"local", "add", "rule", "private-note", "--repo", f.repo}, &out, &errOut); code != 1 {
		t.Fatalf("local add = %d, want 1\n%s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"AGENTS.md", "public_repo: true", "would publish that text", "Fix:"} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("stderr lacks %q:\n%s", want, errOut.String())
		}
	}
	f.agentsUnchanged("local add")

	out.Reset()
	errOut.Reset()
	if code := run([]string{"local", "add", "rule", "second-note", "--repo", f.repo, "--json"}, &out, &errOut); code != 1 {
		t.Fatalf("local add --json = %d, want 1\n%s%s", code, out.String(), errOut.String())
	}
	var env struct {
		OK    bool `json:"ok"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.OK || env.Error.Code != "sync_refused" {
		t.Fatalf("local add --json envelope: %v %+v\n%s", err, env, out.String())
	}
	f.agentsUnchanged("local add --json")
}

// TestFleetJoinPrintsRefusal: fleet join syncs after joining. When that sync refuses, text mode
// prints the reason and the fix instead of only exiting 1.
func TestFleetJoinPrintsRefusal(t *testing.T) {
	f := newRefuseCLIFixture(t, false)
	f.write(filepath.Join(f.cfgDir, "profile.yaml"), "version: 1\nharnesses:\n  claude:\n    enabled: true\n")
	bare, _ := initBareCLIFleetRepo(t, "priv-fleet", map[string]string{
		"fleet.yaml":       "version: 1\nname: priv-fleet\n",
		"rules/private.md": "# Fleet Rule\n\n" + refuseSecret + "\n",
	})
	t.Chdir(f.repo)
	var out, errOut bytes.Buffer
	if code := run([]string{"fleet", "join", bare}, &out, &errOut); code != 1 {
		t.Fatalf("fleet join = %d, want 1\n%s%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"AGENTS.md", "would publish that text", "Fix:"} {
		if !strings.Contains(errOut.String(), want) {
			t.Fatalf("stderr lacks %q:\nstdout:\n%s\nstderr:\n%s", want, out.String(), errOut.String())
		}
	}
	f.agentsUnchanged("fleet join")
}

// TestFleetUpdateJSONReportsRefusal: fleet update syncs after updating. When that sync refuses,
// --json reports sync_refused with the fix as its hint, not a bare command failure.
func TestFleetUpdateJSONReportsRefusal(t *testing.T) {
	f := newRefuseCLIFixture(t, false)
	f.write(filepath.Join(f.cfgDir, "profile.yaml"), "version: 1\nharnesses:\n  claude:\n    enabled: true\n")
	bare, _ := initBareCLIFleetRepo(t, "priv-fleet", map[string]string{
		"fleet.yaml":       "version: 1\nname: priv-fleet\n",
		"rules/private.md": "# Fleet Rule\n\n" + refuseSecret + "\n",
	})
	t.Chdir(f.repo)
	var out, errOut bytes.Buffer
	if code := run([]string{"fleet", "join", "--no-sync", bare}, &out, &errOut); code != 0 {
		t.Fatalf("fleet join --no-sync = %d\n%s%s", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"fleet", "update", "--json"}, &out, &errOut); code != 1 {
		t.Fatalf("fleet update --json = %d, want 1\n%s%s", code, out.String(), errOut.String())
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
		t.Fatalf("fleet update --json envelope: %+v\n%s", env, out.String())
	}
	f.agentsUnchanged("fleet update")
}
