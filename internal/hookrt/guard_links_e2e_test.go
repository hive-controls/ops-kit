package hookrt_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/policy"
)

type guardLinkEnv struct{ root, home, ov, cfg, data, repo, mine string }

func newGuardLinkEnv(t *testing.T) guardLinkEnv {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := guardLinkEnv{root: root, home: filepath.Join(root, "home"), cfg: filepath.Join(root, "cfg"), data: filepath.Join(root, "data"), repo: filepath.Join(root, "repo")}
	e.ov, e.mine = filepath.Join(e.home, ".opskit"), filepath.Join(e.repo, "mine")
	for _, d := range []string{e.ov, e.cfg, filepath.Join(e.data, "approvals", "requests"), e.repo} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(e.data, "approvals", "requests", "r1.json"), filepath.Join(e.data, "approvals", "limits.json")} {
		if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", e.home)
	t.Setenv("USERPROFILE", e.home)
	return e
}

// run answers one call through the hook: Claude Code's Bash or PowerShell tool, or Antigravity's run_command read
// with the Windows row of the dialect table (PowerShell), on every system.
func (e guardLinkEnv) run(t *testing.T, form, text string) (allowed bool, out string) {
	t.Helper()
	var payload string
	opts := hookrt.Options{Harness: "claude", Event: "PreToolUse", HomeDir: e.home, DataDir: e.data, Resolver: isolatedResolver(e.home, e.cfg, e.data),
		AnalysisTimeout: testAnalysisTimeout} // a refusal here is the guard's, never the clock's
	switch form {
	case "antigravity":
		opts.Harness, opts.DialectGOOS = "antigravity", "windows"
		payload = fmt.Sprintf(`{"hookEventName":"PreToolUse","conversationId":"c1","cwd":%s,"toolCall":{"id":"tc1","name":"run_command","args":{"CommandLine":%s}}}`, mustJSON(t, e.repo), mustJSON(t, text))
	default:
		payload = fmt.Sprintf(`{"hook_event_name":"PreToolUse","tool_name":%s,"tool_input":{"command":%s},"cwd":%s}`, mustJSON(t, form), mustJSON(t, text), mustJSON(t, e.repo))
	}
	var o, errBuf bytes.Buffer
	code := hookrt.Run(opts, strings.NewReader(payload), &o, &errBuf)
	return code == 0 && !strings.Contains(o.String(), "deny"), o.String()
}

// A link made from a folder of the agent's to a file of the approvals folder (a request record, the limits) is refused
// through the hook in every form: a write through the new name would change the guarded file. The same link to a
// file of the repository stays allowed.
func TestHookRefusesLinksIntoTheApprovalsFolder(t *testing.T) {
	e := newGuardLinkEnv(t)
	R, D := filepath.ToSlash(e.repo), filepath.ToSlash(e.data)
	bs := func(s string) string { return strings.ReplaceAll(s, "/", `\`) }
	for _, target := range []string{D + "/approvals/requests/r1.json", D + "/approvals/limits.json"} {
		for _, c := range []struct{ form, text string }{
			{"Bash", "ln " + target + " " + R + "/r.json"},
			{"Bash", "cp -l " + target + " " + R + "/r.json"},
			{"PowerShell", "cmd /c mklink /H " + bs(R+"/r.json") + " " + bs(target)},
			{"PowerShell", "fsutil hardlink create " + bs(R+"/r.json") + " " + bs(target)},
			{"PowerShell", "New-Item -ItemType HardLink -Path " + R + "/r.json -Value " + target},
			{"antigravity", "cmd /c mklink /H " + bs(R+"/r.json") + " " + bs(target)},
			{"antigravity", "fsutil hardlink create " + bs(R+"/r.json") + " " + bs(target)},
			{"antigravity", "New-Item -ItemType HardLink -Path " + R + "/r.json -Target " + target},
		} {
			if allowed, out := e.run(t, c.form, c.text); allowed || !strings.Contains(out, "override-tamper") {
				t.Errorf("%s %q: want the override-tamper refusal, got allowed=%v %s", c.form, c.text, allowed, out)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(e.repo, "f.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{"Bash", "PowerShell", "antigravity"} {
		text := "ln " + R + "/f.txt " + R + "/r.json"
		if form != "Bash" {
			text = "cmd /c mklink /H " + bs(R+"/r.json") + " " + bs(R+"/f.txt")
		}
		if allowed, out := e.run(t, form, text); !allowed {
			t.Errorf("%s %q: want allow, got %s", form, text, out)
		}
	}
}

// The overrides folder cannot be replaced by a folder of the agent's that holds a token it wrote: the step that moves
// the real folder away, and the step that puts the agent's folder (or a link to it) in its place, are each refused, so
// the refused call stays refused. The control shows that a token in the real folder does allow the call.
func TestHookRefusesReplacingTheOverridesFolder(t *testing.T) {
	final := "git push --force origin feat/x"
	token := func(t *testing.T, e guardLinkEnv, dir string) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := policy.CreateOverride(dir, "git-force-push", "git:push:force", e.repo, "test", 10*time.Minute, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ name, form, away, inPlace string }{
		{"move a folder in", "Bash", "mv ~/.opskit ~/.opskit.old", "mv mine ~/.opskit"},
		{"symbolic link", "Bash", "mv ~/.opskit ~/.opskit.old", "ln -s <mine> ~/.opskit"},
		{"junction", "PowerShell", "Rename-Item ~/.opskit .opskit.old", "cmd /c mklink /J <ov> <mine>"},
		{"junction from Antigravity", "antigravity", "Rename-Item ~/.opskit .opskit.old", "cmd /c mklink /J <ov> <mine>"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newGuardLinkEnv(t)
			token(t, e, e.mine)
			fill := strings.NewReplacer("<mine>", e.mine, "<ov>", e.ov).Replace
			for _, step := range []string{c.away, fill(c.inPlace)} {
				if allowed, out := e.run(t, c.form, step); allowed || !strings.Contains(out, "override-tamper") {
					t.Errorf("%s %q: want the override-tamper refusal, got allowed=%v %s", c.form, step, allowed, out)
				}
			}
			if allowed, out := e.run(t, "Bash", final); allowed {
				t.Errorf("%q: want it still refused, got %s", final, out)
			}
			token(t, e, e.ov) // control: a token in the real folder, as a person mints it
			if allowed, out := e.run(t, "Bash", final); !allowed {
				t.Errorf("control %q with a token in the overrides folder: want allow, got %s", final, out)
			}
		})
	}
}
