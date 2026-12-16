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

// hooksScenario is one isolated machine with Claude Code, Gemini CLI and Antigravity enabled, each
// config seeded with a user's own hooks and keys in the encoding opskit writes (sorted keys, two-space
// indent), so a removal that leaves the user's content alone is byte-comparable.
type hooksScenario struct {
	t       *testing.T
	home    string
	cfg     string
	data    string
	repo    string
	profile string
}

var hooksScenarioSeeds = map[string]string{
	filepath.Join(".claude", "settings.json"): `{
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          {
            "command": "/opt/user/pre-guard",
            "onFailure": "continue",
            "type": "command"
          }
        ],
        "matcher": "Bash"
      }
    ]
  },
  "model": "sonnet"
}
`,
	filepath.Join(".gemini", "settings.json"): `{
  "hooks": {
    "BeforeTool": [
      {
        "hooks": [
          {
            "command": "/opt/user/before",
            "name": "user-before",
            "type": "command"
          }
        ],
        "matcher": "run_shell_command"
      }
    ]
  },
  "theme": "dark"
}
`,
}

const antigravitySeed = `{
  "user-custom": {
    "PreToolUse": [
      {
        "hooks": [
          {
            "command": "./scripts/user-pre.sh",
            "type": "command"
          }
        ],
        "matcher": "run_command"
      }
    ],
    "enabled": true
  }
}
`

func newHooksScenario(t *testing.T) *hooksScenario {
	t.Helper()
	tmp := t.TempDir()
	home, cfg, data := isolateEnv(t, tmp)
	s := &hooksScenario{t: t, home: home, cfg: cfg, data: data, repo: filepath.Join(tmp, "repo"), profile: filepath.Join(cfg, "profile.yaml")}
	for _, d := range []string{filepath.Join(s.repo, ".agents"), filepath.Join(home, ".claude"), filepath.Join(home, ".gemini")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A real repository: enroll refuses a .git directory git itself does not recognise.
	if out, err := exec.Command("git", "-C", s.repo, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, out)
	}
	for rel, body := range hooksScenarioSeeds {
		if err := os.WriteFile(filepath.Join(home, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.repo, ".agents", "hooks.json"), []byte(antigravitySeed), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := s.run("enroll", "--repo", s.repo, "--profile", "standard", "--public-repo"); code != 0 {
		t.Fatalf("enroll: %d %s", code, errOut)
	}
	if code, _, errOut := s.run("profile", "init", "--default", "standard"); code != 0 {
		t.Fatalf("profile init: %d %s", code, errOut)
	}
	for _, h := range []string{"claude", "gemini", "antigravity"} {
		if code, _, errOut := s.run("profile", "set-harness", h, "--enabled=true"); code != 0 {
			t.Fatalf("set-harness %s: %d %s", h, code, errOut)
		}
	}
	return s
}

func (s *hooksScenario) run(args ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := run(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

// setHooks writes the profile's hooks block: "" removes it, otherwise enabled: <value>.
func (s *hooksScenario) setHooks(enabled string) {
	s.t.Helper()
	raw, err := os.ReadFile(s.profile)
	if err != nil {
		s.t.Fatal(err)
	}
	text := string(raw)
	if i := strings.Index(text, "\nhooks:"); i >= 0 {
		text = text[:i+1]
	}
	if enabled != "" {
		text += "hooks:\n  enabled: " + enabled + "\n"
	}
	if err := os.WriteFile(s.profile, []byte(text), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *hooksScenario) sync(args ...string) (int, string, string) {
	return s.run(append([]string{"sync", "--repo", s.repo}, args...)...)
}

func (s *hooksScenario) mustSync() string {
	s.t.Helper()
	code, out, errOut := s.sync()
	if code != 0 {
		s.t.Fatalf("sync failed: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	return out
}

func (s *hooksScenario) hookFiles() map[string]string {
	s.t.Helper()
	files := map[string]string{}
	for name, path := range map[string]string{
		"claude":      filepath.Join(s.home, ".claude", "settings.json"),
		"gemini":      filepath.Join(s.home, ".gemini", "settings.json"),
		"antigravity": filepath.Join(s.repo, ".agents", "hooks.json"),
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			s.t.Fatal(err)
		}
		files[name] = string(raw)
	}
	return files
}

// lockShas fails if any ledger entry has an empty sha256 (the failure that rejected kit.lock).
func (s *hooksScenario) lockShas() {
	s.t.Helper()
	for _, lock := range []string{filepath.Join(s.data, "kit.lock"), filepath.Join(s.repo, ".opskit", "kit.lock")} {
		raw, err := os.ReadFile(lock)
		if err != nil {
			continue
		}
		var doc struct {
			Entries map[string]struct {
				SHA256 string `json:"sha256"`
			} `json:"entries"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			s.t.Fatalf("%s: %v", lock, err)
		}
		for key, e := range doc.Entries {
			if len(e.SHA256) != 64 {
				s.t.Fatalf("%s: entry %q has sha256 %q", lock, key, e.SHA256)
			}
		}
	}
}

func hasOpskitHooks(content string) bool {
	return strings.Contains(content, "opskit hook ")
}

// TestDisablingHooksRemovesOpskitEntriesAndNothingElse: with hooks on, then hooks.enabled false, the next
// sync removes exactly opskit's hook entries from every harness that has hooks. What remains is what a
// machine that never enabled hooks has, byte for byte; kit.lock validates; a third sync changes nothing.
func TestDisablingHooksRemovesOpskitEntriesAndNothingElse(t *testing.T) {
	// Reference: the same machine and seeds, hooks never enabled.
	ref := newHooksScenario(t)
	ref.setHooks("false")
	ref.mustSync()
	never := ref.hookFiles()
	for h, c := range never {
		if hasOpskitHooks(c) {
			t.Fatalf("reference (%s) must hold no opskit hooks:\n%s", h, c)
		}
	}

	s := newHooksScenario(t)
	s.setHooks("true")
	s.mustSync()
	on := s.hookFiles()
	for h, c := range on {
		if !hasOpskitHooks(c) {
			t.Fatalf("hooks on: %s must hold opskit hooks:\n%s", h, c)
		}
	}

	s.setHooks("false")
	code, out, errOut := s.sync()
	if code != 0 {
		t.Fatalf("sync with hooks disabled failed: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	off := s.hookFiles()
	for h, c := range off {
		if hasOpskitHooks(c) || strings.Contains(c, "opskit-guardrails") {
			t.Errorf("%s: opskit hooks left behind after disabling:\n%s", h, c)
		}
		if c != never[h] {
			t.Errorf("%s: after disabling, the file differs from a machine that never had hooks.\nwant:\n%s\ngot:\n%s", h, never[h], c)
		}
	}
	s.lockShas()

	if code, out, errOut := s.sync("--check"); code != 0 {
		t.Fatalf("a third sync must change nothing: code=%d stdout=%s stderr=%s", code, out, errOut)
	}

	// Turning hooks back on restores exactly what the first sync wrote.
	s.setHooks("true")
	s.mustSync()
	for h, c := range s.hookFiles() {
		if c != on[h] {
			t.Errorf("%s: re-enabling hooks must restore the first sync's entries.\nwant:\n%s\ngot:\n%s", h, on[h], c)
		}
	}
	s.lockShas()
	if code, out, errOut := s.sync("--check"); code != 0 {
		t.Fatalf("sync after re-enabling must be clean: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
}

// TestDisablingHooksDoesNotDeleteAHandEditedEntry: an opskit-owned entry the user changed is protected by
// the engine's drift rule: plain sync leaves it and says so, --force removes it with a backup.
func TestDisablingHooksDoesNotDeleteAHandEditedEntry(t *testing.T) {
	s := newHooksScenario(t)
	s.setHooks("true")
	s.mustSync()

	settings := filepath.Join(s.home, ".claude", "settings.json")
	raw, _ := os.ReadFile(settings)
	edited := strings.Replace(string(raw), `"command": "opskit hook claude PreToolUse"`, `"command": "opskit hook claude PreToolUse --verbose"`, 1)
	if edited == string(raw) {
		t.Fatalf("fixture: could not edit the projected entry:\n%s", raw)
	}
	if err := os.WriteFile(settings, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	s.setHooks("false")
	_, out, errOut := s.sync()
	after, _ := os.ReadFile(settings)
	if string(after) != edited {
		t.Fatalf("a hand-edited entry must not be silently deleted (stdout=%s stderr=%s):\n%s", out, errOut, after)
	}
	if !strings.Contains(out+errOut, "protected=1") && !strings.Contains(strings.ToLower(out+errOut), "local edits") {
		t.Fatalf("the refusal must be reported, stdout=%s stderr=%s", out, errOut)
	}

	if code, out, errOut := s.sync("--force"); code != 0 {
		t.Fatalf("--force: code=%d stdout=%s stderr=%s", code, out, errOut)
	}
	forced, _ := os.ReadFile(settings)
	if hasOpskitHooks(string(forced)) || !strings.Contains(string(forced), "/opt/user/pre-guard") {
		t.Fatalf("--force must remove opskit's entries and keep the user's:\n%s", forced)
	}
	s.lockShas()
}
