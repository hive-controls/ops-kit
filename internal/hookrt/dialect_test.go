package hookrt_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/policy"
	"github.com/hive-controls/ops-kit/internal/shells"
)

func TestDialectTable(t *testing.T) {
	cases := []struct {
		harness, tool, goos string
		want                policy.Dialect
	}{
		{"claude", "PowerShell", "windows", policy.DialectPowerShell},
		{"claude", "PowerShell", "linux", policy.DialectPowerShell},
		{"claude", "PowerShell", "darwin", policy.DialectPowerShell},
		{"claude", "Bash", "windows", policy.DialectBash},
		{"claude", "powershell", "windows", policy.DialectBash}, // the tool name as Claude Code sends it, exactly
		{"antigravity", "run_command", "windows", policy.DialectPowerShell},
		{"antigravity", "run_command", "darwin", policy.DialectBash},
		{"antigravity", "run_command", "linux", policy.DialectBash},
		{"gemini", "run_shell_command", "windows", policy.DialectBash},
	}
	for _, c := range cases {
		if got := shells.DialectFor(c.harness, c.tool, c.goos); got != c.want {
			t.Errorf("DialectFor(%s, %s, %s) = %q, want %q", c.harness, c.tool, c.goos, got, c.want)
		}
	}
	if rows := shells.ShellDialects("antigravity", "darwin"); len(rows) != 0 {
		t.Errorf("antigravity on macOS has no PowerShell row, got %+v", rows)
	}
	if rows := shells.ShellDialects("claude", "linux"); len(rows) != 1 || rows[0].Tool != "PowerShell" {
		t.Errorf("claude has one row on every OS, got %+v", rows)
	}
}

// dialectPayloadEnv runs real hook payloads through Run in an isolated home.
type dialectPayloadEnv struct {
	repo, home, cfg, data, over string
}

func newDialectPayloadEnv(t *testing.T) dialectPayloadEnv {
	t.Helper()
	root := t.TempDir()
	e := dialectPayloadEnv{
		repo: filepath.Join(root, "repo"), home: filepath.Join(root, "home"),
		cfg: filepath.Join(root, "cfg"), data: filepath.Join(root, "data"), over: filepath.Join(root, "over"),
	}
	for _, d := range []string{e.repo, e.home, e.cfg, e.data, e.over} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e dialectPayloadEnv) run(t *testing.T, harness, event, goos, payload string, rtk bool) (int, string) {
	t.Helper()
	res := isolatedResolver(e.home, e.cfg, e.data)
	res.GOOS = goos
	look := func(bin string) (string, error) {
		if bin == "rtk" {
			return "/usr/local/bin/rtk", nil
		}
		return "", os.ErrNotExist
	}
	var out, errb bytes.Buffer
	code := hookrt.Run(hookrt.Options{
		Harness: harness, Event: event, Resolver: res, HomeDir: e.home, DataDir: e.data,
		OverridesDir: e.over, LookPath: look, RTKOverride: &rtk,
		AnalysisTimeout: testAnalysisTimeout,
	}, strings.NewReader(payload), &out, &errb)
	return code, out.String()
}

// claudePowerShellPayload is a PreToolUse payload of Claude Code's PowerShell tool, with the input keys the tool
// sends (command, description, timeout, run_in_background).
func claudePowerShellPayload(t *testing.T, cwd, command string) string {
	return `{"session_id":"00000000-0000-0000-0000-000000000000","transcript_path":"t.jsonl","cwd":` + mustJSON(t, cwd) +
		`,"permission_mode":"default","hook_event_name":"PreToolUse","tool_name":"PowerShell","tool_input":{"command":` +
		mustJSON(t, command) + `,"description":"Run a command","timeout":120000,"run_in_background":false},"tool_use_id":"toolu_01"}`
}

func claudeBashPayload(t *testing.T, cwd, command string) string {
	return strings.Replace(claudePowerShellPayload(t, cwd, command), `"tool_name":"PowerShell"`, `"tool_name":"Bash"`, 1)
}

// antigravityRunCommandPayload is a PreToolUse payload of Antigravity's run_command tool, in the shape measured
// on macOS and Windows (ADR-0009 C16).
func antigravityRunCommandPayload(t *testing.T, cwd, command string) string {
	return `{"hookEventName":"PreToolUse","cwd":` + mustJSON(t, cwd) + `,"workspacePaths":[` + mustJSON(t, cwd) +
		`],"toolCall":{"id":"tc1","name":"run_command","args":{"CommandLine":` + mustJSON(t, command) + `,"Cwd":` + mustJSON(t, cwd) + `}}}`
}

// userProfileDelete is denied only when read as PowerShell: read as bash it names the variable $env and text.
const userProfileDelete = `Remove-Item -Recurse -Force $env:USERPROFILE`

func TestClaudePowerShellToolIsReadAsPowerShell(t *testing.T) {
	e := newDialectPayloadEnv(t)
	code, out := e.run(t, "claude", "PreToolUse", "windows", claudePowerShellPayload(t, e.repo, userProfileDelete), false)
	if code != 2 || !strings.Contains(out, `"permissionDecision":"deny"`) || !strings.Contains(out, "destructive-fs") {
		t.Fatalf("PowerShell tool: want deny destructive-fs, got code=%d %s", code, out)
	}
	code, out = e.run(t, "claude", "PreToolUse", "linux", claudePowerShellPayload(t, e.repo, `$env:HUSKY = '0'; git commit -m x`), false)
	if code != 2 || !strings.Contains(out, "git-no-verify") {
		t.Fatalf("PowerShell tool on any OS: want deny git-no-verify, got code=%d %s", code, out)
	}
	// The same text from the Bash tool keeps the bash reading.
	code, out = e.run(t, "claude", "PreToolUse", "windows", claudeBashPayload(t, e.repo, userProfileDelete), false)
	if code != 0 || strings.Contains(out, "deny") {
		t.Fatalf("Bash tool: the bash reading is unchanged, got code=%d %s", code, out)
	}
}

func TestPowerShellTextIsNeverRewrittenForRTK(t *testing.T) {
	e := newDialectPayloadEnv(t)
	code, out := e.run(t, "claude", "PreToolUse", "windows", claudePowerShellPayload(t, e.repo, "git status"), true)
	if code != 0 || strings.TrimSpace(out) != "{}" {
		t.Fatalf("PowerShell tool: want a plain allow with no updatedInput, got code=%d %s", code, out)
	}
	code, out = e.run(t, "claude", "PreToolUse", "windows", claudeBashPayload(t, e.repo, "git status"), true)
	if code != 0 || !strings.Contains(out, `"command":"rtk git status"`) {
		t.Fatalf("Bash tool: rtk rewrite unchanged, got code=%d %s", code, out)
	}
	code, out = e.run(t, "antigravity", "PreToolUse", "windows", antigravityRunCommandPayload(t, e.repo, "git status"), true)
	if code != 0 || strings.Contains(out, "overwrite") {
		t.Fatalf("Antigravity on Windows runs PowerShell: no rewrite, got code=%d %s", code, out)
	}
}

func TestAntigravityRunCommandDialectByOS(t *testing.T) {
	e := newDialectPayloadEnv(t)
	code, out := e.run(t, "antigravity", "PreToolUse", "windows", antigravityRunCommandPayload(t, e.repo, userProfileDelete), false)
	if code != 0 || !strings.Contains(out, `"decision":"deny"`) || !strings.Contains(out, "destructive-fs") {
		t.Fatalf("Windows: want deny JSON with exit 0, got code=%d %s", code, out)
	}
	code, out = e.run(t, "antigravity", "PreToolUse", "darwin", antigravityRunCommandPayload(t, e.repo, userProfileDelete), false)
	if code != 0 || !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("macOS: the bash reading is unchanged, got code=%d %s", code, out)
	}
}
