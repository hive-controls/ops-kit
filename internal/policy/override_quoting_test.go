package policy_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

const instructionPrefix = "to allow it once, run from an interactive terminal: "

// bashArgs runs each line through a real bash with opskit defined as a function that prints its arguments, and
// returns the arguments bash passed. It skips when no working bash is on PATH (on Windows, `bash` may be the WSL
// launcher with no distribution installed).
func bashArgs(t *testing.T, lines []string) [][]string {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skipf("no bash on PATH: %v", err)
	}
	if out, err := exec.Command(bash, "-c", "echo ok").Output(); err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Skipf("bash on PATH does not run: %v", err)
	}
	var script strings.Builder
	script.WriteString("opskit() { for a in \"$@\"; do printf '%s\\001' \"$a\"; done; printf '\\n'; }\n")
	for _, l := range lines {
		script.WriteString(l + "\n")
	}
	cmd := exec.Command(bash, "-s")
	cmd.Stdin = strings.NewReader(script.String())
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("bash: %v", err)
	}
	return splitArgLines(t, string(out), len(lines))
}

// powershellArgs tokenises each line with the PowerShell parser API, without running it, and returns the
// command's arguments as PowerShell would pass them: a double-quoted string with any expansion inside is
// reported as "<expands>".
func powershellArgs(t *testing.T, lines []string) [][]string {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("PowerShell tokenising is checked on Windows")
	}
	ps, err := exec.LookPath("powershell")
	if err != nil {
		t.Skipf("no powershell: %v", err)
	}
	dir := t.TempDir()
	in := filepath.Join(dir, "lines.txt")
	if err := os.WriteFile(in, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `
[Console]::OutputEncoding = [Text.Encoding]::UTF8
foreach ($line in [IO.File]::ReadAllLines($args[0], [Text.Encoding]::UTF8)) {
  $tokens = $null; $errs = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseInput($line, [ref]$tokens, [ref]$errs)
  $vals = @()
  if ($errs.Count -gt 0 -or $ast.EndBlock.Statements.Count -ne 1) { $vals = @('<parse error>') } else {
    $pipe = $ast.EndBlock.Statements[0]
    if ($pipe.PipelineElements.Count -ne 1) { $vals = @('<pipeline>') } else {
      foreach ($el in $pipe.PipelineElements[0].CommandElements) {
        if ($el -is [System.Management.Automation.Language.CommandParameterAst]) { $vals += $el.Extent.Text }
        elseif ($el -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
          if ($el.NestedExpressions.Count -gt 0) { $vals += '<expands>' } else { $vals += $el.Value } }
        elseif ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) { $vals += $el.Value }
        else { $vals += '<' + $el.GetType().Name + '>' }
      }
    }
  }
  [Console]::Out.WriteLine((ConvertTo-Json -Compress -InputObject @($vals)))
}`
	sf := filepath.Join(dir, "tok.ps1")
	if err := os.WriteFile(sf, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", sf, in).Output()
	if err != nil {
		t.Fatalf("powershell: %v", err)
	}
	var res [][]string
	for _, l := range strings.Split(strings.TrimSpace(string(bytes.TrimPrefix(out, []byte("\xef\xbb\xbf")))), "\n") {
		var v []string
		if err := json.Unmarshal([]byte(strings.TrimSpace(l)), &v); err != nil {
			t.Fatalf("powershell output %q: %v", l, err)
		}
		res = append(res, v[1:]) // drop the command name
	}
	if len(res) != len(lines) {
		t.Fatalf("powershell returned %d lines for %d", len(res), len(lines))
	}
	return res
}

func splitArgLines(t *testing.T, out string, n int) [][]string {
	t.Helper()
	var res [][]string
	for _, l := range strings.Split(strings.TrimSuffix(strings.ReplaceAll(out, "\r\n", "\n"), "\n"), "\n") {
		res = append(res, strings.Split(strings.TrimSuffix(l, "\x01"), "\x01"))
	}
	if len(res) != n {
		t.Fatalf("got %d argument lines for %d commands: %q", len(res), n, out)
	}
	return res
}

// quotingCase is one override instruction whose arguments must reach opskit exactly.
type quotingCase struct {
	name                       string
	rule, key, root            string
	wantRefused, refusedPartIs string
}

func overrideArgv(c quotingCase) []string {
	return []string{"override", "--rule", c.rule, "--action", c.key, "--cwd", c.root, "--reason", "<why>"}
}

// Ordinary repository paths print a working override command: bash and PowerShell read every argument back
// exactly. Each character is tried in a real directory name where the file system allows it, and in the action
// key. Characters that stay live inside double quotes in one of the shells are refused, and the note names the
// part that holds them.
func TestOverrideCommandQuotingRoundTrips(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const rule, key = "git-force-push", "git:push:force"
	// Characters found in ordinary Windows and macOS paths (and the shell punctuation that is inert in quotes).
	ordinary := []string{" ", "~", "(", ")", "&", "+", ",", "=", "@", "#", "[", "]", "{", "}", "'", ";", "^",
		"é", "ü", "名", "Ω", "-", "_", ".", "|", "<", ">", "*", "?"}
	var cases []quotingCase
	for _, ch := range ordinary {
		root := filepath.Join(base, "repo"+ch+"x")
		if err := os.Mkdir(root, 0o755); err != nil {
			root = base + string(filepath.Separator) + "repo" + ch + "x" // not a legal file name here: text only
		}
		cases = append(cases,
			quotingCase{name: "path " + ch, rule: rule, key: key, root: root},
			quotingCase{name: "key " + ch, rule: rule, key: "dd:/dev/sda" + ch + "id", root: base})
	}
	cases = append(cases, quotingCase{name: "program files", rule: rule, key: key, root: `C:\Program Files (x86)\My Repo`},
		quotingCase{name: "short name", rule: rule, key: key, root: `C:\Users\example\APPDAT~1\Local\Temp\MYREPO~1`})
	refused := []string{`"`, "\u201c", "\u201d", "\u201e", "$", "`", "%", "!", "\n", "\t", "\x1b", "\u202e", "\u200b", "\u2028"}
	for _, ch := range refused {
		cases = append(cases,
			quotingCase{name: "path " + strings.ToValidUTF8(ch, "?"), rule: rule, key: key, root: base + "/repo" + ch + "x", wantRefused: "repository path"},
			quotingCase{name: "key " + ch, rule: rule, key: "dd:/dev/sda" + ch + "id", root: base, wantRefused: "action key"})
	}
	cases = append(cases,
		quotingCase{name: "final backslash", rule: rule, key: key, root: `C:\repo\`, wantRefused: "repository path"},
		quotingCase{name: "double backslash", rule: rule, key: key, root: `\\host\share\repo`, wantRefused: "repository path"})

	var printed []string
	var printedCases []quotingCase
	for _, c := range cases {
		got := policy.OverrideInstruction(c.rule, c.key, c.root)
		if c.wantRefused != "" {
			if strings.Contains(got, "opskit override") {
				t.Errorf("%s: printed a command for a value holding a live character: %q", c.name, got)
			} else if !strings.Contains(got, "its "+c.wantRefused+" contains characters") {
				t.Errorf("%s: the note does not name the %s: %q", c.name, c.wantRefused, got)
			}
			continue
		}
		line, ok := strings.CutPrefix(got, instructionPrefix)
		if !ok {
			t.Errorf("%s: no override command printed: %q", c.name, got)
			continue
		}
		printed = append(printed, line)
		printedCases = append(printedCases, c)
	}
	check := func(shell string, args [][]string) {
		for i, c := range printedCases {
			if want := overrideArgv(c); strings.Join(args[i], "\x00") != strings.Join(want, "\x00") {
				t.Errorf("%s reads %s as %q, want %q\n  line: %s", shell, c.name, args[i], want, printed[i])
			}
		}
	}
	// Controls: each reader sees what a live character does, so a passing round trip is not a reader that
	// returns the text as written.
	controls := []string{`opskit override --action "a$opskit_unset_x"`, "opskit override --action \"a`$x\""}
	t.Run("bash", func(t *testing.T) {
		args := bashArgs(t, append(printed, controls[0]))
		if got := args[len(args)-1]; len(got) != 3 || got[2] != "a" {
			t.Fatalf("control: bash did not expand an unset variable to nothing: %q", got)
		}
		check("bash", args[:len(printed)])
	})
	t.Run("powershell", func(t *testing.T) {
		args := powershellArgs(t, append(printed, controls...))
		if got := args[len(args)-2]; len(got) != 3 || got[2] != "<expands>" {
			t.Fatalf("control: PowerShell did not report the expansion: %q", got)
		}
		if got := args[len(args)-1]; len(got) != 3 || got[2] != "a$x" {
			t.Fatalf("control: PowerShell did not read the backtick as an escape: %q", got)
		}
		check("PowerShell", args[:len(printed)])
	})
}
