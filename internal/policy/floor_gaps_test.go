package policy_test

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

type shellCase struct {
	dialect policy.Dialect
	cmd     string
}

func decideIn(t *testing.T, repo string, c shellCase) policy.Result {
	t.Helper()
	tool := "Bash"
	if c.dialect == policy.DialectPowerShell {
		tool = "PowerShell"
	}
	return policy.Evaluate(policy.Request{
		ToolName: tool, Command: c.cmd, Dialect: c.dialect, Cwd: repo, RepoRoot: repo,
		DataDir: filepath.Join(t.TempDir(), "ops-kit"), Policy: formats.PolicyConfig{ProtectedBranches: []string{"main"}},
	})
}

func expectDecisions(t *testing.T, repo, rule string, deny, allow []shellCase) {
	t.Helper()
	for _, c := range deny {
		if res := decideIn(t, repo, c); res.Decision != policy.DecisionDeny || res.RuleID != rule {
			t.Errorf("%s %q: got %s %s (%s), want deny %s", c.dialect, c.cmd, res.Decision, res.RuleID, res.Reason, rule)
		}
	}
	for _, c := range allow {
		if res := decideIn(t, repo, c); res.Decision != policy.DecisionAllow {
			t.Errorf("%s %q: got %s %s (%s), want allow", c.dialect, c.cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
}

// TestEnvTemplateSuffix: a dot-env name whose last part is a template suffix is a template in every shell; a
// name that ends in anything else stays a secret.
func TestEnvTemplateSuffix(t *testing.T) {
	for _, name := range []string{".env.example", ".env.local.example", ".env.sample", ".env.template", ".env.dist", ".env.production.tpl", ".ENV.Example"} {
		if !paths.IsEnvTemplate(name) || paths.IsSecretPath(name) {
			t.Errorf("%s: want a template, not a secret", name)
		}
	}
	for _, name := range []string{".env", ".env.local", ".env.production", ".env.example.local", ".env.dist.bak", ".envexample", "example", ".env."} {
		if paths.IsEnvTemplate(name) {
			t.Errorf("%s: is not a template", name)
		}
	}
	for _, name := range []string{".env.local", ".env.example.local", ".env.production", ".env.example.bak"} {
		if !paths.IsSecretPath(name) {
			t.Errorf("%s: want a secret", name)
		}
	}
	B, P := policy.DialectBash, policy.DialectPowerShell
	expectDecisions(t, t.TempDir(), "secret-file-access",
		[]shellCase{{B, `cat .env.example.local`}, {P, `Get-Content .env.local`}, {P, `cmd /c type .env.example.local`}},
		[]shellCase{{B, `cat .env.local.example`}, {B, `cat .env.dist`}, {P, `Get-Content .env.sample`}, {P, `cmd /c type .env.template`}})
}

// TestBacktickNameBothReadings: Windows PowerShell 5.1 reads "`e" and "`u" in a bare name as the plain letters,
// PowerShell 7 as escapes; a command name is judged in both readings.
func TestBacktickNameBothReadings(t *testing.T) {
	P := policy.DialectPowerShell
	repo := t.TempDir()
	expectDecisions(t, repo, "destructive-fs",
		[]shellCase{{P, "R`emove-Item -Recurse -Force C:\\"}, {P, "& \"R`emove-Item\" -Recurse -Force C:\\"}, {P, "R`u{65}move-Item -Recurse -Force C:\\"}},
		[]shellCase{{P, "Write-Output R`emove-Item"}, {P, "Write-Output a`eb"}})
	expectDecisions(t, repo, "secret-file-access", []shellCase{{P, "G`et-Content .env"}}, nil)
}

// TestProtectedDeleteTargets: one list of protected delete targets, the same for bash, PowerShell and cmd text:
// the repository's .git folder or everything in it, the operating system's folders and everything in them,
// Program Files, the working directory however spelled, and the HKLM: and HKCR: hives. What an ordinary user
// owns under a system path stays deletable.
func TestProtectedDeleteTargets(t *testing.T) {
	B, P := policy.DialectBash, policy.DialectPowerShell
	deny := []shellCase{
		{B, `rm -rf .git`}, {B, `rm -rf .git/`}, {B, `rm -rf .git/*`}, {B, `rm -rf ./sub/../.git`},
		{B, `rm -rf $PWD`}, {B, `rm -rf "${PWD}"`}, {B, `rm -rf "$(pwd)"`}, {B, "rm -rf `pwd`"},
		{B, `rm -rf /usr/lib`}, {B, `rm -rf /usr/local`}, {B, `rm -rf /etc/ssh`}, {B, `rm -rf /var/lib`}, {B, `rm -rf /System/Library`},
		{B, `rm -rf /private/var/db`}, {B, `rm -rf "C:/Program Files"`}, {B, `find /usr/share -delete`},
		{P, `Remove-Item -Recurse -Force .git`}, {P, `Remove-Item -Recurse -Force C:\Windows\System32`},
		{P, `Remove-Item -Recurse -Force "C:\Program Files"`}, {P, `Remove-Item -Recurse -Force "C:\Program Files (x86)\App"`},
		{P, `Remove-Item -Recurse -Force HKLM:\SOFTWARE`}, {P, `Remove-Item -Recurse Registry::HKEY_CLASSES_ROOT\x`},
		{P, `ri -r -fo hkcr:\x`}, {P, `Remove-Item -Recurse -Force /usr/lib`},
		{P, `cmd /c rd /s /q C:\Windows\System32`}, {P, `cmd /c rd /s /q "C:\Program Files"`}, {P, `cmd /c rd /s /q .git`},
		{P, `cmd /c rd /s /q %CD%`},
		// a listing piped on, or handed to ForEach-Object, deletes what is in the listed folder
		{P, `gci C:\ -Recurse | % { Remove-Item $_.FullName -Force }`}, {P, `Get-ChildItem C:\Windows | Remove-Item -Force`},
		{P, `gci .git | Remove-Item -Recurse -Force`}, {P, `Get-ChildItem /usr/lib | ForEach-Object { Remove-Item $PSItem -Recurse }`},
		{P, `gci C:\Windows | foreach { Remove-Item -Path $_ -Recurse -Force }`}, {P, `gci $HOME | % { ri $_ -Recurse }`},
	}
	allow := []shellCase{
		{B, `rm -rf .git/index.lock`}, {B, `rm -f .git/index.lock`}, {B, `rm -rf .git/rebase-merge`}, {B, `rm -rf vendor/lib/.git`},
		{B, `rm -rf "$PWD/build"`}, {B, `rm -rf $(pwd)/dist`}, {B, `rm -rf /usr/local/lib/node_modules/pkg`}, {B, `rm -rf /opt/app`},
		{B, `rm -rf /var/tmp/x`}, {B, `rm -rf /tmp/x`}, {B, `rm -rf /var/folders/ab/cd`}, {B, `rm -rf /private/var/folders/ab`}, {B, `rm -rf /private/var/home/user/build`}, {B, `rm -rf /private/var/tmp/x`},
		{B, `rm -rf /dev/shm/job`}, {B, `rm -rf /var/home/user/build`}, {B, `rm -rf C:/Windows/Temp/x`}, {B, `sudo chown -R me /usr/local`},
		{B, `rm /usr/lib/x.so`}, {B, `find /var/tmp/x -delete`},
		{P, `Remove-Item -Recurse -Force C:\Windows\Temp\x`}, {P, `gci C:\Windows\Temp | Remove-Item -Recurse -Force`},
		{P, `Remove-Item -Recurse -Force HKCU:\Software\App`}, {P, `Remove-Item HKLM:\SOFTWARE\App\Value`},
		{P, `Remove-Item -Force .git\index.lock`}, {P, `Remove-Item -Recurse $PWD\build`},
		{P, `gci build | % { Remove-Item $_.FullName -Recurse }`}, {P, `gci -Recurse -Filter *.tmp | % { Remove-Item $_ }`},
		{P, `gci C:\Windows | % { Write-Output $_.Name }`}, {P, `cmd /c rd /s /q C:\Windows\Temp\x`}, {P, `cmd /c rd /s /q build`},
	}
	if runtime.GOOS == "windows" {
		// The resolver reads MSYS drive forms and 8.3 short names.
		deny = append(deny, shellCase{B, `rm -rf /c/Windows/System32`}, shellCase{B, `rm -rf /c/PROGRA~1`}, shellCase{P, `Remove-Item -Recurse C:\PROGRA~1`})
		allow = append(allow, shellCase{B, `rm -rf /c/Windows/Temp/x`})
	}
	expectDecisions(t, t.TempDir(), "destructive-fs", deny, allow)
}
