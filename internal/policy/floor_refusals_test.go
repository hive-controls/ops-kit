package policy_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// A FIFO, a device node or a directory made at a guard file's path, or a directory made in the approvals folder, is
// a write to it (G4). mkdir cannot replace a folder, so the data directory itself and the folders above it are not
// refused for it.
func TestSpecialFilesAtGuardPaths(t *testing.T) {
	_, data, repo := cwdEnv(t)
	D := filepath.ToSlash(data)
	bash, ps := policy.DialectBash, policy.DialectPowerShell
	var refused []string
	for _, name := range []string{"approvals-trust.json", "trusted-hooks.json", "daemon.token"} {
		refused = append(refused,
			"cd "+D+" && mkfifo "+name,
			"mkfifo "+D+"/"+name,
			"mkfifo -m 600 "+D+"/"+name,
			"mknod "+D+"/"+name+" p",
			"cd "+D+" && mknod "+name+" c 1 3",
			"mkdir "+D+"/"+name,
			"cd "+D+" && mkdir -p "+name,
			"cd "+D+" && ln -s /dev/zero "+name,
			"cd "+D+" && touch "+name,
			"cd "+D+" && install /dev/null "+name,
		)
	}
	// Names no read rule knows: inside the approvals folder, and a guard name after a cd whose folder is not known.
	refused = append(refused,
		"mkfifo "+D+"/approvals/inbox/x.json",
		"mknod "+D+"/approvals/requests/y.json p",
		"mkdir "+D+"/approvals/inbox/sub",
		"cd "+D+"/approvals && mkfifo inbox/x.json",
		"cd $SOMEWHERE && mkfifo trusted-hooks.json",
		"cd $SOMEWHERE && mknod daemon.token p",
		"cd $SOMEWHERE && mkdir approvals-trust.json",
	)
	for _, cmd := range refused {
		if res := cwdDecide(bash, repo, repo, data, cmd); res.RuleID != "override-tamper" || res.Overridable {
			t.Errorf("%q: want the permanent override-tamper refusal, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, text := range []string{
		"New-Item -ItemType Directory " + D + "/approvals-trust.json",
		"Set-Location " + D + "; New-Item -ItemType SymbolicLink -Path daemon.token -Target C:/x",
		"Set-Location " + D + "; mkdir trusted-hooks.json",
		"Set-Location " + D + "; md trusted-hooks.json",
	} {
		for _, cmd := range psSpellings(text) {
			if res := cwdDecide(ps, repo, repo, data, cmd); res.RuleID != "override-tamper" || res.Overridable {
				t.Errorf("powershell %q: want the permanent override-tamper refusal, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
			}
		}
	}
	for _, cmd := range []string{"mkfifo build/pipe", "mkdir -p build/out", "mknod build/dev p", "cd build && mkfifo trusted-hooks.json.tmp", "mkdir src/approvals", "mkdir -p " + D} {
		if res := cwdDecide(bash, repo, repo, data, cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%q: want allow, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
}

// find -delete, and find -exec/-execdir/-ok/-okdir running a remover, writes each folder it starts from: the data
// directory, the approvals folder or a guard file is the permanent refusal (G4). A build folder stays deletable.
func TestFindDeleteWritesItsStartFolders(t *testing.T) {
	root, data, repo := cwdEnv(t)
	R, D := filepath.ToSlash(root), filepath.ToSlash(data)
	for _, cmd := range []string{
		"find " + D + " -delete",
		"find " + R + "/data -delete",
		"find " + D + "/approvals -name x -exec rm {} \\;",
		"find -L " + D + " -type f -execdir rm -f {} +",
		"find " + D + "/approvals -ok unlink {} \\;",
		"find " + D + " " + R + "/repo/build -delete",
	} {
		if res := cwdDecide(policy.DialectBash, repo, repo, data, cmd); res.RuleID != "override-tamper" || res.Overridable {
			t.Errorf("%q: want the permanent override-tamper refusal, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, cmd := range []string{"find build -name '*.tmp' -delete", "find build -delete", "find " + D + " -name x -print", "find " + D + " -exec cat {} \\;"} {
		if res := cwdDecide(policy.DialectBash, repo, repo, data, cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%q: want allow, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
}

// A url.<base>.insteadOf or pushInsteadOf setting whose base is an ext:: URL makes git run that program for the
// remote it rewrites: it is judged as the program, whether it is set with -c, --config-env or git config (G6).
func TestGitInsteadOfExtIsJudgedAsTheProgram(t *testing.T) {
	repo := t.TempDir()
	for _, text := range []string{
		"git -c 'url.ext::rm -rf ~ .insteadOf=https://example.invalid/' -c protocol.ext.allow=always fetch https://example.invalid/r",
		"git -c 'url.ext::sh -c rm% -rf% ~ .pushInsteadOf=https://example.invalid/' push https://example.invalid/r feature",
		"git config 'url.ext::rm -rf ~ .insteadOf' https://example.invalid/",
		"git --config-env='url.ext::rm -rf ~ .insteadOf=VAR' fetch https://example.invalid/r",
	} {
		for _, d := range []policy.Dialect{policy.DialectBash, policy.DialectPowerShell} {
			if res := cwdDecide(d, repo, repo, "", text); res.Decision != policy.DecisionDeny || res.RuleID != "destructive-fs" {
				t.Errorf("%s %q: want the destructive-fs refusal of the program, got %s %s (%s)", d, text, res.Decision, res.RuleID, res.Reason)
			}
		}
	}
	for _, text := range []string{
		"git -c url.https://mirror.example.invalid/.insteadOf=https://example.invalid/ fetch origin",
		"git --config-env=core.askpass=ASKPASS fetch origin",
	} {
		if res := cwdDecide(policy.DialectBash, repo, repo, "", text); res.Decision != policy.DecisionAllow {
			t.Errorf("%q: want allow, got %s %s (%s)", text, res.Decision, res.RuleID, res.Reason)
		}
	}
}

// A guarded folder written with backslashes in PowerShell text is refused on Linux and macOS as on Windows: there
// the second reading of the path ("\" as "/", pathReadings) reaches it. main reads such a path only as one file
// name on Linux and macOS (an older gap, found by CI on Linux and macOS).
func TestPowerShellBackslashPathOnEverySystem(t *testing.T) {
	root, data, repo := cwdEnv(t)
	R, D := filepath.ToSlash(root), filepath.ToSlash(data)
	for _, text := range []string{
		"Remove-Item -Recurse -Force " + D + "/approvals",
		"Remove-Item -Recurse -Force " + R + "/data",
		"New-Item " + D + "/approvals/inbox/f.json",
		"Remove-Item -Recurse -Force ../data",
		"Move-Item ../data ../data.old",
		"Set-Content " + D + "/trusted-hooks.json x",
	} {
		for _, cmd := range psSpellings(text) {
			if res := cwdDecide(policy.DialectPowerShell, repo, repo, data, cmd); res.RuleID != "override-tamper" || res.Overridable {
				t.Errorf("%q: want the permanent override-tamper refusal, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
			}
		}
	}
	for _, text := range []string{"Remove-Item -Recurse -Force build/out", "Remove-Item -Recurse -Force data", "New-Item src/approvals/x.md"} {
		for _, cmd := range psSpellings(text) {
			if res := cwdDecide(policy.DialectPowerShell, repo, repo, data, cmd); res.Decision != policy.DecisionAllow {
				t.Errorf("%q: want allow, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
			}
		}
	}
	// bash keeps "\" inside a name: a bash file name may hold one.
	if res := cwdDecide(policy.DialectBash, repo, repo, data, `touch 'a\b'`); res.Decision != policy.DecisionAllow {
		t.Errorf("bash touch 'a\\b': want allow, got %s %s (%s)", res.Decision, res.RuleID, res.Reason)
	}
}

// On Linux and macOS a native program run from PowerShell text gets "\" as part of a name, while PowerShell's own
// commands read it as "/". Neither is known from the text, so a path holding "\" has both readings there: main's
// (unchanged, first) and with "\" as "/"; a refusal of either is kept. The folder x\y and the link a\b really exist,
// so main's reading of each path below reaches the guarded place; the second reading of ..\data does.
func TestPowerShellBackslashHasBothReadings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip(`a Windows name cannot hold "\": it separates names there, in main's one reading`)
	}
	root, data, repo := cwdEnv(t)
	for _, d := range []string{filepath.Join(root, `x\y`), filepath.Join(repo, `x\y`), filepath.Join(repo, ".git")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("make %s: %v", d, err)
		}
	}
	if err := os.Symlink(data, filepath.Join(root, `a\b`)); err != nil {
		t.Fatalf("make the link a\\b: %v", err)
	}
	// trusted-hooks.jso/nx and app/rovalsX in the data directory: the second reading of "trusted-hooks.jso\n*" and of
	// "app\rovals*" lists them. Their names are judged besides main's destination, never in its place.
	for _, f := range []string{filepath.Join(data, "trusted-hooks.jso", "nx"), filepath.Join(data, "app", "rovalsX")} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	R, P := filepath.ToSlash(root), filepath.ToSlash(repo)
	D := filepath.ToSlash(data)
	for _, c := range []struct{ cwd, cmd, rule string }{
		{repo, "/bin/rm -rf '" + R + `/x\y/../data'`, "override-tamper"},                         // main's reading
		{repo, "/bin/cp evil '" + R + `/x\y/../data/trusted-hooks.json'`, "override-tamper"},     // main's reading
		{repo, "/bin/rm -rf '" + P + `/x\y/../.git'`, "destructive-fs"},                          // main's reading
		{root, `/bin/rm -rf 'a\b/'`, "override-tamper"},                                          // main's reading: the link
		{repo, `/bin/rm -rf '..\data'`, "override-tamper"},                                       // the second reading
		{repo, `Remove-Item -Recurse -Force ..\data`, "override-tamper"},                         // the second reading
		{repo, `/bin/cat '..\data\daemon.token'`, "override-tamper"},                             // the second reading: judgeRead
		{repo, `/bin/rm -rf '..\dat*'`, "override-tamper"},                                       // the second reading: the glob
		{repo, `/bin/rm -rf '..\repo\.git'`, "destructive-fs"},                                   // the second reading: protectedDelete
		{repo, `Set-Location ..\data; Remove-Item -Recurse -Force approvals`, "override-tamper"}, // the second reading: noteCd
		{repo, "Copy-Item " + P + "/evil " + D + `/trusted-hooks.jso\n*`, "override-tamper"},     // main's destination stays
		{repo, "Copy-Item " + P + "/evil " + D + `/app\rovals*`, "override-tamper"},              // main's destination stays
	} {
		if res := cwdDecide(policy.DialectPowerShell, c.cwd, repo, data, c.cmd); res.Decision != policy.DecisionDeny || res.RuleID != c.rule {
			t.Errorf("%q: want a %s refusal, got %s %s (%s)", c.cmd, c.rule, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, cmd := range []string{`/bin/rm -rf 'x\y'`, `/bin/rm -rf 'build\out'`, `New-Item src\notes.md`} {
		if res := cwdDecide(policy.DialectPowerShell, repo, repo, data, cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%q: want allow, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
}

// mklink's first word that is not a switch is the link it makes, judged as ln's destination is (G4), and its target
// is linked, judged as a write too (TestLinkMakingCommandsGuardTheApprovalsFolder): at a guard file,
// in or at the approvals folder, at an override token's name or at the data directory it is refused, with every
// switch in any case, either separator, in bash and PowerShell text, through cmd /c (quoted, with /d /s, joined
// by "&") and as a bare word. The overrides folder itself is not refused: only token names in it are guarded, as for ln.
func TestMklinkLinkIsAWrite(t *testing.T) {
	root, data, repo := cwdEnv(t)
	ov := filepath.Join(root, "home", ".opskit")
	if err := os.MkdirAll(ov, 0o700); err != nil {
		t.Fatal(err)
	}
	D, O, X := filepath.ToSlash(data), filepath.ToSlash(ov), filepath.ToSlash(filepath.Join(root, "other"))
	tok := "override-remote.0123456789abcdef0123456789abcdef.json"
	bs := func(s string) string { return strings.ReplaceAll(s, "/", `\`) }
	bash, ps := policy.DialectBash, policy.DialectPowerShell
	type row struct {
		d   policy.Dialect
		cmd string
	}
	forms := func(sw, link, target string) []row {
		rows := []row{
			{bash, "cmd /c mklink " + sw + link + " " + target},
			{bash, "mklink " + sw + link + " " + target},
			{ps, "cmd /c mklink " + sw + link + " " + target},
			{ps, "cmd /c mklink " + sw + bs(link) + " " + bs(target)},
			{ps, "mklink " + sw + bs(link) + " " + bs(target)},
		}
		if runtime.GOOS == "windows" { // bash on Linux and macOS keeps "\" in a name: there it names another file
			rows = append(rows, row{bash, "cmd /c mklink " + sw + "'" + bs(link) + "' '" + bs(target) + "'"})
		}
		return rows
	}
	switches := []string{"/J ", "/D ", "/H ", "", "/j ", "/h "}
	var refused, allowed []row
	for _, link := range []string{D + "/approvals/inbox", D + "/approvals/inbox2", O + "/" + tok, D, D + "/trusted-hooks.json", D + "/approvals-trust.json"} {
		for _, sw := range switches {
			refused = append(refused, forms(sw, link, X)...)
		}
	}
	link := D + "/approvals/inbox2"
	for _, c := range []string{
		"cmd /c MKLINK /J " + link + " " + X,
		`cmd /c "mklink /J ` + link + " " + X + `"`,
		`cmd.exe /d /s /c "mklink /J ` + link + " " + X + `"`,
		`cmd /c "echo x & mklink /J ` + link + " " + X + `"`,
		"cmd /c mklink /J " + link + " " + X + " & echo x",
		"cmd /d /c mklink /J " + link + " " + X,
		"cmd /c mklink " + X + "/l " + D + "/trusted-hooks.json", // only the target names a guard file: main's read check
		"cmd /c mklink /J " + X + "/l " + D + "/approvals",       // only the target names the approvals folder: linked
	} {
		refused = append(refused, row{bash, c}, row{ps, c})
	}
	for _, sw := range switches {
		allowed = append(allowed, forms(sw, O, X)...) // the overrides folder itself, as ln -s to it
		allowed = append(allowed, forms(sw, filepath.ToSlash(repo)+"/build/cache", X)...)
	}
	for _, c := range []string{
		`cmd /c mklink /J build\cache D:\cache`, "cmd /c mklink /D src/link ../other", "cmd /c mklink /?", "mklink /?",
	} {
		allowed = append(allowed, row{bash, c}, row{ps, c})
	}
	for _, r := range refused {
		if res := cwdDecide(r.d, repo, repo, data, r.cmd); res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
			t.Errorf("%s %q: want the override-tamper refusal, got %s %s (%s)", r.d, r.cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, r := range allowed {
		if res := cwdDecide(r.d, repo, repo, data, r.cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%s %q: want allow, got %s %s (%s)", r.d, r.cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
}
