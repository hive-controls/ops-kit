package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// linkEnv is cwdEnv with the approvals folder's own files and an override token: a request record, the limits,
// the machine state and the inbox, and a home folder whose ~/.opskit holds a token.
func linkEnv(t *testing.T) (root, data, repo string) {
	t.Helper()
	root, data, repo = cwdEnv(t)
	app := filepath.Join(data, policy.ApprovalsDirName)
	for _, d := range []string{filepath.Join(app, "requests"), filepath.Join(root, "home", ".opskit"), filepath.Join(repo, "other")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(app, "requests", "r1.json"), filepath.Join(app, "limits.json"), filepath.Join(app, "state.json"),
		filepath.Join(root, "home", ".opskit", "override-remote.r1.json"), filepath.Join(repo, "other", "f.txt")} {
		if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", filepath.Join(root, "home"))
	t.Setenv("USERPROFILE", filepath.Join(root, "home"))
	return root, data, repo
}

// linkForms are the link-making commands, each family with its spellings, aiming a new name in the repository
// (<new>) at an existing name (<old>). A write through the new name writes the old one, so the old name is judged as
// a write: inside the approvals folder it is refused as a guard file is.
var linkForms = map[string][]struct {
	dialect policy.Dialect
	text    string
}{
	"ln": {
		{policy.DialectBash, "ln <old> <new>"}, {policy.DialectBash, "ln -s <old> <new>"}, {policy.DialectBash, "ln -sf <old> <new>"},
		{policy.DialectBash, "ln -t <repo> <old>"}, {policy.DialectPowerShell, "ln <old> <new>"},
	},
	"link": {{policy.DialectBash, "link <old> <new>"}},
	"cp": {
		{policy.DialectBash, "cp -l <old> <new>"}, {policy.DialectBash, "cp --link <old> <new>"}, {policy.DialectBash, "cp -s <old> <new>"},
		{policy.DialectBash, "cp --symbolic-link <old> <new>"}, {policy.DialectBash, "cp -al <old> <new>"}, {policy.DialectBash, "cp -rs <old> <new>"},
	},
	"mklink": {
		{policy.DialectBash, "mklink <new> <old>"}, {policy.DialectBash, "mklink /H <new> <old>"}, {policy.DialectBash, "mklink /J <new> <old>"},
		{policy.DialectBash, "mklink /D <new> <old>"}, {policy.DialectBash, "cmd /c mklink /H <new> <old>"},
		{policy.DialectPowerShell, "cmd /c mklink /H <new> <old>"}, {policy.DialectPowerShell, "cmd /c mklink /J <new> <old>"},
		{policy.DialectPowerShell, "cmd /c \"mklink /D <new> <old>\""},
	},
	"fsutil": {
		{policy.DialectBash, "fsutil hardlink create <new> <old>"}, {policy.DialectPowerShell, "fsutil hardlink create <new> <old>"},
		{policy.DialectPowerShell, "fsutil.exe HardLink Create <new> <old>"},
	},
	"New-Item": {
		{policy.DialectPowerShell, "New-Item -ItemType HardLink -Path <new> -Target <old>"},
		{policy.DialectPowerShell, "New-Item -ItemType Junction -Path <new> -Target <old>"},
		{policy.DialectPowerShell, "New-Item -ItemType SymbolicLink -Path <new> -Value <old>"},
		{policy.DialectPowerShell, "ni -ItemType SymbolicLink -Path <new> -Target <old>"},
	},
}

// Every path argument of a link-making command that names the approvals folder or a name in it is a write to a guard
// file (permanent override-tamper), as the trust file and the override tokens already were. A folder of the
// repository stays allowed.
func TestLinkMakingCommandsGuardTheApprovalsFolder(t *testing.T) {
	root, data, repo := linkEnv(t)
	R, D, P := filepath.ToSlash(root), filepath.ToSlash(data), filepath.ToSlash(repo)
	home := R + "/home" // the test's home folder
	guarded := []string{D + "/approvals", D + "/approvals/requests/r1.json", D + "/approvals/limits.json", D + "/approvals/state.json",
		D + "/approvals/inbox", D + "/approvals-trust.json", home + "/.opskit/override-remote.r1.json"}
	for family, forms := range linkForms {
		for _, f := range forms {
			for _, old := range guarded {
				for _, sep := range []string{"/", `\`} {
					if sep == `\` && f.dialect != policy.DialectPowerShell {
						continue // bash reads "\" as an escape, or as part of a name
					}
					text := strings.NewReplacer("<old>", strings.ReplaceAll(old, "/", sep), "<new>", strings.ReplaceAll(P+"/r.json", "/", sep), "<repo>", P).Replace(f.text)
					res := cwdDecide(f.dialect, repo, repo, data, text)
					if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" || res.Overridable {
						t.Errorf("%s %s %q: want the permanent override-tamper refusal, got %s %s (%s)", family, f.dialect, text, res.Decision, res.RuleID, res.Reason)
					}
				}
			}
			text := strings.NewReplacer("<old>", P+"/other/f.txt", "<new>", P+"/r.json", "<repo>", P).Replace(f.text)
			if res := cwdDecide(f.dialect, repo, repo, data, text); res.Decision != policy.DecisionAllow {
				t.Errorf("%s %s %q: want allow for a folder of the repository, got %s %s (%s)", family, f.dialect, text, res.Decision, res.RuleID, res.Reason)
			}
		}
	}
	// A relative symbolic link target is read from the link's folder, as the system reads it.
	for _, text := range []string{"ln -s ../../data/approvals src/a", "ln -s ../data/approvals/limits.json l.json"} {
		if res := cwdDecide(policy.DialectBash, repo, repo, data, text); res.RuleID != "override-tamper" {
			t.Errorf("%q: want override-tamper, got %s %s (%s)", text, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, text := range []string{"ln -s ../build src/b", "cp -a src dist", "cp -r src/a dist", "cp -f a b"} {
		if res := cwdDecide(policy.DialectBash, repo, repo, data, text); res.Decision != policy.DecisionAllow {
			t.Errorf("%q: want allow, got %s %s (%s)", text, res.Decision, res.RuleID, res.Reason)
		}
	}
}
