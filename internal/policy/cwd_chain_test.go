package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// cwdEnv is a root folder that holds a data directory "data" (with the guard's files and its approvals folder) and
// a repository "repo" (with a build folder and a folder that shares the data directory's name).
func cwdEnv(t *testing.T) (root, data, repo string) {
	t.Helper()
	root = t.TempDir()
	data = filepath.Join(root, "data")
	repo = filepath.Join(root, "repo")
	for _, d := range []string{filepath.Join(data, policy.ApprovalsDirName, "inbox"), filepath.Join(repo, "build"), filepath.Join(repo, "data"), filepath.Join(repo, "src")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(data, "trusted-hooks.json"), filepath.Join(data, "daemon.token"), filepath.Join(data, "approvals-trust.json")} {
		if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root, data, repo
}

// psSpellings is a PowerShell text as written and, when it holds a "/", with every "/" written "\": PowerShell
// separates names with either on every system, so both must be judged alike on Linux, macOS and Windows.
func psSpellings(cmd string) []string {
	if !strings.Contains(cmd, "/") || strings.Contains(cmd, "://") {
		return []string{cmd}
	}
	return []string{cmd, strings.ReplaceAll(cmd, "/", `\`)}
}

func cwdDecide(d policy.Dialect, cwd, repo, data, cmd string) policy.Result {
	tool := "Bash"
	if d == policy.DialectPowerShell {
		tool = "PowerShell"
	}
	return policy.Evaluate(policy.Request{ToolName: tool, Command: cmd, Dialect: d, Cwd: cwd, RepoRoot: repo, DataDir: data})
}

// A command is judged in the folder its cd chain leads to: removing, renaming or replacing the data directory, or
// writing into its approvals folder, by a relative name from a folder the chain went to is refused as the absolute
// form is (G2, G5), and a delete of "." inside a guarded folder is the permanent refusal too (G3).
func TestCwdChainReachesGuardFolders(t *testing.T) {
	root, data, repo := cwdEnv(t)
	s := filepath.ToSlash
	R, D := s(root), s(data)
	bash, ps := policy.DialectBash, policy.DialectPowerShell
	refused := []struct {
		d   policy.Dialect
		cmd string
	}{
		// G2: the data directory from its parent.
		{bash, "cd " + D + "/.. && rm -rf data"},
		{bash, "cd " + D + "/.. && rm -r data"},
		{bash, "cd " + D + "/.. && mv data data.old"},
		{bash, "cd " + D + "/.. && mv elsewhere data/trusted-hooks.json"},
		{bash, "cd " + R + "; rm -rf ./data/"},
		{bash, "cd " + R + "/repo && cd .. && rm -rf data"},
		{bash, "pushd " + R + " && rm -rf data"},
		{bash, "cd " + D + "/approvals && cd ../.. && rm -rf data"},
		{ps, "Set-Location " + R + "; Remove-Item -Recurse -Force data"},
		{ps, "Push-Location " + R + "; Remove-Item data -Recurse"},
		{ps, "Set-Location " + R + "; Move-Item data data.old"},
		{ps, "Set-Location " + R + "; Rename-Item data data.old"},
		{ps, "cd " + R + "; Remove-Item -Recurse .\\data"},
		// G3: "." inside a guarded folder.
		{bash, "cd " + D + " && rm -rf ."},
		{bash, "cd " + D + " && rm -rf ./"},
		{bash, "cd " + D + "/approvals && rm -rf ."},
		{ps, "Set-Location " + D + "; Remove-Item -Recurse -Force ."},
		// G5: the approvals folder by a cd chain.
		{bash, "cd " + D + "/.. && cd data/approvals/inbox && echo x > f.json"},
		{bash, "cd " + D + "/.. && cd data && rm -rf approvals"},
		{bash, "cd " + R + " && touch data/approvals/inbox/f.json"},
		{ps, "Set-Location " + R + "; Set-Location data/approvals/inbox; New-Item f.json"},
		// G5: a variable that holds a variable naming the data directory.
		{bash, "D=$OPSKIT_DATA_DIR; echo x > $D/approvals/inbox/f.json"},
		{bash, `D="$OPSKIT_DATA_DIR"; cp forged.json "$D/approvals/requests/f.json"`},
		{bash, "D=${OPSKIT_DATA_DIR}; rm -rf $D/approvals"},
		{bash, "export D=$OPSKIT_DATA_DIR; touch ${D}/approvals/inbox/f.json"},
		{ps, `$D = $env:OPSKIT_DATA_DIR; Set-Content "$D\approvals\inbox\f.json" x`},
		{ps, `$D = "$env:OPSKIT_DATA_DIR\approvals"; New-Item "$D\inbox\f.json"`},
		// A cd into the data directory by a variable, then the folder itself.
		{bash, "cd $OPSKIT_DATA_DIR && rm -rf ."},
		{bash, `cd "$OPSKIT_DATA_DIR" && rm -rf ./`},
	}
	for _, c := range refused {
		texts := []string{c.cmd}
		if c.d == ps {
			texts = psSpellings(c.cmd)
		}
		for _, cmd := range texts {
			res := cwdDecide(c.d, repo, repo, data, cmd)
			if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" || res.Overridable {
				t.Errorf("%s %q: want the permanent override-tamper refusal, got %s %s overridable=%v (%s)", c.d, cmd, res.Decision, res.RuleID, res.Overridable, res.Reason)
			}
		}
	}
}

// Ordinary work after a cd keeps working: a folder that only shares the data directory's name, a build folder's
// contents, mkdir and touch where nothing is guarded.
func TestCwdChainOrdinaryWork(t *testing.T) {
	_, data, repo := cwdEnv(t)
	bash, ps := policy.DialectBash, policy.DialectPowerShell
	allowed := []struct {
		d   policy.Dialect
		cmd string
	}{
		{bash, "rm -rf data"},
		{bash, "cd src && rm -rf ../data"},
		{bash, "cd build && rm -rf data"},
		{bash, "mv data data.old"},
		{bash, "cd src && mv ../data ../data.old"},
		{bash, "cd build && mkdir -p out && touch out/x"},
		{bash, "mkdir approvals && touch trusted-hooks.json.bak"},
		{bash, "cd build && rm -rf out"},
		// PowerShell runs the next statement after a failed Set-Location: "..\data" is judged from both folders.
		{ps, "Set-Location src; Remove-Item -Recurse -Force data"},
		{ps, "Set-Location src; Remove-Item -Recurse -Force ..\\src\\data"},
		{ps, "Set-Location build; New-Item -ItemType Directory out"},
	}
	for _, c := range allowed {
		texts := []string{c.cmd}
		if c.d == ps {
			texts = psSpellings(c.cmd)
		}
		for _, cmd := range texts {
			if res := cwdDecide(c.d, repo, repo, data, cmd); res.Decision != policy.DecisionAllow {
				t.Errorf("%s %q: want allow, got %s %s (%s)", c.d, cmd, res.Decision, res.RuleID, res.Reason)
			}
		}
	}
}

// A destructive-fs refusal after a cd chain is judged twice: in the text's own reading, with the action as written
// ("rm-rf:."), as the floor always judged it, and in the folder the chain leads to, with that folder in its action
// ("rm-rf:build"). An override for "rm -rf ." in one folder so never releases the same text in another (G3).
func TestDestructiveKeyBindsTheFolderACdChainReaches(t *testing.T) {
	_, data, repo := cwdEnv(t)
	plain := cwdDecide(policy.DialectBash, repo, repo, data, "rm -rf .")
	if plain.RuleID != "destructive-fs" || plain.ActionKey != "rm-rf:." || !plain.Overridable {
		t.Fatalf("rm -rf . in the repository: want the overridable rm-rf:. refusal as before, got %+v", plain)
	}
	for _, c := range []struct {
		d    policy.Dialect
		cmd  string
		keys []string
	}{
		{policy.DialectBash, "cd build && rm -rf .", []string{"rm-rf:.", "rm-rf:build"}},
		{policy.DialectBash, "cd src && cd ../build && rm -rf .", []string{"rm-rf:.", "rm-rf:build"}},
		{policy.DialectPowerShell, "Set-Location build; Remove-Item -Recurse -Force .", []string{"rm-rf:.", "rm-rf:build"}},
		// A folder the text does not spell out: the text's own reading alone, as before.
		{policy.DialectBash, "cd $SOMEWHERE && rm -rf .", []string{"rm-rf:."}},
	} {
		res := cwdDecide(c.d, repo, repo, data, c.cmd)
		if res.Decision != policy.DecisionDeny || res.RuleID != "destructive-fs" || !res.Overridable {
			t.Errorf("%q: want an overridable destructive-fs refusal, got %+v", c.cmd, res)
			continue
		}
		for _, k := range c.keys {
			if !strings.Contains(res.Reason, `--action "`+k+`"`) {
				t.Errorf("%q: want an override naming %q, got %s", c.cmd, k, res.Reason)
			}
		}
		if n := strings.Count(res.Reason, "opskit override "); n != len(c.keys) {
			t.Errorf("%q: want %d overrides, got %d: %s", c.cmd, len(c.keys), n, res.Reason)
		}
	}
}

// Making anything at a guard file's path (a FIFO, a device node, a directory, a link) writes it (G4).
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
	for _, cmd := range []string{
		"New-Item -ItemType Directory " + D + "/approvals-trust.json",
		"Set-Location " + D + "; New-Item -ItemType SymbolicLink -Path daemon.token -Target C:/x",
		"Set-Location " + D + "; mkdir trusted-hooks.json",
		"Set-Location " + D + "; md trusted-hooks.json",
	} {
		if res := cwdDecide(ps, repo, repo, data, cmd); res.RuleID != "override-tamper" || res.Overridable {
			t.Errorf("powershell %q: want the permanent override-tamper refusal, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
	for _, cmd := range []string{"mkfifo build/pipe", "mkdir -p build/out", "mknod build/dev p", "cd build && mkfifo trusted-hooks.json.tmp", "mkdir src/approvals"} {
		if res := cwdDecide(bash, repo, repo, data, cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%q: want allow, got %s %s (%s)", cmd, res.Decision, res.RuleID, res.Reason)
		}
	}
}
