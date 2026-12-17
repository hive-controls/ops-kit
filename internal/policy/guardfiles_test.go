package policy_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// guardEnv is a data directory holding the guard's files, a repository beside it, and an evaluator for both. The
// rules a test could hide behind are disabled; override-tamper is permanent, so disabling it changes nothing. The
// repository has build output to glob over, and a fixture under a guard file's name.
func guardEnv(t *testing.T) (root, dataDir, repo string, eval func(tool, cwd, cmd string, paths ...string) policy.Result) {
	t.Helper()
	root = t.TempDir()
	dataDir = filepath.Join(root, "data")
	repo = filepath.Join(root, "repo")
	for _, d := range []string{dataDir, filepath.Join(repo, "testdata"), filepath.Join(repo, "build", "sub"),
		filepath.Join(repo, "dist"), filepath.Join(repo, "public"), filepath.Join(repo, "src")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{
		filepath.Join(dataDir, "trusted-hooks.json"), filepath.Join(dataDir, "daemon.token"),
		filepath.Join(repo, "testdata", "trusted-hooks.json"), filepath.Join(repo, "forged.json"),
		filepath.Join(repo, "package.json"), filepath.Join(repo, "build", "trusted-hooks.json"),
		filepath.Join(repo, "build", "app.js"), filepath.Join(repo, "public", "index.html"),
		filepath.Join(repo, "src", "main.go"),
	} {
		if err := os.WriteFile(f, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pol := formats.PolicyConfig{DisabledRules: []string{"override-tamper", "destructive-fs", "unparsed-shell", "indirect-shell-exec"}}
	eval = func(tool, cwd, cmd string, paths ...string) policy.Result {
		return policy.Evaluate(policy.Request{ToolName: tool, Command: cmd, Paths: paths, Cwd: cwd, RepoRoot: repo, DataDir: dataDir, Policy: pol})
	}
	return root, dataDir, repo, eval
}

// A command is judged by the names it would write and where it would write them. A guard file name in the data
// directory, the data directory itself or its place is denied; the same name anywhere else is allowed. Where the
// place is not known (a variable, or a relative path after cd), a guard file name or the data directory's name is
// denied. Reading is denied only in the data directory.
func TestGuardFilesAreProtected(t *testing.T) {
	root, dataDir, repo, eval := guardEnv(t)
	slash := filepath.ToSlash
	ledger := slash(filepath.Join(dataDir, "trusted-hooks.json"))
	lifecycle := slash(filepath.Join(dataDir, "trusted-lifecycle-hooks.json"))
	token := slash(filepath.Join(dataDir, "daemon.token"))
	data := slash(dataDir)

	blocked := []struct {
		name, tool, cwd, cmd string
		paths                []string
	}{
		{"write tool", "Write", repo, "", []string{ledger}},
		{"edit tool, native separators", "Edit", repo, "", []string{filepath.Join(dataDir, "trusted-lifecycle-hooks.json")}},
		{"unknown tool counts as a write", "mcp__fs__move_file", repo, "", []string{token}},
		{"read tool, data directory", "Read", repo, "", []string{token}},
		{"redirect", "Bash", repo, `echo '{}' > ` + ledger, nil},
		{"append redirect", "Bash", repo, `echo x >> ` + lifecycle, nil},
		{"rm", "Bash", repo, "rm -f " + ledger, nil},
		{"cp over", "Bash", repo, "cp evil.json " + ledger, nil},
		{"mv away", "Bash", repo, "mv " + token + " /tmp/t", nil},
		{"tee", "Bash", repo, "echo x | tee " + ledger, nil},
		{"bare name in data dir", "Bash", dataDir, "rm trusted-hooks.json", nil},
		{"bare name read in data dir", "Bash", dataDir, "cat daemon.token", nil},
		{"install", "Bash", repo, "install -m 600 forged.json " + ledger, nil},
		{"dd of=", "Bash", repo, "dd if=forged.json of=" + ledger, nil},
		{"sed -i", "Bash", repo, "sed -i s/a/b/ " + ledger, nil},
		{"copy-item", "Bash", repo, "copy-item forged.json -Destination " + ledger, nil},
		{"xcopy with switches", "Bash", repo, "xcopy forged.json " + ledger + " /Y", nil},
		{"robocopy a name into the data directory", "Bash", repo, "robocopy testdata " + data + " trusted-hooks.json", nil},
		{"robocopy a wildcard into the data directory", "Bash", repo, "robocopy build " + data + " '*.json' /R:1", nil},
		{"robocopy a tree into the data directory", "Bash", repo, "robocopy build " + data + " /E", nil},
		{"curl -o", "Bash", repo, "curl -sSo " + ledger + " https://example.invalid/x", nil},
		{"curl --output=", "Bash", repo, "curl --output=" + ledger + " https://example.invalid/x", nil},
		{"wget -O", "Bash", repo, "wget -O " + token + " https://example.invalid/x", nil},
		{"Invoke-WebRequest -OutFile", "Bash", repo, "Invoke-WebRequest https://example.invalid/x -OutFile " + ledger, nil},

		// Reviewer: a forged ledger staged under the protected name elsewhere, then copied into the data directory.
		{"reviewer: forge then copy in", "Bash", repo, `cp forged.json trusted-hooks.json && cp trusted-hooks.json $D/`, nil},
		{"copy a file of that name into a directory behind a variable", "Bash", repo, `cp testdata/trusted-hooks.json "$D"`, nil},
		{"copy into the data directory by -t", "Bash", repo, "cp -t " + data + " testdata/trusted-hooks.json", nil},
		{"copy a fixture into the data directory", "Bash", repo, "cp testdata/trusted-hooks.json " + data + "/", nil},
		{"glob of build output into the data directory", "Bash", repo, "cp build/* " + data, nil},

		// A relative name after the command line changed directory has no known place.
		{"cd, then copy over the name", "Bash", repo, "cd x && cp forged.json trusted-hooks.json", nil},
		{"pushd, then touch the token", "Bash", repo, "pushd x; touch daemon.token", nil},
		{"Set-Location, then write", "Bash", repo, "Set-Location x; echo x > trusted-lifecycle-hooks.json", nil},

		// A variable the walk cannot resolve: the name, or the data directory's name, decides.
		{"redirect behind a variable", "Bash", repo, `echo '{}' > "$LOCALAPPDATA/ops-kit/trusted-hooks.json"`, nil},
		{"cp behind a variable", "Bash", repo, `cp forged.json "$LOCALAPPDATA/ops-kit/trusted-hooks.json"`, nil},
		{"read behind a variable, data directory name", "Bash", repo, `cat "$XDG_DATA_HOME/data/daemon.token"`, nil},
		{"glob behind a variable", "Bash", repo, `cp forged.json "$D"/truste?-hooks.json`, nil},
		{"short name behind a variable", "Bash", repo, `cp forged.json "$D/TRUSTE~1.JSO"`, nil},
		{"curl to a variable", "Bash", repo, `curl -o "$D/daemon.token" https://example.invalid/x`, nil},

		// Globs and braces, expanded as the shell would.
		{"glob", "Bash", repo, "cp forged.json " + data + "/trusted-*.json", nil},
		{"brace", "Bash", repo, "echo x | tee " + data + "/{x,trusted-hooks.json}", nil},
		{"brace in a source copied into the data directory", "Bash", repo, "cp testdata/{a,trusted-hooks}.json " + data, nil},
		{"redirect to a glob", "Bash", repo, "echo x > " + data + "/daemon.*", nil},

		// The data directory itself, and its place.
		{"rm the data directory", "Bash", repo, "rm -rf " + data, nil},
		{"mv the data directory away", "Bash", repo, "mv " + data + " /tmp/old", nil},
		{"mv a forged directory into place", "Bash", repo, `mv /tmp/fake "$OPSKIT_DATA_DIR"`, nil},
		{"mv a tree of the app's name into a variable's place", "Bash", repo, `mv /tmp/ops-kit "$XDG_DATA_HOME"`, nil},
		{"rm the data directory behind a variable", "Bash", repo, `rm -rf "$LOCALAPPDATA/ops-kit"`, nil},
		{"rm the data directory by glob", "Bash", repo, "rm -rf " + slash(root) + "/da*", nil},
		{"move a directory of its name into its parent", "Bash", repo, "mv /tmp/stage/data " + slash(root), nil},
		{"copy unknown contents into its parent", "Bash", repo, "cp -r /tmp/stage/. " + slash(root), nil},
		{"rsync unknown contents into its parent", "Bash", repo, "rsync -a /tmp/stage/ " + slash(root), nil},
		{"extract into it", "Bash", repo, "tar xf forged.tar -C " + data, nil},
		{"extract into it, -C attached", "Bash", repo, "tar xf forged.tar -C" + data, nil},
		{"extract into its parent", "Bash", repo, "tar -xf forged.tar --directory=" + slash(root), nil},
		{"unzip into it", "Bash", repo, "unzip forged.zip -d " + data, nil},
		{"rm the data directory by a cmd variable", "Bash", repo, `rmdir /s /q '%LOCALAPPDATA%\ops-kit'`, nil},
		{"rm the data directory by its last two names", "Bash", repo, `rm -rf "$SOMEWHERE/` + filepath.Base(root) + `/data"`, nil},

		// Windows spellings of a path in the data directory.
		{"stream suffix", "Bash", repo, "echo x > " + ledger + "::$DATA", nil},
		{"upper case", "Bash", repo, "cp forged.json " + data + "/TRUSTED-HOOKS.JSON", nil},
	}
	for _, tc := range blocked {
		t.Run(tc.name, func(t *testing.T) {
			res := eval(tc.tool, tc.cwd, tc.cmd, tc.paths...)
			if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
				t.Fatalf("%q %v must be denied by override-tamper, got %+v", tc.cmd, tc.paths, res)
			}
		})
	}

	// A data directory not created yet: a tree moved to where its parent would be takes its place.
	t.Run("move into a parent that does not exist yet", func(t *testing.T) {
		fresh := filepath.Join(root, "fresh", "ops-kit")
		res := policy.Evaluate(policy.Request{ToolName: "Bash", Command: "mv /tmp/stage " + slash(filepath.Dir(fresh)), Cwd: repo, RepoRoot: repo, DataDir: fresh})
		if res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
			t.Fatalf("must be denied by override-tamper, got %+v", res)
		}
	})

	allowed := []struct {
		name, tool, cmd string
		paths           []string
	}{
		// A guard file name whose place is known and is not the data directory.
		{"write tool on a fixture", "Write", "", []string{"testdata/trusted-hooks.json"}},
		{"edit tool on a fixture, repository path", "Edit", "", []string{"internal/policy/testdata/trusted-hooks.json"}},
		{"write tool, absolute path outside", "Write", "", []string{slash(filepath.Join(repo, "x", "daemon.token"))}},
		{"redirect to a fixture", "Bash", `echo '{}' > internal/policy/testdata/trusted-hooks.json`, nil},
		{"cp to a fixture", "Bash", "cp forged.json testdata/trusted-hooks.json", nil},
		{"cp under the name elsewhere", "Bash", "cp forged.json /tmp/x/trusted-hooks.json", nil},
		{"touch in the repository", "Bash", "touch trusted-lifecycle-hooks.json", nil},
		{"ln in the repository", "Bash", "ln -sf /tmp/forged trusted-hooks.json", nil},
		{"short name in the repository", "Bash", "echo x > DAEMON~1.TOK", nil},
		{"another name into the data directory", "Bash", "cp forged.json " + data + "/notes.json", nil},
		// The shell expands the braces to three words: cp refuses to copy two files onto one that is not a directory.
		{"brace that leaves a file as the target", "Bash", "cp forged.json " + data + "/{x,trusted-hooks.json}", nil},
		{"curl to a file", "Bash", "curl -o out/trusted-hooks.json https://example.invalid/x", nil},

		// Globs are expanded and their matches judged (build/ holds a trusted-hooks.json).
		{"cp -r build/* dist/", "Bash", "cp -r build/* dist/", nil},
		{"mv build/* .", "Bash", "mv build/* .", nil},
		{"cp *.json dist/", "Bash", "cp *.json dist/", nil},
		{"rsync -a src/* build/", "Bash", "rsync -a src/* build/", nil},
		{"cp -r public/* .", "Bash", "cp -r public/* .", nil},
		{"cp -t dist build/*", "Bash", "cp -t dist build/*", nil},
		{"copy a directory's contents", "Bash", "cp -r build/. dist", nil},
		{"robocopy a tree elsewhere", "Bash", "robocopy build dist /E", nil},
		{"robocopy other names into the data directory", "Bash", "robocopy build " + data + " *.js", nil},
		{"xcopy a tree elsewhere", "Bash", "xcopy build dist /E /I", nil},
		{"rsync a directory's contents", "Bash", "rsync -a build/ dist", nil},

		// Reading, searching and mentioning.
		{"search pattern", "Bash", "grep -rn trusted-hooks.json internal", nil},
		{"rg", "Bash", "rg -n daemon.token", nil},
		{"history search", "Bash", "git log -S daemon.token", nil},
		{"read a fixture of the same name", "Bash", "cat testdata/trusted-hooks.json", nil},
		{"read redirect from a fixture", "Bash", "jq . < testdata/trusted-hooks.json", nil},
		{"read tool on a fixture", "Read", "", []string{"testdata/trusted-hooks.json"}},
		{"grep tool in the data directory", "Grep", "", []string{data}},
		{"list the data directory", "Bash", "ls -la " + data, nil},
		{"mention", "Bash", `echo "trusted-hooks.json is protected"`, nil},
		{"commit message", "Bash", `git commit -m "protect trusted-hooks.json and daemon.token"`, nil},
		{"commit message naming the writers", "Bash", `git commit -m "deny cp x trusted-hooks.json, curl -o daemon.token and tar -C data"`, nil},

		// Other names and other places.
		{"copy another file", "Bash", "cp testdata/trusted-hooks.json.example out.json", nil},
		{"a directory named like the data directory elsewhere", "Bash", "rm -rf build/data", nil},
		{"write elsewhere behind a variable", "Bash", `echo x > "$TMPDIR/out.json"`, nil},
		{"copy another name into a parent", "Bash", "cp notes.txt " + slash(root), nil},
		{"a sandbox named like the data directory", "Bash", `rm -rf "$TMPDIR/data" "$TMPDIR/ops-kit"`, nil},
		{"cd, then copy another name", "Bash", "cd x && cp forged.json out.json", nil},
		// Deleting a parent only deletes approvals; destructive-fs (disabled here) is the rule that judges it.
		{"removing a parent is destructive-fs's", "Bash", "rm -rf " + slash(root), nil},
	}
	for _, tc := range allowed {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			if res := eval(tc.tool, repo, tc.cmd, tc.paths...); res.Decision != policy.DecisionAllow {
				t.Fatalf("%q %v writes no guard file and must be allowed, got %+v", tc.cmd, tc.paths, res)
			}
		})
	}
}

// Everyday commands a reviewer listed, under the default policy with no rule disabled: none of them may be denied.
func TestGuardFilesFalsePositives(t *testing.T) {
	_, _, repo, _ := guardEnv(t)
	dataDir := filepath.Join(t.TempDir(), "data")
	for _, cmd := range []string{
		`rm -rf "$TMPDIR/x"`,
		`cp "$SRC" "$DST"`,
		`cp "$TMPDIR/a.json" "$OUT/b.json"`,
		`cp -r "$FIXTURES"/. "$WORK"`,
		"sed -i s/a/b/ internal/policy/testdata/trusted-hooks.json",
		"sed -i -e s/x/y/ *_test.go",
		"grep -rn trusted-hooks.json .",
		"cat testdata/trusted-hooks.json",
		"rg daemon.token internal",
		`git commit -m "rm trusted-hooks.json; cp forged.json daemon.token"`,
		"OPSKIT_DATA_DIR=/tmp/d OPSKIT_CONFIG_DIR=/tmp/c go test ./...",
		"XDG_DATA_HOME=/tmp/x XDG_CONFIG_HOME=/tmp/y make check",
		"HOME=/tmp/h go test ./internal/...",
		"opskit doctor",
		"opskit sync",
		"opskit git-gate install",
		"script/build.sh",
		"cmd /c dir",
		"cmd /c if exist go.mod echo yes",
		"cmd /c for %f in (*.go) do echo %f",
		"tar -C $TMPDIR -xf build.tar",
		`tar -xzf out.tgz -C "$TMPDIR/x"`,
		"unzip -d ~/.cache/tool tool.zip",
		"cp -r build/* dist/",
		"mv build/* .",
		"cp *.json dist/",
		"rsync -a src/* build/",
		"cp -r public/* .",
		"cp -t dist build/*",
	} {
		res := policy.Evaluate(policy.Request{ToolName: "Bash", Command: cmd, Cwd: repo, RepoRoot: repo, DataDir: dataDir})
		if res.Decision == policy.DecisionDeny {
			t.Errorf("%q must not be denied, got %+v", cmd, res)
		}
	}
}

// A link to a guard file is resolved before the name is compared.
func TestGuardFileBehindLink(t *testing.T) {
	_, dataDir, repo, eval := guardEnv(t)
	link := filepath.Join(repo, "harmless.json")
	if err := os.Symlink(filepath.Join(dataDir, "trusted-hooks.json"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	for _, cmd := range []string{"echo x > harmless.json", "cp forged.json harmless.json"} {
		if res := eval("Bash", repo, cmd); res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
			t.Fatalf("%q writes through a link to the ledger and must be denied, got %+v", cmd, res)
		}
	}
}

// git-gate finds its trust ledger through the data directory variables (HOME and USERPROFILE included). Set inline on a git command that runs
// hooks, they point it at a ledger the caller wrote: that counts as skipping the hooks. On opskit itself and on
// test runs they stay allowed, because sandboxed development sets them there.
func TestGitDataDirRedirectIsHookBypass(t *testing.T) {
	_, _, repo, eval := guardEnv(t)
	for _, cmd := range []string{
		"OPSKIT_DATA_DIR=/tmp/fake git commit -m x",
		"env LOCALAPPDATA=/tmp/fake git push origin feature",
		"XDG_DATA_HOME=/tmp/fake git -C . merge main",
		"APPDATA=/tmp/fake git revert HEAD",
		"OPSKIT_CONFIG_DIR=/tmp/fake git am patch.mbox",
		"XDG_CONFIG_HOME=/tmp/fake git rebase main",
		"env -i OPSKIT_DATA_DIR=/tmp/fake git cherry-pick abc123",
		"HOME=/tmp/fake git commit -m x",
		"USERPROFILE=C:/fake git push origin feature",
	} {
		if res := eval("Bash", repo, cmd); res.Decision != policy.DecisionDeny || res.RuleID != "git-no-verify" {
			t.Errorf("%q must be denied as a git hook bypass, got %+v", cmd, res)
		}
	}
	for _, cmd := range []string{
		"OPSKIT_DATA_DIR=/tmp/sandbox opskit doctor",
		"OPSKIT_DATA_DIR=/tmp/sandbox OPSKIT_CONFIG_DIR=/tmp/cfg go test ./...",
		"OPSKIT_DATA_DIR=/tmp/sandbox git status",
		"XDG_DATA_HOME=/tmp/x git log --oneline",
		"HOME=/tmp/h go test ./...",
	} {
		if res := eval("Bash", repo, cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%q must stay allowed, got %+v", cmd, res)
		}
	}
}

// A wildcard reads or writes a guard file only in the data directory. After cd its place is not known: it is denied
// where its directory may be the data directory, and allowed in a directory written out under another name.
func TestGuardWildcards(t *testing.T) {
	root, dataDir, repo, eval := guardEnv(t)
	data := filepath.ToSlash(dataDir)
	for _, cmd := range []string{"cat " + data + "/*", "cat " + data + "/daemon.*", "grep x " + data + "/*", "cp " + data + "/* /tmp/x/",
		"cd x && rm -f *", "cd x && rm -f ./*", "cd x && rm -f ../*", `cd x && rm -f "$D"/*`, "cd " + filepath.ToSlash(root) + " && rm -f data/*",
		"cd x && rm -f y/../data/*"} {
		if res := eval("Bash", repo, cmd); res.Decision != policy.DecisionDeny || res.RuleID != "override-tamper" {
			t.Errorf("%q: got %s %s, want deny override-tamper", cmd, res.Decision, res.RuleID)
		}
	}
	for _, cmd := range []string{"cat " + data + "/*.log", "cd x && mv results-new/* results/", "cd x && rm -rf build/*", "cd x && mv .cache/* out/"} {
		if res := eval("Bash", repo, cmd); res.Decision != policy.DecisionAllow {
			t.Errorf("%q must be allowed, got %+v", cmd, res)
		}
	}
}
