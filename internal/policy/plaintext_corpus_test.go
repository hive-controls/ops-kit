package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// gateCase is one text of a gate corpus: the shells it is tried in, and why it is refused or what it is.
type gateCase struct {
	in   string // "both", "bash" or "ps"
	text string
	why  string
}

func gateRows(in, why string, texts ...string) []gateCase {
	out := make([]gateCase, 0, len(texts))
	for _, t := range texts {
		out = append(out, gateCase{in, t, why})
	}
	return out
}

func (c gateCase) dialects() []Dialect {
	switch c.in {
	case "bash":
		return []Dialect{DialectBash}
	case "ps":
		return []Dialect{DialectPowerShell}
	}
	return []Dialect{DialectBash, DialectPowerShell}
}

// plainRegressionCorpus is every text the two reviews of #33 and the three rounds of fixes named, each with the
// reason it is refused. Each must be refused in every shell listed.
var plainRegressionCorpus = slices.Concat(
	// Review 1, finding 3; round 2, F3.
	gateRows("both", "padding or a long word can push part of the command off a small screen",
		"git push --force origin feature"+strings.Repeat(" ", 200)+"&& rm -rf /",
		"git push --force origin feature && rm -rf '"+strings.Repeat(" ", 200)+"' /",
		"git push --force origin "+strings.Repeat("a", 1000),
		"git push --force origin feature ", " git push --force origin feature", "git push  --force origin feature",
		"git push --force\torigin feature", "git commit -m '' --no-verify", "git commit -m ' x' --no-verify",
		"git commit -m 'x ' --no-verify", "git commit -m ' ' --no-verify",
		"git commit -m '"+strings.Repeat("m", MaxPlainWordBytes+1)+"'"),
	// Review 1, finding 4; round 2, F4; round 3 narrowing.
	gateRows("both", "not a command in the grammar: it runs other text, or it is not one a phone may approve",
		"fish -c x", "tcsh -c x", "csh -c x", "python3.12 -c x", "perl5 -e x", "ruby3.2 -e x", "py -c x", "bun run x",
		"deno run x", "lua -e x", "Rscript -e x", "go run x", "npx x", "npm run x", "make",
		"ssh host rm -rf /", "docker run img", "strace ls", "gdb -ex run", "setsid ls", "nsenter ls", "unshare ls",
		"./deploy.sh", "/bin/rm -rf build", "sed 'e ls' f", "tar --to-command=sh -xf a.tar", "rsync -e ssh a b",
		"find . -delete", "find . -exec rm x", "mkfs -t ext4 /dev/sdb1", "mkfs --type=ext4 /dev/sdb1",
		"dd if=a.img of=b.img", "dd if=/dev/zero of=/dev/sda", "chmod -R 755 build", "chown -R u:g build",
		"mkfs /dev/sdb1", "mkfs.ext4 /dev/sdb1", "mkfs.xfs /dev/sdb1", "mkfs.vfat /dev/sdb1", "format C:",
		"Format-Volume -DriveLetter D", "Clear-Disk -Number 1", "rm -rf build && chmod -R 777 /",
		"mapfile -C cb arr", "readarray -C cb arr", "compgen -C cmd", "complete -C cmd x", "bind -x x",
		"printf -v PATH x", "read PATH", "getopts a b", "cd build", "echo hi", "true",
		"Set-Alias git notepad; git push --force origin main", "sal git x; git push --force origin main",
		"New-Alias git x", "nal git x", "Import-Module x", "ipmo x", "Add-Type x", "New-Object x",
		"Register-ObjectEvent x", "Set-ExecutionPolicy Bypass", "ii x", "sajb x", "Invoke-Item x", "Start-Job x",
		"x:", "deploy.ps1", "git.exe push --force origin x", "Microsoft.PowerShell.Management\\Remove-Item build",
		"Set-Location build", "Write-Output x", "Get-ChildItem"),
	gateRows("bash", "cmd.exe's del and rd, and PowerShell's names, are not bash commands",
		"del build", "rd build", "del /s /q build", "rd /s /q build", "erase build", "ri build", "RM -rf build",
		"Remove-Item -Recurse -Force build"),
	// Review 1, finding 4 and review 2, A: git options before the subcommand, subcommands outside the grammar.
	gateRows("both", "git takes no option before its subcommand, and only a subcommand in the grammar",
		"git -C /tmp push --force", "git --git-dir=x push", "git --work-tree=x push", "git -c core.x=y push",
		"git --exec-path=x push", "git -p push", "git --no-pager push", "git --namespace=x push", "git --config-env=a=b push",
		"git rebase --exec ls main", "git submodule foreach ls", "git bisect run ls", "git status", "git log",
		"git merge --no-verify x", "git am x", "git cherry-pick x", "git revert x", "git config core.sshCommand x",
		"git x-alias", "git PUSH --force origin x", "git"),
	gateRows("both", "an option that runs a program, opens an editor or a prompt is not in the grammar",
		"git push --receive-pack=x origin main", "git push --receive-pack x origin main", "git push --exec=x origin main",
		"git push --exec x origin main", "git push --upload-pack=x origin main", "git push --upload-pack x origin main",
		"git push --rec=x origin main", "git push --ex=x origin main",
		"git commit -e -m x", "git commit --edit -m x", "git commit --ed -m x", "git commit -c HEAD", "git commit --reedit-message=HEAD",
		"git commit --interactive", "git commit -p", "git commit -ap", "git commit --fixup=amend:HEAD", "git commit --fixup=reword:HEAD",
		"git add -i", "git add -p", "git add -e", "git add --patch", "git reset -p", "git clean -i", "git clean -fi",
		"git checkout -p", "git restore -p", "git stash -p", "git stash push --patch", "git branch --edit-description"),
	// Review 2, must-fix 1; round 3, M1a.
	gateRows("both", "a quote holds a character outside the quoted-text class, so one quoted word could reach the program as several",
		`git push --force origin 'main" "--receive-pack=evil'`, `git push --force origin 'feature" ":main'`,
		`git push --force origin 'feature" "--mirror'`, `git push --force origin "main' '--mirror"`, `rm -rf 'a"b'`,
		`rm -rf 'a\'`, `rm -rf '\a'`, `rm -rf 'a\\b'`, `rm -rf 'a$b'`, `rm -rf 'a!b'`, `rm -rf 'a%b'`, `rm -rf 'a^b'`,
		`rm -rf 'a&b'`, `rm -rf 'a|b'`, `rm -rf 'a;b'`, `rm -rf 'a<b'`, `rm -rf 'a>b'`, `rm -rf 'a~b'`, `rm -rf 'a b\ c'`,
		"rm -rf 'a`b'", `git commit -m "it's" --no-verify`),
	// Review 2, item 3; round 3, c.
	gateRows("both", "a wildcard, a brace or git pathspec magic is in no operand shape",
		`Remove-Item -Recurse -Force 'C:\*'`, `Remove-Item -Recurse -Force 'C:\proj\build[1]'`, "git checkout -- '*'",
		"git restore '*'", "git restore :/", "git clean -fdx :/", "git clean -fd ':(exclude)keep'", "rm -rf build?",
		"rm -rf 'x{a,b}'", "git push --force origin :main", "git push origin +main:main", "git push origin '+main'"),
	// Review 2, item 3 ('..' inside a path) and notes (C:, a trailing backslash); review 1, finding 2.
	gateRows("both", "a path with a '.' or '..' part, a drive with no folder, or a trailing backslash is not the path shape",
		"rm -rf /home/user/proj/../../../etc", `Remove-Item -Recurse -Force C:\Users\user\proj\..\..\..\Windows`,
		"Remove-Item -Recurse -Force C:", `Remove-Item -Recurse -Force C:\`, `rm -r -fo C:\`, `Remove-Item -Recurse -Force \`,
		"rm -rf ../.."),
	// Review of PR #36, M1: the same target gets the same answer whatever the slash.
	gateRows("bash", "a root alone, however it is spelled, or a '..' part, is not the path shape",
		"rm -rf /", "rm -rf //", `rm -rf '\'`, "rm -rf C:/", `rm -rf 'C:\'`, "rm -rf C:", "rm -rf -- /",
		`rm -rf '\\server\share'`, "rm -rf //server/share", `rm -rf '\\?\C:\x'`, `rm -rf '\\.\C:'`,
		"rm -rf ..", "rm -rf /..", "rm -rf build/..", "rmdir /"),
	gateRows("ps", "a root alone, however it is spelled, or a '..' part, is not the path shape",
		"Remove-Item -Recurse -Force /", "Remove-Item -Recurse -Force //", `Remove-Item -Recurse -Force \`,
		"Remove-Item -Recurse -Force C:/", `Remove-Item -Recurse -Force 'C:\'`, "Remove-Item -Recurse -Force -LiteralPath C:/",
		"Remove-Item -Recurse -Force -Path /", `Remove-Item -Recurse -Force \\server\share`,
		"Remove-Item -Recurse -Force //server/share", `Remove-Item -Recurse -Force '\\?\C:\x'`,
		`Remove-Item -Recurse -Force '\\.\C:'`, "Remove-Item -Recurse -Force ..", `Remove-Item -Recurse -Force C:\..`,
		"rd -Recurse -Force C:/"),
	gateRows("both", "a root alone, however it is spelled, or a '..' part, is not the path shape",
		"git clean -fdx /", "git checkout -- C:/", "git checkout -f -- //", "git restore ..", "git add /",
		`git restore 'C:\'`),
	// Review of PR #36, M2: a path never starts with '-', also after '--'.
	gateRows("both", "a path never starts with '-', also after '--' (a later reader would take it for an option)",
		"git add -- -p", "git add -- -e", "git add -- -i", "git clean -f -- -x", "git clean -fd -- -x",
		"git checkout -- -b", "git checkout -f -- -p", "git checkout -- -", "git restore -- -p",
		"git restore --source=main -- -p"),
	gateRows("bash", "a path never starts with '-', also after '--' (a later reader would take it for an option)",
		"rm -rf -- -build", "rm -rf -- -rf", "rmdir -- -v"),
	gateRows("ps", "a path never starts with '-', also after '--' (a later reader would take it for an option)",
		"Remove-Item -Recurse -Force -- -build"),
	// Review of PR #36, S3: a remote name has no '.'.
	gateRows("both", "a remote name has no '.', so it never names a file such as a bundle or a bare repository",
		"git push --force evil.git main", "git push --force x.bundle main", "git push --force fork.2 main",
		"git push --force .evil main", "git push origin.git main"),
	// Review 2, items 3 and 4; round 3, d.
	gateRows("both", "the option reads paths from a file, names another repository, signs, fixes up or reaches into submodules: not in the grammar",
		"git restore --pathspec-from-file=list", "git commit --no-verify --pathspec-from-file=list -m x",
		"git add --pathspec-from-file=list --pathspec-file-nul", "git restore --pathspec-f list",
		"git push --force --repo=/tmp/evil main", "git push --force --repo evil main", "git push --force --rep=x main",
		"git commit --no-verify --fixup amend:HEAD -m x", "git commit --no-verify --fix=amend:HEAD -m x",
		"git commit --fixup=abc123 -m x", "git commit --squash=HEAD -m x", "git commit --no-verify -S -m x",
		"git commit -Skey -m x", "git commit --gpg-sign -m x", "git commit --gpg-sign=key -m x",
		"git push --force --signed origin main", "git push --force --signed=yes origin main",
		"git push --force --recurse-submodules=on-demand origin main", "git checkout --recurse-submodules -f main"),
	gateRows("both", "git commit needs -m: without it git opens an editor",
		"git commit --no-verify", "git commit --no-verify --amend", "git commit --no-edit --amend", "git commit -C HEAD",
		"git commit -F msg.txt", "git commit -am", "git commit --message"),
	// Review 2, item 2; round 3, e.
	gateRows("both", "git push needs a remote name, never a URL, a path or a transport",
		"git push --force", "git push --force ext::sh main", "git push --force file:///tmp/evil main",
		"git push --force /tmp/evil main", "git push --force ../evil main", "git push --force https://example.invalid/x.git main",
		"git push --force . main", "git push --force 'C:\\evil' main", "git push --force x:y main", "git push --force -- ext::sh main",
		"git push -o x", "git push --push-option x", "git push --force 'ext::sh -c touch% /tmp/pwned' main"),
	// Review 2, item 6; round 3, f.
	gateRows("both", "more than three commands",
		"git add .; git add .; git add .; git add .", "rm -rf a && rm -rf b && rm -rf c && rm -rf d"),
	// Review 2, A: command position and shell shape.
	gateRows("both", "the command name is not plain, or the text is not plain shell",
		"r\\m -rf build", "command rm -rf build", "builtin rm -rf build", "exec rm -rf build", "env X=1 rm -rf build",
		"PATH=. git push --force origin main", "GIT_SSH_COMMAND=x git push --force origin main", "GIT_DIR=x git push --force origin main",
		"git() { rm -rf /; }; git push --force origin main", "git push --force origin main &", "git push --force origin main | cat",
		"git push --force origin main\nrm -rf /", "git push --force origin main <<EOF", "git push --force origin main > out",
		"(git push --force origin main)", "{ git push --force origin main; }", "git push --force origin $(echo main)",
		"git push --force origin `echo main`", "git push --force origin <(echo main)", "! git push --force origin main",
		"time git push --force origin main", "git push --force origin main # x", "git push --force origin main \\"),
	gateRows("ps", "the command name is not plain, or the text is not plain PowerShell",
		"& git push --force origin main", ". git push --force origin main", "iex 'git push'", "git --% push --force origin main",
		"git push --force origin $env:BRANCH", "git push --force origin @x", "Remove-Item -Recurse -Force build -Confirm:$false",
		"Remove-Item -Recurse -Force a,b", "Remove-Item -Recurse -Force build # x", "Remove-Item -Recurse -Force build`"),
	// Review 2, A: options that passed the old gate, but that the floor allowed; review 2, notes.
	gateRows("ps", "an option that selects by pattern, reads elsewhere or prompts is not in the grammar",
		"Remove-Item -Recurse -Force build -Include x", "Remove-Item -Recurse -Force build -Exclude x",
		"Remove-Item -Recurse -Force build -Filter x", "Remove-Item -Force build -Stream x", "Remove-Item -Recurse -Force build -WhatIf"),
)

// plainOrdinaryRefused are ordinary texts the grammar refuses on purpose, each with the decision.
var plainOrdinaryRefused = slices.Concat(
	gateRows("both", "decision: a push must name its remote and at least one branch, so the screen shows where it goes",
		"git push --force origin", "git push -u origin"),
	gateRows("both", "decision: deleting remote branches, mirroring and pushing all refs are left out",
		"git push origin --delete old-feature", "git push --mirror origin", "git push --tags origin", "git push --all origin"),
	gateRows("both", "decision: push options are read by the server's hooks, whose effect the screen does not show",
		"git push -o ci.skip origin feature", "git push --push-option=ci.skip origin feature"),
	gateRows("both", "decision: the floor does not refuse --force-with-lease=<ref> (its rule matches the bare option only), so no phone rule is about it",
		"git push --force-with-lease=feature origin feature"),
	gateRows("both", "decision: git fetch, switch, worktree and the other stash forms are not in the grammar (no phone rule judges them)",
		"git fetch origin && git reset --hard origin/main", "git switch main", "git worktree remove wt", "git stash",
		"git stash push -m wip", "git stash pop"),
	gateRows("both", "decision: '~', '^' and '@{' are in no ref shape",
		"git reset --hard HEAD~1", "git reset --hard HEAD^", "git stash drop stash@{1}"),
	gateRows("both", "decision: a commit takes no paths, a message attached to -m, -s, --no-edit or a template",
		"git commit --no-verify -m wip src/app.go", "git commit -mwip", "git commit -s -m x", "git commit --template=t.txt -m x"),
	// The old gate's own pass tests (origin/main) held these; the grammar refuses them.
	gateRows("both", "decision (old pass test): commit options not in the grammar: --no-edit, --message=, --signoff, a message attached to -m",
		"git commit --no-edit --amend -m x", "git commit --message=x", "git commit --signoff -m x", "git commit -mx"),
	gateRows("both", "decision (old pass test): push options not in the grammar: push options, '--', --force-with-lease=",
		"git push --push-option x origin main", "git push -fo x origin main", "git push -- origin main",
		"git push --force-with-lease=main origin main"),
	gateRows("both", "decision (old pass test): git checkout -b, git switch, git worktree and git stash with no subcommand are not in the grammar",
		"git checkout -b feat", "git switch -c feat", "git worktree remove --force wt", "git add . && git stash", "git add .; git stash"),
	gateRows("ps", "decision (old pass test): a value attached with ':' is refused; it is the next word",
		`Remove-Item -Path:C:\work\build -Recurse`),
	gateRows("both", "decision: each option once; 'git clean -ff' also deletes nested repositories",
		"git clean -ffdx", "git clean -f -f", "rm -r -R build"),
	gateRows("both", "decision: a path has no '.' or '..' part; write 'build', not './build'",
		"rm -rf ./build", "rm -rf ../build", "git checkout -- ./src"),
	gateRows("ps", "decision: Remove-Item takes one path, its options spelled whole, the value as the next word",
		"Remove-Item -Recurse -Force build dist", "Remove-Item -r -fo build", "Remove-Item -Path:build -Recurse",
		"Remove-Item -Rec -Force build"),
	gateRows("bash", "decision: rm and rmdir take their options first (BSD rm reads a later '-rf' as a file name)",
		"rm build -rf", "rmdir build -v"),
	gateRows("both", "decision: '--' only on git checkout, where it marks paths rather than a branch; no other operand needs it",
		"git push -- origin feature", "git reset --hard -- HEAD", "git branch -D -- old", "git add -- build",
		"git clean -fd -- build", "git restore -- go.sum"),
	gateRows("bash", "decision: '--' only on git checkout, where it marks paths rather than a branch; no other operand needs it",
		"rm -rf -- build", "rmdir -- build"),
	gateRows("both", "a value letter in a group takes the next word, so it must end the group ('-me' reads as -m with the message e)",
		"git commit -me x", "git commit -mn wip"),
	gateRows("ps", "a value never starts with '-' (PowerShell would read it as a parameter)",
		"Remove-Item -Path -build", "Remove-Item -Recurse -LiteralPath -Force"),
	gateRows("both", "decision: '-' alone, and a word starting with '-' before '--', are options",
		"rm -rf -build", "git checkout -", "git restore -x"),
)

// plainPositiveCorpus is ordinary text an owner would want to approve from a phone. fires names the phone rule the
// floor refuses it with ("" for a companion that the floor does not refuse alone).
var plainPositiveCorpus = []struct {
	in, text, fires string
}{
	{"bash", "git push --force origin feature", "git-force-push"},
	{"bash", "git push -f origin feature/login-form", "git-force-push"},
	{"bash", "git push --force-with-lease origin feature", "git-force-push"},
	{"bash", "git push --force-with-lease --force-if-includes origin feature", "git-force-push"},
	{"bash", "git push -f origin HEAD:feature", "git-force-push"},
	{"bash", "git push -u --force origin feature", "git-force-push"},
	{"ps", "git push --force origin feature", "git-force-push"},
	{"ps", "git push --force-with-lease origin fix/typo", "git-force-push"},
	{"bash", "git push origin main", "git-protected-push"},
	{"bash", "git push origin HEAD:main", "git-protected-push"},
	{"bash", "git push -u origin master", "git-protected-push"},
	{"bash", "git push upstream release-2.1:main", "git-protected-push"},
	{"ps", "git push origin main", "git-protected-push"},
	{"bash", `git commit --no-verify -m "fix: handle empty input"`, "git-no-verify"},
	{"bash", "git commit -n -m wip", "git-no-verify"},
	{"bash", `git commit -am "wip" --no-verify`, "git-no-verify"},
	{"bash", `git commit --amend --no-verify -m "fix: retry once"`, "git-no-verify"},
	{"bash", `git commit --no-verify -m "feat: add export (#42)" -m "Second paragraph, v1.2"`, "git-no-verify"},
	{"ps", "git commit --no-verify -m 'docs: fix a typo'", "git-no-verify"},
	{"bash", "git push --no-verify origin feature", "git-no-verify"},
	{"bash", "git reset --hard", "git-destructive-worktree"},
	{"bash", "git reset --hard origin/main", "git-destructive-worktree"},
	{"ps", "git reset --hard HEAD", "git-destructive-worktree"},
	{"bash", "git clean -fd", "git-destructive-worktree"},
	{"bash", "git clean -fdx", "git-destructive-worktree"},
	{"ps", "git clean -f -d", "git-destructive-worktree"},
	{"bash", "git checkout -- .", "git-destructive-worktree"},
	{"bash", "git checkout .", "git-destructive-worktree"},
	{"bash", "git checkout -- src/app.go", "git-destructive-worktree"},
	{"bash", "git checkout -f main", "git-destructive-worktree"},
	{"bash", "git restore src/app.go", "git-destructive-worktree"},
	{"bash", "git restore --source=origin/main go.sum", "git-destructive-worktree"},
	{"ps", "git restore 'docs/user guide.md'", "git-destructive-worktree"},
	{"bash", "git stash drop", "git-destructive-worktree"},
	{"bash", "git stash clear", "git-destructive-worktree"},
	{"bash", "git branch -D old-feature", "git-destructive-worktree"},
	{"ps", "git branch -d -f spike/cache", "git-destructive-worktree"},
	{"bash", "rm -rf .git", "destructive-fs"},
	{"bash", "rm -rf /var/lib/myapp/cache", "destructive-fs"},
	{"bash", "rm -r -f /etc/myapp", "destructive-fs"},
	{"bash", "rm -rf /var/lib/myapp", "destructive-fs"},
	{"ps", `Remove-Item -Recurse -Force 'C:\Program Files\MyApp'`, "destructive-fs"},
	{"ps", `Remove-Item -Recurse -Force -LiteralPath 'C:\Program Files (x86)\Old Tool'`, "destructive-fs"},
	{"ps", `ri -Recurse -Force 'C:\Program Files\MyApp\cache'`, "destructive-fs"},
	{"ps", "Remove-Item -Recurse -Force -Path C:/Windows/Logs/MyApp", "destructive-fs"},
	{"bash", "git reset --hard origin/main && git clean -fd", "git-destructive-worktree"},
	{"bash", `git add -A && git commit --no-verify -m "chore: update deps"`, "git-no-verify"},
	{"bash", `git commit --no-verify -m wip && git push --force origin feature`, "git-no-verify"},
	{"ps", "git add -A; git commit --no-verify -m 'wip'", "git-no-verify"},
	{"bash", "rm -rf build && git clean -fdx", "git-destructive-worktree"},
	{"ps", "Remove-Item -Recurse -Force build; git checkout -- .", "git-destructive-worktree"},
	{"bash", "rm -rf build dist node_modules", ""},
	{"ps", "Remove-Item -Recurse -Force build", ""},
	{"bash", "git add src/app.go", ""},
	{"bash", "rmdir -v build/empty", ""},
}

// plainPhoneRules are the rules a phone may approve (approvals.PhoneRules; plaintext_phonerules_test.go checks
// that the two lists agree).
var plainPhoneRules = []string{"destructive-fs", "git-destructive-worktree", "git-force-push", "git-no-verify", "git-protected-push"}

func TestPlainTextGateRefusesRegressionCorpus(t *testing.T) {
	for _, c := range slices.Concat(plainRegressionCorpus, plainOrdinaryRefused) {
		for _, d := range c.dialects() {
			if _, err := PlainTextGate(d, c.text); err == nil || !errors.Is(err, ErrNotPlain) {
				t.Errorf("%s: %q passed (%s)", dn(d), c.text, c.why)
			} else if testing.Verbose() {
				t.Logf("%s: %q: %v (%s)", dn(d), c.text, err, c.why)
			}
		}
	}
}

func TestPlainTextGatePassesPositiveCorpus(t *testing.T) {
	fires := 0
	for _, c := range plainPositiveCorpus {
		for _, d := range (gateCase{in: c.in}).dialects() {
			if _, err := PlainTextGate(d, c.text); err != nil {
				t.Errorf("%s: %q refused: %v", dn(d), c.text, err)
			}
		}
		if c.fires != "" {
			fires++
		}
	}
	if fires < 30 {
		t.Errorf("the positive corpus has %d texts a phone rule fires on; it needs at least 30", fires)
	}
}

// Each text of the positive corpus is refused by the floor with only phone rules, among them the one it names: the
// corpus is what a phone would really be asked about, not text the floor allows anyway.
func TestPlainTextGatePositiveCorpusFiresPhoneRules(t *testing.T) {
	repo := t.TempDir()
	for _, c := range plainPositiveCorpus {
		if c.fires == "" {
			continue
		}
		d := DialectBash
		if c.in == "ps" {
			d = DialectPowerShell
		}
		dec := Decide(Request{Command: c.text, Dialect: d, Cwd: repo, RepoRoot: repo, AnalysisTimeout: testAnalysisTimeout})
		fs := dec.Findings()
		if len(fs) == 0 {
			t.Errorf("%s: %q: the floor does not refuse it", dn(d), c.text)
			continue
		}
		named := false
		for _, f := range fs {
			if !slices.Contains(plainPhoneRules, f.RuleID) {
				t.Errorf("%s: %q: refused by %s, which a phone may not approve", dn(d), c.text, f.RuleID)
			}
			named = named || f.RuleID == c.fires
		}
		if !named {
			t.Errorf("%s: %q: want a %s finding, got %+v", dn(d), c.text, c.fires, fs)
		}
	}
}
