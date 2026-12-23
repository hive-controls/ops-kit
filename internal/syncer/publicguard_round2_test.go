package syncer_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/harness/grok"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
	"github.com/hive-controls/ops-kit/internal/harness/opencode"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

// withUserMCP adds a user MCP server to the profile: private text in every machine MCP config.
func (f *pubFixture) withUserMCP() {
	f.t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.cfgDir, "profile.yaml"))
	if err != nil {
		f.t.Fatal(err)
	}
	f.writeAt(f.cfgDir, "profile.yaml", string(raw)+"mcps:\n  private-mcp:\n    command: private-mcp-bin\n")
}

// linkFile makes link a symbolic link to the file target, or skips: a symbolic link to a file needs
// a privilege on Windows (or developer mode); elsewhere any account may make one.
func linkFile(t *testing.T, link, target string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("this account may not make a symbolic link: %v", err)
	}
}

type linkedCase struct {
	name, harness, key, inRepo, seed string
	adapter                          func() harness.HarnessAdapter
	force                            bool // a skill file with other content is protected without --force
}

var linkedCases = []linkedCase{
	{"codex-config", "codex", "~/.codex/config.toml", "dot/codex/config.toml", "model = \"m\"\n", func() harness.HarnessAdapter { return codex.New() }, false},
	{"gemini-settings", "gemini", "~/.gemini/settings.json", "dot/gemini/settings.json", "{\"theme\": \"x\"}\n", func() harness.HarnessAdapter { return gemini.New() }, false},
	{"skill-file", "claude", machineSkillKey, "dot/skills/private-machine/SKILL.md", "---\nname: private-machine\ndescription: Public.\n---\nPublic text.\n", func() harness.HarnessAdapter { return claude.New() }, true},
}

// setupLinked makes the dotfiles setup: home outside the repository, the machine file a symbolic link
// to a file of the repository (tracked or not), a user MCP server and a private machine skill. It
// returns the sync options and the repository file.
func setupLinked(t *testing.T, tc linkedCase, tracked bool) (*pubFixture, syncer.Options, string) {
	f := newPubFixture(t, tc.harness)
	f.withUserMCP()
	f.machineSkill()
	f.opskit(true, "")
	f.writeAt(f.repo, tc.inRepo, tc.seed)
	if tracked {
		f.git("add", "--", tc.inRepo)
		f.commit()
	}
	home := t.TempDir()
	repoFile := filepath.Join(f.repo, filepath.FromSlash(tc.inRepo))
	linkFile(t, filepath.Join(home, filepath.FromSlash(strings.TrimPrefix(tc.key, "~/"))), repoFile)
	opts := f.opts(tc.force)
	opts.RepoOnly, opts.HomeDir = false, home
	return f, opts, repoFile
}

// TestPublicGuardLinkedMachineFile: a machine file that is itself a symbolic link to a file of the
// public repository (dotfiles kept with stow; home outside the repository) was written through the
// link unjudged: the guard looked at the folders above the target, the writer follows a link at it.
// The guard now judges the file the writer's own resolver names: refused, tracked or not, sync does
// not fail, the repository file keeps its bytes, nothing private is staged, and the fix is about the
// link. Relies on: a symbolic link to a file (privilege or developer mode on Windows, plain
// elsewhere); the repository file is compared by its bytes, never by a resolved path string.
func TestPublicGuardLinkedMachineFile(t *testing.T) {
	for _, tc := range linkedCases {
		for _, tracked := range []bool{true, false} {
			name := tc.name + "/untracked"
			if tracked {
				name = tc.name + "/tracked"
			}
			t.Run(name, func(t *testing.T) {
				f, opts, repoFile := setupLinked(t, tc, tracked)
				res, err := f.engine(tc.adapter()).Apply(context.Background(), opts)
				if err != nil {
					t.Fatalf("Apply: %v", err)
				}
				it, ok := refusedKey(res, tc.key)
				if !ok {
					t.Fatalf("%s is not refused: %s (%s)%s", tc.key, it.Action, it.Reason, rows(res.Items))
				}
				// The other way out names where the private entries are kept: the machine's MCP
				// servers in profile.yaml, a machine skill in the overlay.
				want := "replace the link with a plain file, or remove those MCP servers from the mcps: section of profile.yaml in opskit's config folder; then run `opskit sync`."
				if tc.harness == "claude" {
					want = "replace the link with a plain file, or remove those skills, rules or agents from the overlay; then run `opskit sync`."
				}
				if !strings.Contains(it.Reason, "; "+tc.key+" on this machine is a symbolic link to "+tc.inRepo+".") || strings.Contains(it.Reason, ") (") || it.Fix != want {
					t.Errorf("the refusal is not about the link: %s (fix %q)", it.Reason, it.Fix)
				}
				if raw, _ := os.ReadFile(repoFile); !bytes.Equal(raw, []byte(tc.seed)) {
					t.Errorf("the repository file changed:\n%s", raw)
				}
				if hits := f.stagedPrivate("private-mcp-bin"); len(hits) > 0 {
					t.Fatalf("`git add -A` stages private text: %v", hits)
				}
			})
		}
	}
}

// TestPublicGuardLinkedMachineFileOutside: the same link leading to a file outside any public
// repository is written through as before: no refusal, no git process, the text lands in the file
// the link leads to and the link stays. Relies on: a symbolic link to a file (as above).
func TestPublicGuardLinkedMachineFileOutside(t *testing.T) {
	f := newPubFixture(t, "codex")
	f.withUserMCP()
	f.opskit(true, "")
	home, dots := t.TempDir(), t.TempDir()
	outside := filepath.Join(dots, "config.toml")
	f.writeAt(dots, "config.toml", "model = \"m\"\n")
	link := filepath.Join(home, ".codex", "config.toml")
	linkFile(t, link, outside)
	git := &countingGit{inner: repos.NewGit(testGitTimeout)}
	eng := f.engine(codex.New())
	eng.Git = git
	opts := f.opts(false)
	opts.RepoOnly, opts.HomeDir = false, home
	res, err := eng.Apply(context.Background(), opts)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if res.Refused != 0 || git.index != 0 || git.ignores != 0 {
		t.Fatalf("refused=%d index=%d ignore=%d, want 0, 0, 0:%s", res.Refused, git.index, git.ignores, rows(res.Items))
	}
	if raw, _ := os.ReadFile(outside); !strings.Contains(string(raw), "private-mcp-bin") {
		t.Fatalf("the user MCP server was not written through the link:\n%s", raw)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced (%v)", err)
	}
}

// TestPublicGuardDanglingLinkWritesNothing: a machine file that is a symbolic link leading nowhere
// (here to a missing file of the repository) cannot be resolved: the guard leaves it to the writer,
// which refuses the write, so sync stops with that error and nothing is created where the link
// leads, whether the home folder lies outside the repository or is the repository. Relies on: a
// symbolic link to a file (as above).
func TestPublicGuardDanglingLinkWritesNothing(t *testing.T) {
	for _, homeIsRepo := range []bool{false, true} {
		name := "home-outside"
		if homeIsRepo {
			name = "home-is-the-repository"
		}
		t.Run(name, func(t *testing.T) {
			f := newPubFixture(t, "codex")
			f.withUserMCP()
			f.opskit(true, "")
			home := t.TempDir()
			if homeIsRepo {
				home = f.repo
			}
			missing := filepath.Join(f.repo, "dot", "codex", "config.toml")
			linkFile(t, filepath.Join(home, ".codex", "config.toml"), missing)
			opts := f.opts(false)
			opts.RepoOnly, opts.HomeDir = false, home
			if _, err := f.engine(codex.New()).Apply(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "resolve symlink") {
				t.Fatalf("Apply: %v, want the writer's refusal to resolve the link", err)
			}
			if _, err := os.Lstat(missing); !os.IsNotExist(err) {
				t.Fatalf("a file was created where the link leads (%v)", err)
			}
			if hits := f.stagedPrivate("private-mcp-bin"); len(hits) > 0 {
				t.Fatalf("`git add -A` stages private text: %v", hits)
			}
		})
	}
}

// TestPublicGuardTempRefusalsAreOneGroup: home is the repository, projection: committed, and the
// person's rules ignore files by type, not opskit's temporary names. Every machine file of all nine
// adapters is then refused through the temporary files of its folder: that was one line per folder,
// each with the same fix; it is one line now. Relies on no file system behavior.
func TestPublicGuardTempRefusalsAreOneGroup(t *testing.T) {
	f := newPubFixture(t, "antigravity", "claude", "codex", "gemini", "grok", "hermes", "kimi", "opencode", "t3")
	f.opskit(true, "projection: committed\n")
	f.writeAt(f.repo, ".git/info/exclude", "*.md\n*.json\n*.jsonc\n*.toml\n*.yaml\n*.lock\n")
	f.withUserMCP()
	for _, n := range []string{"m-notes", "m-more"} {
		f.writeAt(f.ov, "skills/"+n+"/SKILL.md", skillDoc(n))
		f.writeAt(f.ov, "skills/"+n+"/references/deep/x.md", privateText+"\n")
	}
	eng := f.engine(antigravity.New(), claude.New(), codex.New(), gemini.New(), grok.New(), hermes.New(), kimi.New(), opencode.New(), t3.New())
	res, err := eng.Apply(context.Background(), f.homeOpts(f.repo))
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	var temp []string
	for _, l := range syncer.RefusalLines(res.Items) {
		if strings.Contains(l, ": refused: git does not report opskit's temporary files") {
			temp = append(temp, l)
		}
	}
	if len(temp) != 1 {
		t.Fatalf("%d refusals through the temporary files, want 1:\n%s", len(temp), strings.Join(temp, "\n"))
	}
	if !strings.Contains(temp[0], "beside them") || !strings.Contains(temp[0], "add the line .opskit-tmp-* to .git/info/exclude") {
		t.Errorf("the one refusal does not read as one: %s", temp[0])
	}
	if hits := f.stagedPrivate("private-mcp-bin"); len(hits) > 0 {
		t.Fatalf("`git add -A` stages private text: %v", hits)
	}
}
