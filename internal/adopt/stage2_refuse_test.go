package adopt_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/adopt"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// TestAdoptStage2ReportsRefusal: adopt --sync runs a sync as Stage 2. In a public repository whose
// tracked AGENTS.md would receive a private local rule, that sync refuses, and the report says so
// instead of passing it over; git-gate is installed all the same. The control, a repository that
// is not public, syncs and installs git-gate with no error.
//
// Hermetic: the test's own profile enables claude, so neither a claude binary on PATH nor a
// ~/.claude folder decides whether the adapter runs, and git reads no global or system config. It
// relies on no link, file mode or case folding: the same on Linux, macOS and Windows.
func TestAdoptStage2ReportsRefusal(t *testing.T) {
	for _, public := range []bool{true, false} {
		name := "public"
		if !public {
			name = "control"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			home := filepath.Join(root, "home")
			repo := filepath.Join(root, "repo")
			dataDir := filepath.Join(root, "data")
			cfgDir := filepath.Join(root, "cfg")
			for _, d := range []string{home, dataDir, cfgDir, filepath.Join(repo, ".opskit", "local-rules")} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			gitCfg := filepath.Join(root, "gitconfig")
			write := func(p, body string) {
				t.Helper()
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			write(gitCfg, "")
			t.Setenv("GIT_CONFIG_GLOBAL", gitCfg)
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			write(filepath.Join(cfgDir, "profile.yaml"), "version: 1\nharnesses:\n  claude:\n    enabled: true\n")
			opskitYAML := "version: 1\nprofile: standard\npublic_repo: false\n"
			if public {
				opskitYAML = "version: 1\nprofile: standard\npublic_repo: true\n"
			}
			write(filepath.Join(repo, ".opskit.yaml"), opskitYAML)
			write(filepath.Join(repo, "AGENTS.md"), "# Project\n")
			write(filepath.Join(repo, ".opskit", "local-rules", "note.md"), "# Local Note\n\nPrivate marker: this sentence must never reach a public file.\n")
			for _, args := range [][]string{{"init", "-q"}, {"add", "--", ".opskit.yaml", "AGENTS.md"}} {
				if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v (%s)", args, err, out)
				}
			}
			resolver := paths.Resolver{
				HomeDir: func() (string, error) { return home, nil },
				LookupEnv: func(k string) (string, bool) {
					switch k {
					case "OPSKIT_CONFIG_DIR":
						return cfgDir, true
					case "OPSKIT_DATA_DIR":
						return dataDir, true
					}
					return "", false
				},
			}
			noBinary := &claude.Adapter{LookPath: func(string) (string, error) { return "", exec.ErrNotFound }}
			rep, err := adopt.Apply(ctx, adopt.ApplyOptions{
				ScanOptions: adopt.ScanOptions{RepoRoot: repo, HomeDir: home, Scope: adopt.ScopeRepo, Resolver: resolver, Adapters: []harness.HarnessAdapter{noBinary}},
				DataDir:     dataDir,
				RunSync:     true,
				RunGitGate:  true,
			})
			if err != nil {
				t.Fatalf("Apply: %v", err)
			}
			agents, _ := os.ReadFile(filepath.Join(repo, "AGENTS.md"))
			if public {
				if !rep.Stage2Ran || !strings.Contains(rep.Stage2Error, "AGENTS.md") || !strings.Contains(rep.Stage2Error, "would publish that text") {
					t.Fatalf("Stage 2 refusal not reported: %+v", rep)
				}
				if string(agents) != "# Project\n" {
					t.Fatalf("AGENTS.md written:\n%s", agents)
				}
			} else if rep.Stage2Error != "" || !strings.Contains(string(agents), "Private marker") {
				t.Fatalf("control: Stage2Error=%q, AGENTS.md:\n%s", rep.Stage2Error, agents)
			}
			out, err := exec.Command("git", "-C", repo, "config", "--get", "core.hooksPath").Output()
			if err != nil || strings.TrimSpace(string(out)) == "" {
				t.Fatalf("git-gate was not installed (core.hooksPath %q, %v)", out, err)
			}
		})
	}
}
