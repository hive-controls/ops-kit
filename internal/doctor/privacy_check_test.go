package doctor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/paths"
)

func privacyRepo(t *testing.T, publicRepo bool) string {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	_ = os.MkdirAll(home, 0o755)
	cfg := filepath.Join(home, "gitconfig")
	_ = os.WriteFile(cfg, nil, 0o644)
	t.Setenv("HOME", home)
	t.Setenv("GIT_CONFIG_GLOBAL", cfg)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	repo := filepath.Join(root, "repo")
	_ = os.MkdirAll(repo, 0o755)
	if out, err := exec.Command("git", "-C", repo, "init", "-b", "main").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	yaml := "version: 1\nprofile: standard\n"
	if publicRepo {
		yaml += "public_repo: true\n"
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	return repo
}

func privacyResolver(t *testing.T, env map[string]string) paths.Resolver {
	t.Helper()
	cfgDir := filepath.Join(t.TempDir(), "cfg")
	return paths.Resolver{
		GOOS:    "linux",
		HomeDir: func() (string, error) { return t.TempDir(), nil },
		LookupEnv: func(k string) (string, bool) {
			if k == "OPSKIT_CONFIG_DIR" {
				return cfgDir, true
			}
			v, ok := env[k]
			return v, ok
		},
	}
}

func runPrivacyCheck(t *testing.T, repo string, hasRepo bool, r paths.Resolver) CheckResult {
	t.Helper()
	return NewPrivateTermsCheck(repo, hasRepo, r).Run(context.Background())
}

func TestPrivateTermsCheckStates(t *testing.T) {
	const term = "zorbo"

	t.Run("no repository", func(t *testing.T) {
		got := runPrivacyCheck(t, "", false, privacyResolver(t, nil))
		if got.Status != StatusPass || got.Mechanism != MechAbsent {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("public repo, nothing configured is absent and says so", func(t *testing.T) {
		got := runPrivacyCheck(t, privacyRepo(t, true), true, privacyResolver(t, nil))
		if got.Status != StatusWarn || got.Mechanism != MechAbsent || !strings.Contains(got.Message, "only the universal scrubs") {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("private repo, nothing configured", func(t *testing.T) {
		got := runPrivacyCheck(t, privacyRepo(t, false), true, privacyResolver(t, nil))
		if got.Status != StatusPass || got.Mechanism != MechAbsent {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("configured but missing fails and is inert", func(t *testing.T) {
		repo := privacyRepo(t, true)
		missing := filepath.Join(t.TempDir(), "gone.txt")
		got := runPrivacyCheck(t, repo, true, privacyResolver(t, map[string]string{"OPSKIT_DENYLIST_LITERALS": missing}))
		if got.Status != StatusFail || got.Mechanism != MechPresentInert {
			t.Fatalf("%+v", got)
		}
	})
	t.Run("loaded without hooks is present-inert, with hooks armed; never prints a term", func(t *testing.T) {
		repo := privacyRepo(t, true)
		list := filepath.Join(t.TempDir(), "terms.txt")
		if err := os.WriteFile(list, []byte(term+"\nother-name\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		r := privacyResolver(t, map[string]string{"OPSKIT_DENYLIST_LITERALS": list})
		got := runPrivacyCheck(t, repo, true, r)
		if got.Status != StatusWarn || got.Mechanism != MechPresentInert || !strings.Contains(got.Message, "2 private term(s)") {
			t.Fatalf("without hooks: %+v", got)
		}
		if out, err := exec.Command("git", "-C", repo, "config", "core.hooksPath", ".githooks").CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		got = runPrivacyCheck(t, repo, true, r)
		if got.Status != StatusPass || got.Mechanism != MechArmed {
			t.Fatalf("with hooks: %+v", got)
		}
		for _, s := range []string{got.Message, got.Hint, got.Name} {
			if strings.Contains(strings.ToLower(s), term) || strings.Contains(s, "other-name") {
				t.Fatalf("the check prints a term: %q", s)
			}
		}
	})
}
