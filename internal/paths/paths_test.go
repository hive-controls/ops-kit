package paths

import (
	"path/filepath"
	"testing"
)

func fakeResolver(goos, home string, env map[string]string) Resolver {
	return Resolver{
		GOOS:    goos,
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		},
	}
}

func TestUnixPaths(t *testing.T) {
	for _, goos := range []string{"darwin", "linux"} {
		t.Run(goos, func(t *testing.T) {
			r := fakeResolver(goos, "/home/example", nil)
			home, err := r.Home()
			if err != nil || home != "/home/example" {
				t.Fatalf("Home() = (%q, %v)", home, err)
			}
			cfg, err := r.ConfigDir()
			if err != nil {
				t.Fatalf("ConfigDir: %v", err)
			}
			wantCfg := filepath.Join("/home/example", ".config", "ops-kit")
			if cfg != wantCfg {
				t.Fatalf("ConfigDir = %q, want %q", cfg, wantCfg)
			}
			data, err := r.DataDir()
			if err != nil {
				t.Fatalf("DataDir: %v", err)
			}
			wantData := filepath.Join("/home/example", ".local", "share", "ops-kit")
			if data != wantData {
				t.Fatalf("DataDir = %q, want %q", data, wantData)
			}
		})
	}
}

func TestWindowsPathsAndUNCMixedSlashes(t *testing.T) {
	r := fakeResolver("windows", `C:\Users\example`, map[string]string{
		"APPDATA":      `C:\Users\example\AppData\Roaming`,
		"LOCALAPPDATA": `C:\Users\example\AppData\Local`,
	})
	cfg, err := r.ConfigDir()
	if err != nil {
		t.Fatalf("ConfigDir: %v", err)
	}
	if cfg != `C:\Users\example\AppData\Roaming\ops-kit` {
		t.Fatalf("ConfigDir = %q", cfg)
	}
	data, err := r.DataDir()
	if err != nil {
		t.Fatalf("DataDir: %v", err)
	}
	if data != `C:\Users\example\AppData\Local\ops-kit` {
		t.Fatalf("DataDir = %q", data)
	}

	// UNC prefix must be preserved while mixed slashes normalize.
	unc := fakeResolver("windows", `\\fileserver\share\home`, map[string]string{
		"OPSKIT_CONFIG_DIR": `\\fileserver\share/team/ops-kit/`,
	})
	uncCfg, err := unc.ConfigDir()
	if err != nil {
		t.Fatalf("UNC ConfigDir: %v", err)
	}
	if uncCfg != `\\fileserver\share\team\ops-kit` {
		t.Fatalf("UNC ConfigDir = %q", uncCfg)
	}
	if got := unc.RepoLockPath(`\\fileserver\share/repo/`); got != `\\fileserver\share\repo\.opskit\kit.lock` {
		t.Fatalf("UNC RepoLockPath = %q", got)
	}
}

func TestEnvOverrides(t *testing.T) {
	r := fakeResolver("darwin", "/home/example", map[string]string{
		"OPSKIT_CONFIG_DIR": "/tmp/custom-cfg",
		"OPSKIT_DATA_DIR":   "/tmp/custom-data",
	})
	cfg, err := r.ProfilePath()
	if err != nil {
		t.Fatalf("ProfilePath: %v", err)
	}
	if cfg != filepath.Join("/tmp/custom-cfg", "profile.yaml") {
		t.Fatalf("ProfilePath = %q", cfg)
	}
	db, err := r.MemoryDBPath()
	if err != nil {
		t.Fatalf("MemoryDBPath: %v", err)
	}
	if db != filepath.Join("/tmp/custom-data", "memory.db") {
		t.Fatalf("MemoryDBPath = %q", db)
	}
}

func TestNormalizeLockKey(t *testing.T) {
	cases := map[string]string{
		`.\.agents\skills\orient\SKILL.md`: `.agents/skills/orient/SKILL.md`,
		`AGENTS.md`:                        `AGENTS.md`,
		`./.githooks//pre-commit`:          `.githooks/pre-commit`,
	}
	for in, want := range cases {
		if got := NormalizeLockKey(in); got != want {
			t.Errorf("NormalizeLockKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestContainPathNonExistentRootUnderSymlinkedTemp(t *testing.T) {
	base := t.TempDir()
	nonExistentRoot := filepath.Join(base, "data")
	target := filepath.Join(nonExistentRoot, "trusted-hooks.json")
	if _, err := ContainPath(nonExistentRoot, target); err != nil {
		t.Fatalf("ContainPath with non-existent root failed: %v", err)
	}
}
