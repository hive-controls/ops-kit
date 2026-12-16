package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/paths"
)

func TestRegistryAndLeakSafety(t *testing.T) {
	const superSecret = "super-secret-value-99999"

	envMap := map[string]string{
		"PRESENT_VAR": superSecret,
	}
	envRes := NewEnvResolver(func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	})
	bwsRes := NewBWSResolver(
		func(_ context.Context, args ...string) ([]byte, error) {
			if len(args) >= 3 && args[2] == "11111111-2222-3333-4444-555555555555" {
				return []byte(`{"value":"` + superSecret + `"}`), nil
			}
			return nil, errors.New("exit 1: secret not found")
		},
		func(k string) (string, bool) {
			if k == "BWS_ACCESS_TOKEN" {
				return "bws-token-present", true
			}
			return "", false
		},
	)
	reg := NewRegistry(envRes, bwsRes, NewReservedResolver())

	ctx := context.Background()
	results := reg.CheckAll(ctx, map[string]string{
		"A_ENV_OK":      "env.PRESENT_VAR",
		"B_ENV_MISSING": "env.MISSING_VAR",
		"C_BWS_OK":      "bws:11111111-2222-3333-4444-555555555555",
		"D_BWS_BAD":     "bws:00000000-0000-0000-0000-000000000000",
		"E_KEYCHAIN":    "keychain:opskit",
		"F_CREDMAN":     "credman:opskit",
	})

	raw, _ := json.Marshal(results)
	if strings.Contains(string(raw), superSecret) {
		t.Fatalf("CheckResult leaked secret value: %s", string(raw))
	}

	want := map[string]State{
		"A_ENV_OK":      StateMet,
		"B_ENV_MISSING": StateUnmet,
		"C_BWS_OK":      StateMet,
		"D_BWS_BAD":     StateUnmet,
		"E_KEYCHAIN":    StateReserved,
		"F_CREDMAN":     StateReserved,
	}
	for _, res := range results {
		if res.State != want[res.Name] {
			t.Errorf("%s: got state %q, want %q (reason=%q)", res.Name, res.State, want[res.Name], res.Reason)
		}
	}

	got, err := reg.Resolve(ctx, "bws:11111111-2222-3333-4444-555555555555")
	if err != nil || got != superSecret {
		t.Fatalf("Resolve bws = (%q, %v)", got, err)
	}
}

func TestBWSFlagInjectionOfflineAndTimeout(t *testing.T) {
	ctx := context.Background()

	// Negative control: flag-like ID starting with '-' must be rejected before exec.
	called := false
	guard := NewBWSResolver(
		func(_ context.Context, _ ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
		func(k string) (string, bool) { return "tok", k == "BWS_ACCESS_TOKEN" },
	)
	if res := guard.Check(ctx, "TOK", "bws:-help"); called || res.State != StateUnmet {
		t.Fatalf("expected bws:-help rejected without exec, called=%v res=%+v", called, res)
	}
	if _, err := guard.Resolve(ctx, "bws:--output=plain"); called || err == nil {
		t.Fatalf("expected Resolve to reject leading dash, called=%v err=%v", called, err)
	}

	// Missing BWS_ACCESS_TOKEN degrades to StateUnmet without spawning bws.
	offline := NewBWSResolver(
		func(_ context.Context, _ ...string) ([]byte, error) {
			called = true
			return nil, nil
		},
		func(_ string) (string, bool) { return "", false },
	)
	res := offline.Check(ctx, "TOK", "bws:11111111-2222-3333-4444-555555555555")
	if called {
		t.Fatal("expected bws CLI not to be called when BWS_ACCESS_TOKEN is unset")
	}
	if res.State != StateUnmet {
		t.Fatalf("expected StateUnmet offline, got %q", res.State)
	}

	missingCLI := NewBWSResolver(
		func(_ context.Context, _ ...string) ([]byte, error) { return nil, exec.ErrNotFound },
		func(k string) (string, bool) { return "tok", k == "BWS_ACCESS_TOKEN" },
	)
	if res := missingCLI.Check(ctx, "TOK", "bws:11111111-2222-3333-4444-555555555555"); res.State != StateUnmet {
		t.Fatalf("expected StateUnmet on missing bws binary, got %q", res.State)
	}

	slow := NewBWSResolver(
		func(c context.Context, _ ...string) ([]byte, error) {
			<-c.Done()
			return nil, c.Err()
		},
		func(k string) (string, bool) { return "tok", k == "BWS_ACCESS_TOKEN" },
	)
	slow.Timeout = 10 * time.Millisecond
	if res := slow.Check(ctx, "TOK", "bws:11111111-2222-3333-4444-555555555555"); res.State != StateUnmet || !strings.Contains(res.Reason, "timed out") {
		t.Fatalf("expected timeout StateUnmet, got %+v", res)
	}
}

func TestFileKeychainAndCredmanResolvers(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	secretPath := filepath.Join(tmp, "secrets.env")
	const val = "vault-token-value-123"
	if err := os.WriteFile(secretPath, []byte("# comment\nexport TOKEN_ONE=\""+val+"\"\nPLAIN='abc'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fr := &FileResolver{
		HomeDir: func() (string, error) { return tmp, nil },
		GOOS:    runtime.GOOS,
	}
	got, err := fr.Resolve(ctx, "file:~/secrets.env#TOKEN_ONE")
	if err != nil || got != val {
		t.Fatalf("FileResolver ~ expand = (%q, %v)", got, err)
	}
	if res := fr.Check(ctx, "TOKEN_ONE", "file:~/secrets.env#TOKEN_ONE"); res.State != StateMet {
		t.Fatalf("FileResolver.Check expected StateMet, got %+v", res)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(secretPath, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := fr.Resolve(ctx, "file:"+secretPath+"#TOKEN_ONE"); err == nil || !strings.Contains(err.Error(), "chmod 0600") {
			t.Fatalf("expected permissive mode error, got %v", err)
		}
		_ = os.Chmod(secretPath, 0o600)
	}

	kr := NewKeychainResolver(func(_ context.Context, svc, acct string) ([]byte, error) {
		if svc != "opskit" || acct != "cockpit" {
			return nil, errors.New("unexpected args")
		}
		return []byte(val + "\n"), nil
	})
	if kVal, err := kr.Resolve(ctx, "keychain:opskit/cockpit"); err != nil || kVal != val {
		t.Fatalf("KeychainResolver = (%q, %v)", kVal, err)
	}
	if _, err := kr.Resolve(ctx, "keychain:-bad"); err == nil {
		t.Fatal("expected keychain leading dash rejection")
	}

	cr := NewCredmanResolver(func(_ context.Context, target string) ([]byte, error) {
		if target != "opskit/cockpit" {
			return nil, errors.New("unexpected target")
		}
		return []byte(val + "\r\n"), nil
	})
	if cVal, err := cr.Resolve(ctx, "credman:opskit/cockpit"); err != nil || cVal != val {
		t.Fatalf("CredmanResolver = (%q, %v)", cVal, err)
	}
	if _, err := cr.Resolve(ctx, "credman:-bad"); err == nil {
		t.Fatal("expected credman leading dash rejection")
	}

	defReg := NewDefaultRegistry()
	if _, err := defReg.Resolve(ctx, "file:"+secretPath+"#TOKEN_ONE"); err != nil {
		t.Fatalf("NewDefaultRegistry file: resolve failed: %v", err)
	}
}

func TestDecodeCredmanBlob(t *testing.T) {
	// UTF-16LE "s3cr3t" + trailing NUL code unit.
	utf16Bytes := []byte{'s', 0, '3', 0, 'c', 0, 'r', 0, '3', 0, 't', 0, 0, 0}
	if got := string(decodeCredmanBlob(utf16Bytes)); got != "s3cr3t" {
		t.Fatalf("decodeCredmanBlob(utf16) = %q, want s3cr3t", got)
	}
	if got := string(decodeCredmanBlob([]byte("abc"))); got != "abc" {
		t.Fatalf("decodeCredmanBlob(odd utf8) = %q, want abc", got)
	}
	if got := decodeCredmanBlob(nil); got != nil {
		t.Fatalf("decodeCredmanBlob(nil) = %v, want nil", got)
	}
}

func TestBWSBootstrapTokenCoalescingInvalidateAndCycleGuard(t *testing.T) {
	if !IsAllowedBWSBootstrapRef("keychain:opskit/bws") ||
		!IsAllowedBWSBootstrapRef("credman:opskit-bws") ||
		!IsAllowedBWSBootstrapRef("file:~/.config/ops-kit/bws.env#BWS_ACCESS_TOKEN") {
		t.Fatal("expected keychain/credman/file bootstrap refs to be allowed")
	}
	if IsAllowedBWSBootstrapRef("bws:11111111-2222-3333-4444-555555555555") ||
		IsAllowedBWSBootstrapRef("env.BWS_ACCESS_TOKEN") {
		t.Fatal("expected bws: and env. bootstrap refs to be rejected to prevent recursion")
	}

	bootCalls := 0
	var gotEnv []string
	bwsRes := NewBWSResolver(nil, func(_ string) (string, bool) { return "", false })
	bwsRes.BootstrapToken = func(_ context.Context) (string, error) {
		bootCalls++
		return "boot-token-v" + string(rune('0'+bootCalls)), nil
	}
	bwsRes.ExecWithEnv = func(_ context.Context, extraEnv []string, args ...string) ([]byte, error) {
		gotEnv = append([]string(nil), extraEnv...)
		return []byte(`{"value":"resolved-secret"}`), nil
	}

	ctx := context.Background()
	val, err := bwsRes.Resolve(ctx, "bws:11111111-2222-3333-4444-555555555555")
	if err != nil || val != "resolved-secret" {
		t.Fatalf("Resolve #1 = (%q, %v)", val, err)
	}
	if bootCalls != 1 {
		t.Fatalf("expected 1 bootstrap call, got %d", bootCalls)
	}
	if len(gotEnv) != 1 || gotEnv[0] != "BWS_ACCESS_TOKEN=boot-token-v1" {
		t.Fatalf("unexpected extraEnv: %v", gotEnv)
	}

	// Second call reuses cached bootstrap token without re-invoking BootstrapToken.
	if _, err := bwsRes.Resolve(ctx, "bws:22222222-2222-3333-4444-555555555555"); err != nil {
		t.Fatalf("Resolve #2 failed: %v", err)
	}
	if bootCalls != 1 {
		t.Fatalf("expected cached bootstrap token reuse (1 call), got %d", bootCalls)
	}

	// Invalidate forces fresh bootstrap fetch on next Resolve.
	bwsRes.Invalidate("bws:11111111-2222-3333-4444-555555555555")
	if _, err := bwsRes.Resolve(ctx, "bws:11111111-2222-3333-4444-555555555555"); err != nil {
		t.Fatalf("Resolve #3 failed: %v", err)
	}
	if bootCalls != 2 || len(gotEnv) != 1 || gotEnv[0] != "BWS_ACCESS_TOKEN=boot-token-v2" {
		t.Fatalf("expected fresh bootstrap after Invalidate, bootCalls=%d env=%v", bootCalls, gotEnv)
	}

	// NewRegistryWithEquipSecrets rejects recursive bws: BWS_ACCESS_TOKEN ref cleanly.
	t.Setenv("BWS_ACCESS_TOKEN", "")
	recReg := NewRegistryWithEquipSecrets(map[string]string{
		"BWS_ACCESS_TOKEN": "bws:00000000-0000-0000-0000-000000000000",
	})
	if _, err := recReg.Resolve(ctx, "bws:11111111-2222-3333-4444-555555555555"); err == nil || !strings.Contains(err.Error(), "keychain:, credman:, or file:") {
		t.Fatalf("expected cycle rejection error, got %v", err)
	}
}

func TestLoadRegistryFromResolverEnvAndSymlinkNegativeControls(t *testing.T) {
	ctx := context.Background()

	newResolver := func(home, cfgDir string) paths.Resolver {
		return paths.Resolver{
			GOOS:    "linux",
			HomeDir: func() (string, error) { return home, nil },
			LookupEnv: func(k string) (string, bool) {
				if k == "OPSKIT_CONFIG_DIR" {
					return cfgDir, true
				}
				return "", false
			},
		}
	}

	t.Run("missing equip.yaml returns default registry honoring envLookup", func(t *testing.T) {
		root := t.TempDir()
		cfgDir := filepath.Join(root, "cfg")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOST_ONLY_LEAK", "host-secret")
		t.Setenv("BWS_ACCESS_TOKEN", "host-bws-token")

		envLookup := func(k string) (string, bool) {
			if k == "INJECTED_VAR" {
				return "injected-val", true
			}
			return "", false
		}
		res := newResolver(root, cfgDir)
		reg, eq, err := LoadRegistryFromResolver(&res, envLookup)
		if err != nil {
			t.Fatalf("LoadRegistryFromResolver(missing): %v", err)
		}
		if eq != nil || reg == nil {
			t.Fatalf("expected (non-nil reg, nil eq), got reg=%v eq=%v", reg, eq)
		}
		if val, err := reg.Resolve(ctx, "env.INJECTED_VAR"); err != nil || val != "injected-val" {
			t.Fatalf("expected injected env var resolution, got (%q, %v)", val, err)
		}
		if _, err := reg.Resolve(ctx, "env.HOST_ONLY_LEAK"); err == nil {
			t.Fatal("expected envLookup isolation to block host HOST_ONLY_LEAK")
		}
		if _, err := reg.Resolve(ctx, "bws:11111111-2222-3333-4444-555555555555"); err == nil || !strings.Contains(err.Error(), "BWS_ACCESS_TOKEN is not set") {
			t.Fatalf("expected BWSResolver to use envLookup (not host BWS_ACCESS_TOKEN), got %v", err)
		}
	})

	t.Run("valid equip.yaml wires BWS bootstrap and envLookup", func(t *testing.T) {
		root := t.TempDir()
		cfgDir := filepath.Join(root, "cfg")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("BWS_ACCESS_TOKEN", "host-token-must-not-override-envLookup")
		equipYAML := "version: 1\nsecrets:\n  BWS_ACCESS_TOKEN: file:" + filepath.Join(root, "missing-boot.env") + "#BWS_TOK\n"
		if err := os.WriteFile(filepath.Join(cfgDir, "equip.yaml"), []byte(equipYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		res := newResolver(root, cfgDir)
		reg, eq, err := LoadRegistryFromResolver(&res, func(string) (string, bool) { return "", false })
		if err != nil || reg == nil || eq == nil {
			t.Fatalf("LoadRegistryFromResolver(valid) = (%v, %v, %v)", reg, eq, err)
		}
		if _, err := reg.Resolve(ctx, "bws:11111111-2222-3333-4444-555555555555"); err == nil || !strings.Contains(err.Error(), "BWS_ACCESS_TOKEN bootstrap failed") {
			t.Fatalf("expected BWS_ACCESS_TOKEN bootstrap attempt via equip.yaml, got %v", err)
		}
	})

	t.Run("corrupt equip.yaml fails closed", func(t *testing.T) {
		root := t.TempDir()
		cfgDir := filepath.Join(root, "cfg")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "equip.yaml"), []byte("version: [broken\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		res := newResolver(root, cfgDir)
		if reg, _, err := LoadRegistryFromResolver(&res, nil); err == nil || reg != nil {
			t.Fatalf("expected corrupt equip.yaml to fail closed, got reg=%v err=%v", reg, err)
		}
	})

	t.Run("symlinked equip.yaml and parent config dir fail closed", func(t *testing.T) {
		root := t.TempDir()
		cfgDir := filepath.Join(root, "cfg")
		if err := os.MkdirAll(cfgDir, 0o755); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(root, "outside-equip.yaml")
		if err := os.WriteFile(outside, []byte("version: 1\nsecrets:\n  DEMO: env.DEMO\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		linkPath := filepath.Join(cfgDir, "equip.yaml")
		if err := os.Symlink(outside, linkPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("os.Symlink unavailable on Windows without developer mode: %v", err)
			}
			t.Fatalf("os.Symlink equip.yaml: %v", err)
		}
		res := newResolver(root, cfgDir)
		if reg, _, err := LoadRegistryFromResolver(&res, nil); err == nil || reg != nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected symlinked equip.yaml rejection, got reg=%v err=%v", reg, err)
		}

		// Also reject symlinked parent config directory.
		realCfg := filepath.Join(root, "real-cfg")
		if err := os.MkdirAll(realCfg, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realCfg, "equip.yaml"), []byte("version: 1\nsecrets:\n  DEMO: env.DEMO\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		linkCfg := filepath.Join(root, "link-cfg")
		if err := os.Symlink(realCfg, linkCfg); err != nil {
			t.Fatalf("os.Symlink parent dir: %v", err)
		}
		if reg, _, err := LoadRegistryFromPath(filepath.Join(linkCfg, "equip.yaml"), nil); err == nil || reg != nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected symlinked parent config dir rejection, got reg=%v err=%v", reg, err)
		}
	})
}
