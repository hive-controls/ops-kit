package providers_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/providers"
)

func isolatedResolver(t *testing.T) (paths.Resolver, string, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfg := filepath.Join(root, "cfg")
	for _, d := range []string{home, cfg} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	res := paths.Resolver{
		GOOS:    "darwin",
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			if k == "OPSKIT_CONFIG_DIR" {
				return cfg, true
			}
			return "", false
		},
	}
	return res, root, cfg
}

func TestLoadMergeResolveAndSnippets(t *testing.T) {
	res, root, cfgDir := isolatedResolver(t)

	// 1. Absent returns (nil, "", nil).
	cat, src, err := providers.Load(res)
	if err != nil || cat != nil || src != "" {
		t.Fatalf("expected absent catalog, got cat=%+v src=%q err=%v", cat, src, err)
	}

	// 2. Overlay + machine config merge.
	ovDir := filepath.Join(root, "my-fleet")
	if err := os.MkdirAll(ovDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovDir, "providers.yaml"), []byte(`version: 1
providers:
  - name: local-llm
    kind: llm
    protocol: openai-compat
    base_url: http://localhost:8090/v1
    capabilities: [chat, assign, decide]
    models:
      - id: qwen-35b
        alias: local-chat
        tier: standard
      - id: nimble-9b
        alias: decide-fast
        tier: low
        capabilities: [decide]
  - name: off-prov
    kind: llm
    enabled: false
    models:
      - id: hidden-model
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\noverlays:\n  - name: my-fleet\n    path: "+ovDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "providers.yaml"), []byte(`version: 1
providers:
  - name: cloud-anth
    kind: llm
    protocol: anthropic-messages
    base_url: https://api.example.invalid
    env_var: ANTH_API_KEY
    secret_ref: env.ANTH_API_KEY
    capabilities: [chat, assign]
    models:
      - id: sonnet-next
        alias: peer
        tier: high
`), 0o600); err != nil {
		t.Fatal(err)
	}

	merged, src, err := providers.Load(res)
	if err != nil {
		t.Fatalf("Load overlay+config: %v", err)
	}
	if src != "overlay+config" || len(merged.Providers) != 3 {
		t.Fatalf("unexpected load result: src=%q count=%d", src, len(merged.Providers))
	}

	// Resolve by alias, provider/model, and tier/capability.
	if m, err := providers.ResolveModel(merged, "local-chat", "assign", ""); err != nil || m.Model.ID != "qwen-35b" {
		t.Fatalf("resolve alias failed: m=%+v err=%v", m, err)
	}
	if m, err := providers.ResolveModel(merged, "cloud-anth/sonnet-next", "assign", ""); err != nil || m.Provider.Name != "cloud-anth" {
		t.Fatalf("resolve provider/model failed: m=%+v err=%v", m, err)
	}
	if m, err := providers.ResolveModel(merged, "", "decide", "low"); err != nil || m.Model.Alias != "decide-fast" {
		t.Fatalf("resolve cap+tier failed: m=%+v err=%v", m, err)
	}
	if _, err := providers.ResolveModel(merged, "hidden-model", "", ""); err == nil {
		t.Fatal("expected disabled provider model not to resolve")
	}

	anthProv, ok := providers.FindProvider(merged, "cloud-anth")
	if !ok {
		t.Fatal("expected FindProvider(cloud-anth)")
	}
	for _, client := range []string{"curl", "opencode", "codex", "claude", "sdk-python", "sdk-ts"} {
		snip := providers.RenderSnippet(anthProv, "sonnet-next", client)
		if !strings.Contains(snip, "ANTH_API_KEY") || !strings.Contains(snip, "sonnet-next") {
			t.Errorf("snippet %q missing env var or model:\n%s", client, snip)
		}
	}
}

func TestMergeReplacesSameProvider(t *testing.T) {
	base := &formats.ProvidersConfig{
		Version:   1,
		Providers: []formats.ProviderSpec{{Name: "p1", BaseURL: "http://old.example.invalid"}},
	}
	top := &formats.ProvidersConfig{
		Version:   1,
		Providers: []formats.ProviderSpec{{Name: "p1", BaseURL: "http://new.example.invalid"}},
	}
	merged := providers.Merge(base, top)
	if len(merged.Providers) != 1 || merged.Providers[0].BaseURL != "http://new.example.invalid" {
		t.Fatalf("unexpected merge override: %+v", merged.Providers)
	}
}

func TestResolveInvalidSlashAndUnauthSnippets(t *testing.T) {
	cat := &formats.ProvidersConfig{
		Version: 1,
		Providers: []formats.ProviderSpec{
			{
				Name:     "local.dotted",
				Kind:     "llm",
				Protocol: "openai-compat",
				BaseURL:  "http://localhost:8090/v1",
				Models:   []formats.ProviderModelSpec{{ID: "no-alias-model"}},
			},
			{
				Name:       "custom-auth",
				Kind:       "llm",
				Protocol:   "openai-compat",
				BaseURL:    "https://api.example.invalid/v1",
				EnvVar:     "CUSTOM_TOK",
				SecretRef:  "env.CUSTOM_TOK",
				AuthHeader: "X-Custom-Key",
				Models:     []formats.ProviderModelSpec{{ID: "m1"}},
			},
		},
	}

	if _, err := providers.ResolveModel(cat, "local.dotted/", "", ""); err == nil || !strings.Contains(err.Error(), "invalid model specifier") {
		t.Fatalf("expected invalid slash query error, got: %v", err)
	}

	localProv, _ := providers.FindProvider(cat, "local.dotted")
	if ev := providers.EnvVarForProvider(localProv); ev != "" {
		t.Fatalf("expected empty EnvVar for unauth provider, got %q", ev)
	}
	curlUnauth := providers.RenderSnippet(localProv, "no-alias-model", "curl")
	if strings.Contains(curlUnauth, "Authorization") || strings.Contains(curlUnauth, "PROVIDER_API_KEY") {
		t.Fatalf("unauth curl snippet fabricated auth header:\n%s", curlUnauth)
	}
	codexDotted := providers.RenderSnippet(localProv, "no-alias-model", "codex")
	if !strings.Contains(codexDotted, `[model_providers."local.dotted"]`) {
		t.Fatalf("expected quoted dotted TOML table in codex snippet:\n%s", codexDotted)
	}

	customProv, _ := providers.FindProvider(cat, "custom-auth")
	curlCustom := providers.RenderSnippet(customProv, "m1", "curl")
	if !strings.Contains(curlCustom, "X-Custom-Key: $CUSTOM_TOK") {
		t.Fatalf("expected custom auth header in curl snippet:\n%s", curlCustom)
	}
}
