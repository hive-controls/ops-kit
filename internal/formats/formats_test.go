package formats_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/tailscale/hujson"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/schema"
)

func TestSchemaValidationValidAndInvalid(t *testing.T) {
	opskitYAML := []byte("version: 1\nprofile: standard\npublic_repo: true\npacks:\n  - core\n")
	cfg, err := formats.LoadOpskitYAML(opskitYAML)
	if err != nil {
		t.Fatalf("LoadOpskitYAML valid failed: %v", err)
	}
	if cfg.Profile != "standard" || !cfg.PublicRepo {
		t.Fatalf("unexpected decoded opskit config: %+v", cfg)
	}

	if _, err := formats.LoadOpskitYAML([]byte("version: 1\nprofile: enterprise-ultra\n")); err == nil {
		t.Fatal("expected invalid profile enum to fail")
	}

	docsYAML := []byte("version: 1\nprofile: standard\ndocs:\n  layout: standard\n  wiki_lint: true\n  llms_txt: true\n  roots: [\"docs\", \"design\"]\n  baseline_file: .opskit/wiki-lint-baseline.txt\n")
	docsCfg, err := formats.LoadOpskitYAML(docsYAML)
	if err != nil {
		t.Fatalf("LoadOpskitYAML with docs failed: %v", err)
	}
	if docsCfg.Docs == nil || docsCfg.Docs.Layout != "standard" || len(docsCfg.Docs.Roots) != 2 {
		t.Fatalf("unexpected decoded docs config: %+v", docsCfg.Docs)
	}
	if _, err := formats.LoadOpskitYAML([]byte("version: 1\nprofile: standard\ndocs:\n  layout: invalid-layout\n")); err == nil {
		t.Fatal("expected invalid docs.layout enum to fail")
	}

	// Negative control: invalid env_ref property name in profile/opskit must fail.
	if _, err := formats.LoadProfileYAML([]byte("version: 1\nmcps:\n  demo:\n    command: echo\n    env_refs:\n      lowercase_bad: env.OK_VAR\n")); err == nil {
		t.Fatal("expected lowercase env_refs key to fail schema validation")
	}

	equipYAML := []byte("version: 1\nsecrets:\n  GITHUB_TOKEN: env.GITHUB_TOKEN\n  COCKPIT_KEY: bws:11111111-2222-3333-4444-555555555555\n  LOCAL_KEY: keychain:opskit\nproviders:\n  gate.browser: playwright\n")
	if _, err := formats.LoadEquipYAML(equipYAML); err != nil {
		t.Fatalf("LoadEquipYAML valid failed: %v", err)
	}

	var validationErr *jsonschema.ValidationError
	fakeSecret := "ghp_" + "plaintexttoken1234567890"
	_, err = formats.LoadEquipYAML([]byte("version: 1\nsecrets:\n  GITHUB_TOKEN: " + fakeSecret + "\n"))
	if err == nil || !errors.As(err, &validationErr) {
		t.Fatalf("expected *jsonschema.ValidationError rejecting plaintext secret, got %v", err)
	}

	profileYAML := []byte("version: 1\ndefault_profile: team\ncockpit:\n  api_url: https://api.example.com\n  ingest_url: https://ingest.example.com\n  machine_id: mac-studio\n  label: mac\n  fleet_search_default: true\n  read_token_ref: env.OPSKIT_COCKPIT_READ_TOKEN\n  ingest_token_ref: bws:11111111-2222-3333-4444-555555555555\n  repos:\n    ops-kit: /Users/example/ops-kit\nharnesses:\n  claude:\n    enabled: true\nmcps:\n  opskit:\n    command: opskit\n    args: [\"mcp\"]\n")
	prof, err := formats.LoadProfileYAML(profileYAML)
	if err != nil {
		t.Fatalf("LoadProfileYAML valid failed: %v", err)
	}
	if prof.Cockpit == nil || prof.Cockpit.APIURL != "https://api.example.com" || !prof.Cockpit.FleetSearchDefault {
		t.Fatalf("unexpected cockpit block decoded: %+v", prof.Cockpit)
	}

	if _, err := formats.LoadProfileYAML([]byte("version: 1\ncockpit:\n  read_token_ref: " + fakeSecret + "\n")); err == nil {
		t.Fatal("expected plaintext cockpit.read_token_ref to fail schema validation")
	}

	lockJSON := []byte(`{"version":1,"scope":"machine","entries":{"~/.claude.json":{"sha256":"` + strings.Repeat("a", 64) + `","mode":"subtree","adapter":"claude"}}}`)
	if _, err := formats.LoadKitLockJSON(lockJSON); err != nil {
		t.Fatalf("LoadKitLockJSON valid failed: %v", err)
	}

	if _, err := formats.LoadKitLockJSON([]byte(`{"version":1,"scope":"repo","entries":{"AGENTS.md":{"sha256":"not-hex","mode":"file"}}}`)); err == nil {
		t.Fatal("expected invalid sha256 to fail kit-lock validation")
	}
}

func TestPatchJSONPreservesForeignKeysAndInt64Precision(t *testing.T) {
	src := []byte("{\n  \"userSetting\": true,\n  \"bigInt\": 9007199254740993,\n  \"mcpServers\": {\n    \"custom\": {\"command\": \"my-tool\"},\n    \"old-kit\": {\"command\": \"legacy\"}\n  }\n}\n")
	out, err := formats.PatchJSON(src, []string{"mcpServers"}, map[string]any{
		"opskit": map[string]any{"command": "opskit", "args": []string{"mcp"}},
	}, []string{"old-kit"})
	if err != nil {
		t.Fatalf("PatchJSON: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, `"userSetting": true`) || !strings.Contains(s, `"custom"`) {
		t.Fatalf("foreign keys lost:\n%s", s)
	}
	if !strings.Contains(s, `"bigInt": 9007199254740993`) {
		t.Fatalf("64-bit integer precision lost:\n%s", s)
	}
	if strings.Contains(s, `"old-kit"`) {
		t.Fatalf("removed key still present:\n%s", s)
	}
	out2, err := formats.PatchJSON(out, []string{"mcpServers"}, map[string]any{
		"opskit": map[string]any{"command": "opskit", "args": []string{"mcp"}},
	}, []string{"old-kit"})
	if err != nil {
		t.Fatalf("PatchJSON 2nd pass: %v", err)
	}
	if string(out2) != s {
		t.Fatalf("PatchJSON not idempotent:\n1:\n%s\n2:\n%s", s, string(out2))
	}
}

func TestPatchJSONCPreservesCommentsAndCreatesNestedPathsWithFalsyValues(t *testing.T) {
	src := []byte(`{
  // Top user comment kept
  "theme": "dark",
  "mcp": {
    "servers": {
      // Custom MCP preserved
      "user-mcp": { "type": "local", "command": ["echo"] },
      "stale-kit": { "type": "local", "command": ["old"] }
    }
  }
}
`)
	owned := map[string]any{
		"opskit": map[string]any{
			"type":    "local",
			"command": []string{"opskit", "mcp"},
		},
	}
	out, err := formats.PatchJSONC(src, []string{"mcp", "servers"}, owned, []string{"stale-kit"})
	if err != nil {
		t.Fatalf("PatchJSONC: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "// Top user comment kept") || !strings.Contains(s, "// Custom MCP preserved") {
		t.Fatalf("JSONC comments lost:\n%s", s)
	}
	if !strings.Contains(s, `"user-mcp"`) || strings.Contains(s, `"stale-kit"`) || !strings.Contains(s, `"opskit"`) {
		t.Fatalf("unexpected JSONC keys:\n%s", s)
	}
	out2, err := formats.PatchJSONC(out, []string{"mcp", "servers"}, owned, []string{"stale-kit"})
	if err != nil {
		t.Fatalf("PatchJSONC 2nd pass: %v", err)
	}
	if string(out2) != s {
		t.Fatalf("PatchJSONC not idempotent:\n1:\n%s\n2:\n%s", s, string(out2))
	}

	// Regression M4: creating missing nested ["mcp", "servers"] on empty/{} AND falsy/empty values.
	falsyOwned := map[string]any{
		"flagFalse": false,
		"zeroNum":   0,
		"emptyStr":  "",
		"nullVal":   nil,
		"emptyArr":  []string{},
		"emptyObj":  map[string]any{},
	}
	for _, initDoc := range [][]byte{nil, []byte("{}\n")} {
		patched, err := formats.PatchJSONC(initDoc, []string{"mcp", "servers"}, falsyOwned, nil)
		if err != nil {
			t.Fatalf("PatchJSONC missing nested path on %q: %v", string(initDoc), err)
		}
		std, err := hujson.Standardize(patched)
		if err != nil {
			t.Fatalf("Standardize patched JSONC: %v\n%s", err, string(patched))
		}
		var parsed struct {
			MCP struct {
				Servers map[string]any `json:"servers"`
			} `json:"mcp"`
		}
		if err := json.Unmarshal(std, &parsed); err != nil {
			t.Fatalf("Unmarshal patched JSONC: %v", err)
		}
		servers := parsed.MCP.Servers
		if servers["flagFalse"] != false || servers["zeroNum"] != float64(0) || servers["emptyStr"] != "" {
			t.Fatalf("unexpected falsy values: %+v", servers)
		}
		if v, exists := servers["nullVal"]; !exists || v != nil {
			t.Fatalf("missing nullVal: %+v", servers)
		}
		if arr, ok := servers["emptyArr"].([]any); !ok || len(arr) != 0 {
			t.Fatalf("unexpected emptyArr: %#v", servers["emptyArr"])
		}
		if obj, ok := servers["emptyObj"].(map[string]any); !ok || len(obj) != 0 {
			t.Fatalf("unexpected emptyObj: %#v", servers["emptyObj"])
		}
	}
}

func TestPatchYAMLPreservesCommentsAndNullRoot(t *testing.T) {
	src := []byte(`# Hermes user configuration
model: gpt-5 # inline comment kept
mcp_servers:
  user_server:
    command: python3 # keep me
  stale_kit:
    command: old
`)
	owned := map[string]any{
		"opskit": map[string]any{
			"command": "opskit",
			"args":    []string{"mcp"},
		},
	}
	out, err := formats.PatchYAML(src, []string{"mcp_servers"}, owned, []string{"stale_kit"})
	if err != nil {
		t.Fatalf("PatchYAML: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "# Hermes user configuration") || !strings.Contains(s, "# inline comment kept") || !strings.Contains(s, "# keep me") {
		t.Fatalf("YAML comments lost:\n%s", s)
	}
	if !strings.Contains(s, "user_server:") || strings.Contains(s, "stale_kit:") || !strings.Contains(s, "opskit:") {
		t.Fatalf("unexpected YAML keys:\n%s", s)
	}
	out2, err := formats.PatchYAML(out, []string{"mcp_servers"}, owned, []string{"stale_kit"})
	if err != nil {
		t.Fatalf("PatchYAML 2nd pass: %v", err)
	}
	if string(out2) != s {
		t.Fatalf("PatchYAML not idempotent:\n1:\n%s\n2:\n%s", s, string(out2))
	}

	// Regression: "---\n", "null\n", and comment-only "# header comment\n".
	for _, blankCase := range []string{"---\n", "null\n", "# header comment\n"} {
		res, err := formats.PatchYAML([]byte(blankCase), []string{"mcp_servers"}, owned, nil)
		if err != nil {
			t.Fatalf("PatchYAML on %q failed: %v", blankCase, err)
		}
		if !strings.Contains(string(res), "opskit:") {
			t.Fatalf("PatchYAML on %q missing opskit:\n%s", blankCase, string(res))
		}
		if strings.Contains(blankCase, "header comment") && !strings.Contains(string(res), "# header comment") {
			t.Fatalf("PatchYAML dropped comment-only header:\n%s", string(res))
		}
	}
}

func TestPatchTOMLSurgicalSectionPreservationAndRegressions(t *testing.T) {
	src := []byte(`# Global codex settings
model = "gpt-5"
matrix = [
  [1],
  [2],
]
notes = """
[not_a_table]
inside = "multiline"
"""

[projects."/Users/example/work"] # keep comment
trust_level = "trusted"

[mcp_servers.opskit]
command = "old-opskit"

[mcp_servers.opskit.env]
STALE_ENV = "drop-me"

[mcp_servers.stale_kit]
command = "legacy"

# Foreign comment directly above user_custom MUST survive
[mcp_servers.user_custom]
command = "custom-mcp"

[mcp_servers."a.b"]
command = "quoted-dot"

[mcp_servers.a.b]
command = "nested-dot"
`)
	owned := map[string]string{
		"mcp_servers.opskit": "[mcp_servers.opskit]\ncommand = \"opskit\"\nargs = [\"mcp\"]\n",
		`mcp_servers."a.b"`:  "[mcp_servers.\"a.b\"]\ncommand = \"updated-quoted-dot\"\n",
	}
	out, err := formats.PatchTOML(src, owned, []string{"mcp_servers.stale_kit"})
	if err != nil {
		t.Fatalf("PatchTOML: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "# Global codex settings") || !strings.Contains(s, "# keep comment") || !strings.Contains(s, "[not_a_table]") {
		t.Fatalf("TOML comments or multiline string corrupted:\n%s", s)
	}
	if !strings.Contains(s, "# Foreign comment directly above user_custom MUST survive") {
		t.Fatalf("comment directly above foreign table was lost:\n%s", s)
	}
	if strings.Contains(s, "STALE_ENV") {
		t.Fatalf("stale child subtable [mcp_servers.opskit.env] survived replace:\n%s", s)
	}
	if !strings.Contains(s, `command = "updated-quoted-dot"`) || !strings.Contains(s, `command = "nested-dot"`) {
		t.Fatalf("quoted dotted key collided with unquoted nested key:\n%s", s)
	}
	if !strings.Contains(s, "[1]") || !strings.Contains(s, "[mcp_servers.user_custom]") || strings.Contains(s, "stale_kit") || !strings.Contains(s, `command = "opskit"`) {
		t.Fatalf("unexpected TOML tables:\n%s", s)
	}
	out2, err := formats.PatchTOML(out, owned, []string{"mcp_servers.stale_kit"})
	if err != nil {
		t.Fatalf("PatchTOML 2nd pass: %v", err)
	}
	if string(out2) != s {
		t.Fatalf("PatchTOML not idempotent:\n1:\n%s\n2:\n%s", s, string(out2))
	}

	if _, err := formats.PatchTOML([]byte("broken = [\n"), owned, nil); err == nil {
		t.Fatal("expected invalid input TOML to fail")
	}
}

func TestPhase3SchemasAndPatchHookEventsJSON(t *testing.T) {
	opskitYAML := []byte(`version: 1
profile: standard
policy:
  protected_branches: ["main", "release"]
  allow_direct_main: false
  strict_doctor: true
  rtk_rewrite: true
  git_gate: true
  extra_secret_paths: ["config/prod.secrets.json"]
  disabled_rules: ["rtk-compaction"]
`)
	cfg, err := formats.LoadOpskitYAML(opskitYAML)
	if err != nil {
		t.Fatalf("LoadOpskitYAML Phase 3 fields: %v", err)
	}
	if cfg.Policy.RTKRewrite == nil || !*cfg.Policy.RTKRewrite || cfg.Policy.GitGate == nil || !*cfg.Policy.GitGate {
		t.Fatalf("unexpected decoded policy booleans: %+v", cfg.Policy)
	}
	if len(cfg.Policy.ExtraSecretPaths) != 1 || len(cfg.Policy.DisabledRules) != 1 {
		t.Fatalf("unexpected policy lists: %+v", cfg.Policy)
	}

	profileYAML := []byte(`version: 1
hooks:
  enabled: true
  rtk_rewrite: false
  timeout_seconds: 15
`)
	prof, err := formats.LoadProfileYAML(profileYAML)
	if err != nil {
		t.Fatalf("LoadProfileYAML Phase 3 hooks: %v", err)
	}
	if prof.Hooks == nil || prof.Hooks.TimeoutSeconds != 15 || !*prof.Hooks.Enabled || *prof.Hooks.RTKRewrite {
		t.Fatalf("unexpected decoded profile hooks: %+v", prof.Hooks)
	}

	src := []byte(`{
  "theme": "dark",
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "/usr/local/bin/user-check"}]},
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "opskit hook claude PreToolUse --old"}]}
    ],
    "Notification": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "notify-send hi"}]}
    ]
  }
}`)
	isOwned := func(entry any) bool {
		b, _ := json.Marshal(entry)
		return strings.Contains(string(b), "opskit hook ")
	}
	owned := map[string][]any{
		"PreToolUse": {
			map[string]any{
				"matcher": "Bash|Write|Edit",
				"hooks": []any{
					map[string]any{"type": "command", "command": "opskit hook claude PreToolUse", "timeout": 10},
				},
			},
		},
	}
	out, err := formats.PatchHookEventsJSON(src, []string{"hooks"}, owned, []string{"PostToolUse", "Stop"}, isOwned)
	if err != nil {
		t.Fatalf("PatchHookEventsJSON: %v", err)
	}
	s := string(out)
	if !strings.Contains(s, "user-check") || !strings.Contains(s, "notify-send hi") || !strings.Contains(s, `"theme": "dark"`) {
		t.Fatalf("foreign hooks or settings lost:\n%s", s)
	}
	if strings.Contains(s, "--old") || !strings.Contains(s, "opskit hook claude PreToolUse") {
		t.Fatalf("owned hook replacement failed:\n%s", s)
	}

	extracted, ok, err := formats.ExtractOwnedHookEvents(out, []string{"hooks"}, []string{"PreToolUse", "Notification"}, isOwned)
	if err != nil || !ok || len(extracted["PreToolUse"]) != 1 || len(extracted["Notification"]) != 0 {
		t.Fatalf("unexpected ExtractOwnedHookEvents result: ok=%v err=%v extracted=%+v", ok, err, extracted)
	}

	// Removing all owned hooks must keep foreign entries intact.
	removed, err := formats.PatchHookEventsJSON(out, []string{"hooks"}, nil, []string{"PreToolUse"}, isOwned)
	if err != nil {
		t.Fatalf("PatchHookEventsJSON remove: %v", err)
	}
	if !strings.Contains(string(removed), "user-check") || strings.Contains(string(removed), "opskit hook ") {
		t.Fatalf("remove owned hooks corrupted file:\n%s", string(removed))
	}
}

func TestProfileOverlaysAndPreservesSchema(t *testing.T) {
	validYAML := []byte(`version: 1
overlays:
  - name: team-shared
    path: /opt/team-overlay
  - name: my-fleet
    path: ~/repos/my-fleet
    enabled: true
disabled_core_rules:
  - 04-memory-and-context.md
disabled_core_skills:
  - retro
preserve_paths:
  - ~/.claude/skills/custom-*
  - ~/.config/opencode/plugins/vibe-*
`)
	prof, err := formats.LoadProfileYAML(validYAML)
	if err != nil {
		t.Fatalf("LoadProfileYAML overlays valid: %v", err)
	}
	if len(prof.Overlays) != 2 || prof.Overlays[1].Name != "my-fleet" || prof.Overlays[1].Enabled == nil || !*prof.Overlays[1].Enabled {
		t.Fatalf("unexpected decoded overlays: %+v", prof.Overlays)
	}
	if len(prof.DisabledCoreRules) != 1 || len(prof.DisabledCoreSkills) != 1 || len(prof.PreservePaths) != 2 {
		t.Fatalf("unexpected disabled/preserve lists: %+v", prof)
	}

	invalidYAML := []byte(`version: 1
overlays:
  - name: Bad_Name
    path: /tmp/bad
`)
	if _, err := formats.LoadProfileYAML(invalidYAML); err == nil {
		t.Fatal("expected invalid overlay name to fail schema validation")
	}

	missingPathYAML := []byte(`version: 1
overlays:
  - name: my-fleet
`)
	if _, err := formats.LoadProfileYAML(missingPathYAML); err == nil {
		t.Fatal("expected overlay missing path to fail schema validation")
	}
}

func TestProvidersSchemaValidation(t *testing.T) {
	validYAML := []byte(`version: 1
providers:
  - name: local-llm
    kind: llm
    protocol: openai-compat
    base_url: http://localhost:8090/v1
    env_var: LOCAL_LLM_KEY
    secret_ref: env.LOCAL_LLM_KEY
    capabilities: [chat, assign, decide]
    timeout_seconds: 60
    enabled: true
    models:
      - id: qwen3-coder-30b
        alias: fast-coder
        tier: standard
        capabilities: [chat, assign]
        context_window: 131072
        max_output: 16384
        input_price_per_m: 0
        output_price_per_m: 0
`)
	cfg, err := formats.LoadProvidersYAML(validYAML)
	if err != nil {
		t.Fatalf("LoadProvidersYAML valid: %v", err)
	}
	if len(cfg.Providers) != 1 || cfg.Providers[0].Name != "local-llm" || len(cfg.Providers[0].Models) != 1 {
		t.Fatalf("unexpected decoded providers: %+v", cfg)
	}
	if cfg.Providers[0].Models[0].InputPricePerM == nil || *cfg.Providers[0].Models[0].InputPricePerM != 0 {
		t.Fatalf("expected explicit 0 price decoded, got %+v", cfg.Providers[0].Models[0].InputPricePerM)
	}

	rawSecretYAML := []byte(`version: 1
providers:
  - name: bad-prov
    secret_ref: plaintext-raw-token-not-allowed
`)
	if _, err := formats.LoadProvidersYAML(rawSecretYAML); err == nil {
		t.Fatal("expected raw non-ref secret_ref to fail schema validation")
	}

	badCapYAML := []byte(`version: 1
providers:
  - name: bad-cap
    capabilities: [telepathy]
`)
	if _, err := formats.LoadProvidersYAML(badCapYAML); err == nil {
		t.Fatal("expected unknown capability to fail schema validation")
	}
}

func TestADR0004NonVivifyingTOMLKeysAndHookFiltering(t *testing.T) {
	// 1. Delete-only PatchJSON / PatchJSONC / PatchYAML must NEVER vivify missing parents (including null root).
	jsonSrc := []byte("{\"keep\": true}\n")
	if out, err := formats.PatchJSON(jsonSrc, []string{"missing", "nested"}, nil, []string{"nope"}); err != nil {
		t.Fatalf("PatchJSON delete-only: %v", err)
	} else if strings.Contains(string(out), "missing") {
		t.Fatalf("PatchJSON vivified missing parent:\n%s", string(out))
	}

	jsoncSrc := []byte("// user comment\n{\n  \"keep\": true\n}\n")
	if out, err := formats.PatchJSONC(jsoncSrc, []string{"missing"}, nil, []string{"nope"}); err != nil {
		t.Fatalf("PatchJSONC delete-only: %v", err)
	} else if strings.Contains(string(out), "missing") || !strings.Contains(string(out), "// user comment") {
		t.Fatalf("PatchJSONC vivified parent or lost comment:\n%s", string(out))
	}

	for _, yamlSrc := range []string{"", "null\n", "keep: true\n"} {
		out, err := formats.PatchYAML([]byte(yamlSrc), []string{"missing"}, nil, []string{"nope"})
		if err != nil {
			t.Fatalf("PatchYAML(%q) delete-only: %v", yamlSrc, err)
		}
		if strings.Contains(string(out), "missing") {
			t.Fatalf("PatchYAML(%q) vivified missing parent:\n%s", yamlSrc, string(out))
		}
		outRoot, err := formats.PatchYAML([]byte(yamlSrc), nil, nil, []string{"nope"})
		if err != nil {
			t.Fatalf("PatchYAML(%q) root delete-only: %v", yamlSrc, err)
		}
		if yamlSrc == "null\n" && strings.TrimSpace(string(outRoot)) == "{}" {
			t.Fatalf("PatchYAML(null) vivified root mapping:\n%s", string(outRoot))
		}
	}

	// 2. TOMLMCPTableKey and TOMLMCPServerName handle bare, dotted, single-quoted, and spaced names.
	cases := []struct {
		in       string
		wantKey  string
		wantName string
	}{
		{"opskit", "mcp_servers.opskit", "opskit"},
		{"mcp_servers.opskit", "mcp_servers.opskit", "opskit"},
		{"foo.bar", `mcp_servers."foo.bar"`, "foo.bar"},
		{`mcp_servers."foo.bar"`, `mcp_servers."foo.bar"`, "foo.bar"},
		{`mcp_servers.'foo.bar'`, `mcp_servers."foo.bar"`, "foo.bar"},
		{"foo bar", `mcp_servers."foo bar"`, "foo bar"},
	}
	for _, tc := range cases {
		gotKey := formats.TOMLMCPTableKey("mcp_servers", tc.in)
		if gotKey != tc.wantKey {
			t.Fatalf("TOMLMCPTableKey(%q) = %q, want %q", tc.in, gotKey, tc.wantKey)
		}
		gotName := formats.TOMLMCPServerName("mcp_servers", gotKey)
		if gotName != tc.wantName {
			t.Fatalf("TOMLMCPServerName(%q) = %q, want %q", gotKey, gotName, tc.wantName)
		}
	}

	// 3. PatchHookEventsJSON must NOT delete non-Antigravity `"enabled": true` keys!
	genericHooks := []byte(`{
  "hooks": {
    "enabled": true,
    "PreToolUse": [{"matcher": "*", "hooks": [{"command": "opskit hook claude PreToolUse"}]}]
  }
}`)
	isOpskit := func(entry any) bool {
		b, _ := json.Marshal(entry)
		return strings.Contains(string(b), "opskit hook ")
	}
	afterGeneric, err := formats.PatchHookEventsJSON(genericHooks, []string{"hooks"}, nil, []string{"PreToolUse"}, isOpskit)
	if err != nil {
		t.Fatalf("PatchHookEventsJSON: %v", err)
	}
	if !strings.Contains(string(afterGeneric), `"enabled": true`) {
		t.Fatalf("PatchHookEventsJSON unexpectedly stripped non-Antigravity enabled flag:\n%s", string(afterGeneric))
	}

	// 4. PatchAntigravityHooksJSON prunes empty group (even with `"enabled": true`) while preserving sibling groups.
	agSrc := []byte(`{
  "legacy": {
    "enabled": true,
    "PreToolUse": [{"matcher": "*", "hooks": [{"command": "bash missing.sh"}]}]
  },
  "healthy": {
    "enabled": true,
    "PreToolUse": [{"matcher": "*", "hooks": [{"command": "echo ok"}]}]
  }
}`)
	afterAG, err := formats.PatchAntigravityHooksJSON(agSrc, "legacy", []string{"PreToolUse"}, func(ev string, entry any) (any, bool) {
		return nil, false
	})
	if err != nil {
		t.Fatalf("PatchAntigravityHooksJSON: %v", err)
	}
	if strings.Contains(string(afterAG), `"legacy"`) || !strings.Contains(string(afterAG), `"healthy"`) {
		t.Fatalf("PatchAntigravityHooksJSON did not prune legacy or harmed healthy:\n%s", string(afterAG))
	}

	// 5. Shared matcher block containing both foreign and opskit hooks inside nested `hooks` arrays.
	sharedMatcher := []byte(`{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {"type": "command", "command": "./custom.sh"},
          {"type": "command", "command": "opskit hook claude PreToolUse --old"}
        ]
      }
    ]
  }
}`)
	extracted, ok, err := formats.ExtractOwnedHookEvents(sharedMatcher, []string{"hooks"}, []string{"PreToolUse"}, isOpskit)
	if err != nil || !ok {
		t.Fatalf("ExtractOwnedHookEvents shared matcher failed: ok=%v err=%v", ok, err)
	}
	if len(extracted["PreToolUse"]) != 1 {
		t.Fatalf("expected 1 extracted opskit hook, got %+v", extracted)
	}
	extRaw, _ := json.Marshal(extracted)
	if strings.Contains(string(extRaw), "./custom.sh") || !strings.Contains(string(extRaw), "opskit hook claude PreToolUse --old") {
		t.Fatalf("ExtractOwnedHookEvents leaked foreign or dropped opskit hook:\n%s", string(extRaw))
	}

	updatedShared, err := formats.PatchHookEventsJSON(
		sharedMatcher,
		[]string{"hooks"},
		map[string][]any{
			"PreToolUse": {
				map[string]any{
					"matcher": "Edit|Write",
					"hooks":   []any{map[string]any{"type": "command", "command": "opskit hook claude PreToolUse --new"}},
				},
			},
		},
		[]string{"PreToolUse"},
		isOpskit,
	)
	if err != nil {
		t.Fatalf("PatchHookEventsJSON update shared matcher: %v", err)
	}
	if !strings.Contains(string(updatedShared), "./custom.sh") || !strings.Contains(string(updatedShared), "--new") || strings.Contains(string(updatedShared), "--old") {
		t.Fatalf("PatchHookEventsJSON shared matcher update broken:\n%s", string(updatedShared))
	}

	removedShared, err := formats.PatchHookEventsJSON(updatedShared, []string{"hooks"}, nil, []string{"PreToolUse"}, isOpskit)
	if err != nil {
		t.Fatalf("PatchHookEventsJSON remove shared matcher: %v", err)
	}
	if !strings.Contains(string(removedShared), "./custom.sh") || strings.Contains(string(removedShared), "opskit hook") {
		t.Fatalf("PatchHookEventsJSON remove did not preserve foreign hook or drop opskit hook:\n%s", string(removedShared))
	}
}

func TestProfileDaemonUpdateCheck(t *testing.T) {
	for _, want := range []bool{false, true} {
		raw := "version: 1\ndaemon:\n  update_check: "
		if want {
			raw += "true\n"
		} else {
			raw += "false\n"
		}
		prof, err := formats.LoadProfileYAML([]byte(raw))
		if err != nil {
			t.Fatalf("LoadProfileYAML(update_check=%v) failed: %v", want, err)
		}
		if prof.Daemon == nil || prof.Daemon.UpdateCheck == nil || *prof.Daemon.UpdateCheck != want {
			t.Fatalf("expected Daemon.UpdateCheck=%v, got %+v", want, prof.Daemon)
		}
	}

	if _, err := formats.LoadProfileYAML([]byte("version: 1\ndaemon:\n  update_check: \"yes\"\n")); err == nil {
		t.Fatal("expected non-boolean daemon.update_check to fail schema validation")
	}
}

func TestFleetSchemaValidation(t *testing.T) {
	validYAML := []byte(`version: 1
name: example-fleet
description: Shared team overlay
seed:
  min_opskit_version: v0.1.0
  profile: team
  cockpit:
    api_url: https://api.example.com
    ingest_url: https://ingest.example.com
    stream_url: https://stream.example.com
    fleet_search_default: true
    read_token_ref: env.OPSKIT_COCKPIT_READ_TOKEN
    ingest_token_ref: bws:11111111-2222-3333-4444-555555555555
    admin_token_ref: keychain:opskit-admin
  daemon:
    enabled: true
    update_check: false
  required_secrets:
    - key: COCKPIT_READ_TOKEN
      hint: Read token for Cockpit queries
      ref_example: env.COCKPIT_READ_TOKEN
    - key: DEPLOY_KEY
      hint: Fleet deployment secret
live:
  packs:
    - team-base
    - security
  mcps:
    docs:
      command: opskit
      args: ["mcp"]
      env_refs:
        DOCS_API_KEY: env.DOCS_API_KEY
      enabled: true
`)
	cfg, err := formats.LoadFleetYAML(validYAML)
	if err != nil {
		t.Fatalf("LoadFleetYAML valid failed: %v", err)
	}
	if cfg.Version != 1 || cfg.Name != "example-fleet" || cfg.Seed == nil || cfg.Live == nil {
		t.Fatalf("unexpected FleetConfig decoded: %+v", cfg)
	}
	if cfg.Seed.Profile != "team" || cfg.Seed.MinOpskitVersion != "v0.1.0" {
		t.Fatalf("unexpected FleetSeedConfig: %+v", cfg.Seed)
	}
	if cfg.Seed.Cockpit == nil || cfg.Seed.Cockpit.StreamURL != "https://stream.example.com" || cfg.Seed.Cockpit.FleetSearchDefault == nil || !*cfg.Seed.Cockpit.FleetSearchDefault {
		t.Fatalf("unexpected FleetSeedConfig.Cockpit: %+v", cfg.Seed.Cockpit)
	}
	if cfg.Seed.Daemon == nil || cfg.Seed.Daemon.Enabled == nil || !*cfg.Seed.Daemon.Enabled || cfg.Seed.Daemon.UpdateCheck == nil || *cfg.Seed.Daemon.UpdateCheck {
		t.Fatalf("unexpected FleetSeedConfig.Daemon: %+v", cfg.Seed.Daemon)
	}
	if len(cfg.Seed.RequiredSecrets) != 2 || cfg.Seed.RequiredSecrets[0].Key != "COCKPIT_READ_TOKEN" {
		t.Fatalf("unexpected RequiredSecrets: %+v", cfg.Seed.RequiredSecrets)
	}
	if len(cfg.Live.Packs) != 2 || cfg.Live.MCPs["docs"].Command != "opskit" {
		t.Fatalf("unexpected FleetLiveConfig: %+v", cfg.Live)
	}

	if err := formats.ValidateFleetJSON([]byte(`{"version":1,"name":"example-fleet"}`)); err != nil {
		t.Fatalf("ValidateFleetJSON valid failed: %v", err)
	}
	if err := formats.ValidateFleetJSON([]byte(`{"version":2}`)); err == nil {
		t.Fatal("expected ValidateFleetJSON version=2 to fail")
	}

	fakeSecret := "ghp_" + "plaintexttoken1234567890"
	invalidCases := []struct {
		name string
		yaml string
	}{
		{"missing_version", "name: example-fleet\n"},
		{"bad_name", "version: 1\nname: Bad_Fleet\n"},
		{"unknown_top_field", "version: 1\nextra_field: nope\n"},
		{"unknown_seed_field", "version: 1\nseed:\n  extra_field: nope\n"},
		{"unknown_cockpit_field", "version: 1\nseed:\n  cockpit:\n    machine_id: local-host\n"},
		{"unknown_daemon_field", "version: 1\nseed:\n  daemon:\n    poll_seconds: 5\n"},
		{"bad_profile_enum", "version: 1\nseed:\n  profile: enterprise\n"},
		{"plaintext_read_token", "version: 1\nseed:\n  cockpit:\n    read_token_ref: " + fakeSecret + "\n"},
		{"plaintext_ingest_token", "version: 1\nseed:\n  cockpit:\n    ingest_token_ref: " + fakeSecret + "\n"},
		{"plaintext_admin_token", "version: 1\nseed:\n  cockpit:\n    admin_token_ref: " + fakeSecret + "\n"},
		{"required_secret_missing_hint", "version: 1\nseed:\n  required_secrets:\n    - key: MY_KEY\n"},
		{"required_secret_bad_key", "version: 1\nseed:\n  required_secrets:\n    - key: lowercase_key\n      hint: bad\n"},
		{"plaintext_mcp_env", "version: 1\nlive:\n  mcps:\n    bad:\n      command: node\n      env:\n        API_KEY: " + fakeSecret + "\n"},
		{"plaintext_mcp_env_ref", "version: 1\nlive:\n  mcps:\n    bad:\n      command: node\n      env_refs:\n        API_KEY: " + fakeSecret + "\n"},
		{"bad_live_pack", "version: 1\nlive:\n  packs: [Bad_Pack]\n"},
		{"unknown_live_field", "version: 1\nlive:\n  rules: [foo]\n"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			var validationErr *jsonschema.ValidationError
			_, err := formats.LoadFleetYAML([]byte(tc.yaml))
			if err == nil || !errors.As(err, &validationErr) {
				t.Fatalf("expected *jsonschema.ValidationError for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestOpskitADR0005FieldsAndLifecycleHooks(t *testing.T) {
	validYAML := []byte(`version: 1
profile: team
projection: local
track_local_authored: true
include_instructions:
  - CLAUDE.md
  - .github/copilot-instructions.md
lifecycle_hooks:
  session_start:
    - name: check-env
      argv: ["opskit", "doctor", "--quiet"]
      timeout_seconds: 5
      on_failure: warn
  pre_tool_use:
    - name: guard-write
      matcher: "Write|Edit"
      argv: ["./scripts/guard.sh"]
      timeout_seconds: 10
      on_failure: block
  post_tool_use:
    - name: format-go
      matcher: "Write"
      argv: ["gofmt", "-w"]
      timeout_seconds: 1
      on_failure: warn
  stop:
    - name: summarize
      argv: ["echo", "done"]
`)
	cfg, err := formats.LoadOpskitYAML(validYAML)
	if err != nil {
		t.Fatalf("LoadOpskitYAML ADR-0005 fields failed: %v", err)
	}
	if cfg.Projection != "local" || !cfg.TrackLocalAuthored || len(cfg.IncludeInstructions) != 2 {
		t.Fatalf("unexpected projection/include fields: %+v", cfg)
	}
	if cfg.LifecycleHooks == nil || len(cfg.LifecycleHooks.PreToolUse) != 1 || cfg.LifecycleHooks.PreToolUse[0].Matcher != "Write|Edit" {
		t.Fatalf("unexpected LifecycleHooks: %+v", cfg.LifecycleHooks)
	}
	if cfg.LifecycleHooks.PreToolUse[0].TimeoutSeconds != 10 || cfg.LifecycleHooks.PreToolUse[0].OnFailure != "block" {
		t.Fatalf("unexpected PreToolUse spec: %+v", cfg.LifecycleHooks.PreToolUse[0])
	}

	// committed projection is also valid
	if _, err := formats.LoadOpskitYAML([]byte("version: 1\nprofile: solo\nprojection: committed\n")); err != nil {
		t.Fatalf("LoadOpskitYAML projection=committed failed: %v", err)
	}

	invalidCases := []struct {
		name string
		yaml string
	}{
		{"invalid_projection", "version: 1\nprofile: solo\nprojection: shared\n"},
		{"non_bool_track_local_authored", "version: 1\nprofile: solo\ntrack_local_authored: \"yes\"\n"},
		{"empty_include_instruction", "version: 1\nprofile: solo\ninclude_instructions: [\"\"]\n"},
		{"pre_tool_use_missing_matcher", "version: 1\nprofile: solo\nlifecycle_hooks:\n  pre_tool_use:\n    - name: guard\n      argv: [\"check\"]\n"},
		{"pre_tool_use_empty_matcher", "version: 1\nprofile: solo\nlifecycle_hooks:\n  pre_tool_use:\n    - name: guard\n      matcher: \"\"\n      argv: [\"check\"]\n"},
		{"timeout_gt_10", "version: 1\nprofile: solo\nlifecycle_hooks:\n  session_start:\n    - name: slow\n      argv: [\"check\"]\n      timeout_seconds: 11\n"},
		{"timeout_lt_1", "version: 1\nprofile: solo\nlifecycle_hooks:\n  stop:\n    - name: zero\n      argv: [\"check\"]\n      timeout_seconds: 0\n"},
		{"invalid_on_failure", "version: 1\nprofile: solo\nlifecycle_hooks:\n  stop:\n    - name: bad\n      argv: [\"check\"]\n      on_failure: ignore\n"},
		{"empty_argv", "version: 1\nprofile: solo\nlifecycle_hooks:\n  stop:\n    - name: empty\n      argv: []\n"},
		{"empty_argv_item", "version: 1\nprofile: solo\nlifecycle_hooks:\n  stop:\n    - name: empty-arg\n      argv: [\"\"]\n"},
		{"unknown_lifecycle_event", "version: 1\nprofile: solo\nlifecycle_hooks:\n  pre_compact: []\n"},
		{"unknown_hook_field", "version: 1\nprofile: solo\nlifecycle_hooks:\n  stop:\n    - name: bad\n      argv: [\"check\"]\n      shell: bash\n"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			var validationErr *jsonschema.ValidationError
			_, err := formats.LoadOpskitYAML([]byte(tc.yaml))
			if err == nil || !errors.As(err, &validationErr) {
				t.Fatalf("expected *jsonschema.ValidationError for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestRepoOverrideSchemaValidation(t *testing.T) {
	validYAML := []byte(`version: 1
projection: local
track_local_authored: false
packs:
  - go-service
preserve_paths:
  - .claude/custom.md
include_instructions:
  - AGENTS.md
mcps:
  repo-tool:
    command: tool-bin
    args: ["--serve"]
    env_refs:
      TOOL_TOKEN: env.TOOL_TOKEN
lifecycle_hooks:
  session_start:
    - name: init
      argv: ["make", "check"]
      timeout_seconds: 10
      on_failure: warn
  pre_tool_use:
    - name: gate
      matcher: "Bash"
      argv: ["policy-check"]
      timeout_seconds: 3
      on_failure: block
`)
	cfg, err := formats.LoadRepoOverrideYAML(validYAML)
	if err != nil {
		t.Fatalf("LoadRepoOverrideYAML valid failed: %v", err)
	}
	if cfg.Version != 1 || cfg.Projection != "local" {
		t.Fatalf("unexpected RepoOverrideConfig: %+v", cfg)
	}
	if cfg.TrackLocalAuthored == nil || *cfg.TrackLocalAuthored {
		t.Fatalf("expected TrackLocalAuthored=false pointer, got %+v", cfg.TrackLocalAuthored)
	}
	if len(cfg.Packs) != 1 || len(cfg.PreservePaths) != 1 || len(cfg.IncludeInstructions) != 1 {
		t.Fatalf("unexpected RepoOverrideConfig slices: %+v", cfg)
	}
	if cfg.MCPs["repo-tool"].Command != "tool-bin" || cfg.LifecycleHooks == nil || len(cfg.LifecycleHooks.PreToolUse) != 1 {
		t.Fatalf("unexpected RepoOverrideConfig MCPs/hooks: %+v", cfg)
	}

	if err := formats.ValidateRepoOverrideJSON([]byte(`{"version":1,"projection":"committed"}`)); err != nil {
		t.Fatalf("ValidateRepoOverrideJSON valid failed: %v", err)
	}
	if err := formats.ValidateRepoOverrideJSON([]byte(`{"version":1,"projection":"bad"}`)); err == nil {
		t.Fatal("expected ValidateRepoOverrideJSON invalid projection to fail")
	}

	fakeSecret := "ghp_" + "plaintexttoken1234567890"
	invalidCases := []struct {
		name string
		yaml string
	}{
		{"missing_version", "projection: local\n"},
		{"unknown_field", "version: 1\nprofile: team\n"},
		{"invalid_projection", "version: 1\nprojection: invalid\n"},
		{"pre_tool_use_missing_matcher", "version: 1\nlifecycle_hooks:\n  pre_tool_use:\n    - name: gate\n      argv: [\"check\"]\n"},
		{"timeout_gt_10", "version: 1\nlifecycle_hooks:\n  stop:\n    - name: slow\n      argv: [\"check\"]\n      timeout_seconds: 12\n"},
		{"plaintext_mcp_env", "version: 1\nmcps:\n  bad:\n    command: node\n    env:\n      TOKEN: " + fakeSecret + "\n"},
		{"plaintext_mcp_env_ref", "version: 1\nmcps:\n  bad:\n    command: node\n    env_refs:\n      TOKEN: " + fakeSecret + "\n"},
		{"bad_pack_name", "version: 1\npacks: [Invalid_Pack]\n"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			var validationErr *jsonschema.ValidationError
			_, err := formats.LoadRepoOverrideYAML([]byte(tc.yaml))
			if err == nil || !errors.As(err, &validationErr) {
				t.Fatalf("expected *jsonschema.ValidationError for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestSchemaDefsParity(t *testing.T) {
	loadDefs := func(name string, raw []byte) map[string]any {
		t.Helper()
		var doc struct {
			Defs map[string]any `json:"$defs"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		if len(doc.Defs) == 0 {
			t.Fatalf("%s has empty $defs", name)
		}
		return doc.Defs
	}

	opskitDefs := loadDefs("opskit.schema.json", schema.OpskitBytes)
	repoOverrideDefs := loadDefs("repo-override.schema.json", schema.RepoOverrideBytes)
	fleetDefs := loadDefs("fleet.schema.json", schema.FleetBytes)
	profileDefs := loadDefs("profile.schema.json", schema.ProfileBytes)

	baseMCP, ok := opskitDefs["mcpServer"]
	if !ok {
		t.Fatal("opskit.schema.json missing $defs.mcpServer")
	}
	for name, defs := range map[string]map[string]any{
		"repo-override.schema.json": repoOverrideDefs,
		"fleet.schema.json":         fleetDefs,
		"profile.schema.json":       profileDefs,
	} {
		got, exists := defs["mcpServer"]
		if !exists {
			t.Fatalf("%s missing $defs.mcpServer", name)
		}
		if !reflect.DeepEqual(baseMCP, got) {
			t.Fatalf("%s $defs.mcpServer drifted from opskit.schema.json", name)
		}
	}

	for _, defKey := range []string{"lifecycleHooks", "lifecycleHook", "preToolUseLifecycleHook"} {
		want, ok := opskitDefs[defKey]
		if !ok {
			t.Fatalf("opskit.schema.json missing $defs.%s", defKey)
		}
		got, exists := repoOverrideDefs[defKey]
		if !exists {
			t.Fatalf("repo-override.schema.json missing $defs.%s", defKey)
		}
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("repo-override.schema.json $defs.%s drifted from opskit.schema.json", defKey)
		}
	}
}

func TestPolicyPrePushCommandsSchemaValidation(t *testing.T) {
	validYAML := []byte(`version: 1
profile: standard
policy:
  git_gate: true
  pre_commit_commands:
    - name: fmt-check
      argv: ["gofmt", "-l", "."]
      timeout_seconds: 30
  pre_push_commands:
    - name: unit-tests
      argv: ["go", "test", "./..."]
      timeout_seconds: 600
`)
	cfg, err := formats.LoadOpskitYAML(validYAML)
	if err != nil {
		t.Fatalf("LoadOpskitYAML with pre_push_commands failed: %v", err)
	}
	if cfg.Policy == nil || len(cfg.Policy.PrePushCommands) != 1 {
		t.Fatalf("expected 1 pre_push_command, got %+v", cfg.Policy)
	}
	cmd := cfg.Policy.PrePushCommands[0]
	if cmd.Name != "unit-tests" || len(cmd.Argv) != 3 || cmd.TimeoutSeconds != 600 {
		t.Fatalf("unexpected decoded pre_push_command: %+v", cmd)
	}

	invalidCases := []struct {
		name string
		yaml string
	}{
		{"missing_name", "version: 1\nprofile: solo\npolicy:\n  pre_push_commands:\n    - argv: [\"go\", \"test\"]\n"},
		{"empty_name", "version: 1\nprofile: solo\npolicy:\n  pre_push_commands:\n    - name: \"\"\n      argv: [\"go\", \"test\"]\n"},
		{"missing_argv", "version: 1\nprofile: solo\npolicy:\n  pre_push_commands:\n    - name: test\n"},
		{"empty_argv", "version: 1\nprofile: solo\npolicy:\n  pre_push_commands:\n    - name: test\n      argv: []\n"},
		{"empty_argv_item", "version: 1\nprofile: solo\npolicy:\n  pre_push_commands:\n    - name: test\n      argv: [\"\"]\n"},
		{"timeout_lt_1", "version: 1\nprofile: solo\npolicy:\n  pre_push_commands:\n    - name: test\n      argv: [\"go\", \"test\"]\n      timeout_seconds: 0\n"},
		{"timeout_gt_600", "version: 1\nprofile: solo\npolicy:\n  pre_push_commands:\n    - name: test\n      argv: [\"go\", \"test\"]\n      timeout_seconds: 601\n"},
		{"unknown_field", "version: 1\nprofile: solo\npolicy:\n  pre_push_commands:\n    - name: test\n      argv: [\"go\", \"test\"]\n      shell: bash\n"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			var validationErr *jsonschema.ValidationError
			_, err := formats.LoadOpskitYAML([]byte(tc.yaml))
			if err == nil || !errors.As(err, &validationErr) {
				t.Fatalf("expected *jsonschema.ValidationError for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestLoadOpskitYAMLDenylistIgnoreValidation(t *testing.T) {
	validYAML := []byte(`version: 1
profile: standard
public_repo: false
policy:
  denylist_ignore:
    - ".claude/skills/offensive/references/**"
    - "scripts/fixture.test.js"
    - "docs/legacy/*.md"
`)
	cfg, err := formats.LoadOpskitYAML(validYAML)
	if err != nil {
		t.Fatalf("LoadOpskitYAML valid denylist_ignore failed: %v", err)
	}
	if cfg.Policy == nil || len(cfg.Policy.DenylistIgnore) != 3 {
		t.Fatalf("unexpected decoded denylist_ignore: %+v", cfg.Policy)
	}

	invalidCases := []struct {
		name string
		yaml string
	}{
		{"public_repo_forbidden", "version: 1\nprofile: standard\npublic_repo: true\npolicy:\n  denylist_ignore: [\"docs/**\"]\n"},
		{"catchall_star", "version: 1\nprofile: standard\npolicy:\n  denylist_ignore: [\"*\"]\n"},
		{"catchall_doublestar", "version: 1\nprofile: standard\npolicy:\n  denylist_ignore: [\"**\"]\n"},
		{"catchall_glob", "version: 1\nprofile: standard\npolicy:\n  denylist_ignore: [\"**/*\"]\n"},
		{"dot_root", "version: 1\nprofile: standard\npolicy:\n  denylist_ignore: [\".\"]\n"},
		{"dotdot_escape", "version: 1\nprofile: standard\npolicy:\n  denylist_ignore: [\"../outside/**\"]\n"},
		{"abs_path", "version: 1\nprofile: standard\npolicy:\n  denylist_ignore: [\"/etc/passwd\"]\n"},
		{"backslash", "version: 1\nprofile: standard\npolicy:\n  denylist_ignore: [\"docs\\\\legacy\"]\n"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			if _, err := formats.LoadOpskitYAML([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected LoadOpskitYAML error for %s", tc.name)
			}
		})
	}
}
