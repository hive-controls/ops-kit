package overlay

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAdoptRulesStructuralBoundaries(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "adopt-rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}

	validYAML := `version: 1
name: legacy-cleanup
paths:
  - path: "~/.claude/skills/old-skill"
    scope: machine
    reason: "superseded by core skill"
    default_action: quarantine
  - path: ".claude/rules/old.md"
    scope: repo
    reason: "superseded by python pack"
    replacement_pack: python
    default_action: quarantine
claude_plugins:
  - id: "legacy-core@legacy-mkt"
    marketplace: "legacy-mkt"
    reason: "replaced by opskit"
mcp_servers:
  - name: "legacy-memory"
    reason: "replaced by opskit mcp"
hook_substrings:
  - substring: "scripts/legacy-hook.sh"
    scope: all
    reason: "retired shell hook"
gitignore_lines:
  - line: ".claude/observations"
    reason: "legacy runtime artifact"
`
	if err := os.WriteFile(filepath.Join(rulesDir, "cleanup.yaml"), []byte(validYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadAdoptRules([]Overlay{{Name: "team-ov", Root: dir, TrustedAdoptRules: false}})
	if err != nil {
		t.Fatalf("LoadAdoptRules valid failed: %v", err)
	}
	if len(loaded) != 1 || loaded[0].OverlayName != "team-ov" || loaded[0].Trusted {
		t.Fatalf("unexpected loaded result: %+v", loaded)
	}

	// Negative controls: forbidden targets must fail closed.
	badCases := []struct {
		name    string
		yaml    string
		trusted bool
		wantErr string
	}{
		{
			name:    "ssh_dir",
			yaml:    "version: 1\npaths:\n  - path: \"~/.ssh/id_rsa\"\n    scope: machine\n    reason: bad\n",
			wantErr: "outside allowed harness namespaces",
		},
		{
			name:    "claude_settings_json",
			yaml:    "version: 1\npaths:\n  - path: \"~/.claude/settings.json\"\n    scope: machine\n    reason: bad\n",
			wantErr: "protected config/state/secret",
		},
		{
			name:    "untrusted_repo_root_file",
			yaml:    "version: 1\npaths:\n  - path: \"legacy.json\"\n    scope: repo\n    reason: old\n",
			trusted: false,
			wantErr: "trusted_adopt_rules",
		},
		{
			name:    "trusted_protected_go_mod",
			yaml:    "version: 1\npaths:\n  - path: \"go.mod\"\n    scope: repo\n    reason: bad\n",
			trusted: true,
			wantErr: "protected repository/code file",
		},
		{
			name:    "mcp_opskit_forbidden",
			yaml:    "version: 1\nmcp_servers:\n  - name: \"opskit\"\n    reason: bad\n",
			wantErr: "cannot target opskit",
		},
		{
			name:    "hook_substr_opskit_forbidden",
			yaml:    "version: 1\nhook_substrings:\n  - substring: \"opskit hook\"\n    reason: bad\n",
			wantErr: "cannot match opskit",
		},
		{
			name:    "gitignore_env_forbidden",
			yaml:    "version: 1\ngitignore_lines:\n  - line: \".env\"\n    reason: bad\n",
			wantErr: "secret-protecting",
		},
		{
			name:    "machine_glob_json_bypass",
			yaml:    "version: 1\npaths:\n  - path: \"~/.claude/*.json\"\n    scope: machine\n    reason: bad\n",
			wantErr: "wildcard",
		},
		{
			name:    "machine_glob_prefix_bypass",
			yaml:    "version: 1\npaths:\n  - path: \"~/.claude/pro*\"\n    scope: machine\n    reason: bad\n",
			wantErr: "wildcard",
		},
		{
			name:    "repo_whole_claude_dir",
			yaml:    "version: 1\npaths:\n  - path: \".claude\"\n    scope: repo\n    reason: bad\n",
			wantErr: "cannot target",
		},
		{
			name:    "repo_active_settings_json",
			yaml:    "version: 1\npaths:\n  - path: \".claude/settings.json\"\n    scope: repo\n    reason: bad\n",
			wantErr: "protected config/state/secret file",
		},
		{
			name:    "repo_githooks_dir",
			yaml:    "version: 1\npaths:\n  - path: \".githooks\"\n    scope: repo\n    reason: bad\n",
			wantErr: "cannot target",
		},
		{
			name:    "trusted_nested_source_file",
			yaml:    "version: 1\npaths:\n  - path: \"cmd/opskit/main.go\"\n    scope: repo\n    reason: bad\n",
			trusted: true,
			wantErr: "repo-root filename",
		},
		{
			name:    "gitignore_star_env",
			yaml:    "version: 1\ngitignore_lines:\n  - line: \"*.env\"\n    reason: bad\n",
			wantErr: "secret-protecting",
		},
		{
			name:    "gitignore_globstar_env",
			yaml:    "version: 1\ngitignore_lines:\n  - line: \"**/.env*\"\n    reason: bad\n",
			wantErr: "secret-protecting",
		},
		{
			name:    "gitignore_local_json",
			yaml:    "version: 1\ngitignore_lines:\n  - line: \"*.local.json\"\n    reason: bad\n",
			wantErr: "secret-protecting",
		},
		{
			name:    "gitignore_pem",
			yaml:    "version: 1\ngitignore_lines:\n  - line: \"*.pem\"\n    reason: bad\n",
			wantErr: "secret-protecting",
		},
		{
			name:    "trusted_opencode_json_protected",
			yaml:    "version: 1\npaths:\n  - path: \"opencode.json\"\n    scope: repo\n    reason: bad\n",
			trusted: true,
			wantErr: "protected repository/code file",
		},
		{
			name:    "nested_opencode_json_protected",
			yaml:    "version: 1\npaths:\n  - path: \"~/.config/opencode/opencode.json\"\n    scope: machine\n    reason: bad\n",
			wantErr: "protected config/state/secret file",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			rd := filepath.Join(d, "adopt-rules")
			if err := os.MkdirAll(rd, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(rd, "bad.yaml"), []byte(tc.yaml), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := LoadAdoptRules([]Overlay{{Name: "ov", Root: d, TrustedAdoptRules: tc.trusted}})
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	// Positive control: safe leaf globs under skills/rules MUST be accepted.
	okDir := t.TempDir()
	okRulesDir := filepath.Join(okDir, "adopt-rules")
	if err := os.MkdirAll(okRulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	okYAML := `version: 1
paths:
  - path: "~/.claude/skills/legacy-*"
    scope: machine
    reason: old skills
  - path: ".claude/rules/old-*.md"
    scope: repo
    reason: old rules
  - path: "~/.kimi/skills/old-*"
    scope: machine
    reason: old kimi machine skills
  - path: ".kimi/skills/old-*"
    scope: repo
    reason: old kimi repo skills
  - path: ".kimi-code/skills/old-*"
    scope: repo
    reason: old kimi-code repo skills
`
	if err := os.WriteFile(filepath.Join(okRulesDir, "ok.yaml"), []byte(okYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if loaded, err := LoadAdoptRules([]Overlay{{Name: "ov", Root: okDir}}); err != nil || len(loaded) != 1 || len(loaded[0].Manifest.Paths) != 5 {
		t.Fatalf("expected safe leaf globs to load cleanly, got loaded=%+v err=%v", loaded, err)
	}
}
