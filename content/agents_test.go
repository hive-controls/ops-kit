package content_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/hive-controls/ops-kit/content"
)

func TestParseAgentFrontmatterValidAndDefaults(t *testing.T) {
	t.Run("read_only_defaults_tools_and_mode", func(t *testing.T) {
		doc := "---\nname: design-auditor\ndescription: Read-only UI auditor.\nread_only: true\n---\n\n# Auditor\n\nCheck tokens.\n"
		ag, err := content.ParseAgentFrontmatter(doc)
		if err != nil {
			t.Fatalf("ParseAgentFrontmatter: %v", err)
		}
		if ag.Name != "design-auditor" || ag.Mode != "subagent" || !ag.ReadOnly || ag.ModelTier != "inherit" {
			t.Fatalf("unexpected parsed agent: %+v", ag)
		}
		if len(ag.Tools) != 2 || ag.Tools[0] != "read" || ag.Tools[1] != "search" {
			t.Fatalf("expected default read_only tools [read search], got %v", ag.Tools)
		}
		if ag.Body != "# Auditor\n\nCheck tokens.\n" {
			t.Fatalf("unexpected body: %q", ag.Body)
		}
	})

	t.Run("all_allowed_fields_and_eof", func(t *testing.T) {
		doc := "---\nname: full-helper\ndescription: Full helper.\nmode: all\nread_only: false\ntools:\n  - read\n  - search\n  - edit\n  - write\n  - shell\n  - web\nmodel_tier: xhigh\nmax_turns: 40\nskills:\n  - ui-verify\n---"
		ag, err := content.ParseAgentFrontmatter(doc)
		if err != nil {
			t.Fatalf("ParseAgentFrontmatter: %v", err)
		}
		if ag.Mode != "all" || ag.ModelTier != "xhigh" || ag.MaxTurns != 40 || len(ag.Tools) != 6 || len(ag.Skills) != 1 || ag.Skills[0] != "ui-verify" {
			t.Fatalf("unexpected parsed agent: %+v", ag)
		}
	})
}

func TestParseAgentFrontmatterNegativeControls(t *testing.T) {
	cases := []struct {
		name    string
		doc     string
		wantErr string
	}{
		{
			name:    "unknown_vendor_key_rejected",
			doc:     "---\nname: my-agent\ndescription: Desc.\nmodel: sonnet\n---\n# Body\n",
			wantErr: "not found",
		},
		{
			name:    "harness_overrides_rejected",
			doc:     "---\nname: my-agent\ndescription: Desc.\nharness_overrides:\n  claude:\n    model: opus\n---\n# Body\n",
			wantErr: "not found",
		},
		{
			name:    "read_only_with_edit_rejected",
			doc:     "---\nname: my-agent\ndescription: Desc.\nread_only: true\ntools:\n  - read\n  - edit\n---\n# Body\n",
			wantErr: "mutating tool",
		},
		{
			name:    "read_only_with_write_rejected",
			doc:     "---\nname: my-agent\ndescription: Desc.\nread_only: true\ntools:\n  - write\n---\n# Body\n",
			wantErr: "mutating tool",
		},
		{
			name:    "read_only_with_shell_rejected",
			doc:     "---\nname: my-agent\ndescription: Desc.\nread_only: true\ntools:\n  - shell\n---\n# Body\n",
			wantErr: "mutating tool",
		},
		{
			name:    "reserved_name_self",
			doc:     "---\nname: self\ndescription: Desc.\n---\n# Body\n",
			wantErr: "reserved",
		},
		{
			name:    "reserved_name_browser",
			doc:     "---\nname: browser\ndescription: Desc.\n---\n# Body\n",
			wantErr: "reserved",
		},
		{
			name:    "reserved_name_research",
			doc:     "---\nname: research\ndescription: Desc.\n---\n# Body\n",
			wantErr: "reserved",
		},
		{
			name:    "reserved_name_explorer",
			doc:     "---\nname: explorer\ndescription: Desc.\n---\n# Body\n",
			wantErr: "reserved",
		},
		{
			name:    "reserved_name_default",
			doc:     "---\nname: default\ndescription: Desc.\n---\n# Body\n",
			wantErr: "reserved",
		},
		{
			name:    "invalid_kebab_name",
			doc:     "---\nname: Bad_Agent\ndescription: Desc.\n---\n# Body\n",
			wantErr: "invalid agent name",
		},
		{
			name:    "invalid_mode",
			doc:     "---\nname: my-agent\ndescription: Desc.\nmode: background\n---\n# Body\n",
			wantErr: "invalid mode",
		},
		{
			name:    "invalid_model_tier",
			doc:     "---\nname: my-agent\ndescription: Desc.\nmodel_tier: ultra\n---\n# Body\n",
			wantErr: "invalid model_tier",
		},
		{
			name:    "invalid_max_turns_too_high",
			doc:     "---\nname: my-agent\ndescription: Desc.\nmax_turns: 201\n---\n# Body\n",
			wantErr: "invalid max_turns",
		},
		{
			name:    "invalid_tool_token",
			doc:     "---\nname: my-agent\ndescription: Desc.\ntools:\n  - Bash\n---\n# Body\n",
			wantErr: "invalid tool",
		},
		{
			name:    "invalid_skill_ref",
			doc:     "---\nname: my-agent\ndescription: Desc.\nskills:\n  - ../escape\n---\n# Body\n",
			wantErr: "invalid skill reference",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := content.ParseAgentFrontmatter(tc.doc)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestLoadAgentTreeFSAndOSHardening(t *testing.T) {
	goodDoc := []byte("---\nname: alpha-auditor\ndescription: Alpha auditor.\nread_only: true\n---\n# Alpha\n")

	// FS valid + dotkeep allowed.
	fsys := fstest.MapFS{
		"agents/alpha-auditor.md": {Data: goodDoc},
		"agents/.gitkeep":         {Data: nil},
	}
	loaded, err := content.LoadAgentTreeFS(fsys, "agents")
	if err != nil {
		t.Fatalf("LoadAgentTreeFS valid: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Name != "alpha-auditor" {
		t.Fatalf("unexpected FS agents: %+v", loaded)
	}

	// FS rejects stem mismatch.
	mismatchFS := fstest.MapFS{
		"agents/wrong-stem.md": {Data: goodDoc},
	}
	if _, err := content.LoadAgentTreeFS(mismatchFS, "agents"); err == nil || !strings.Contains(err.Error(), "must match filename stem") {
		t.Fatalf("expected stem mismatch error, got %v", err)
	}

	// FS rejects non-.md file.
	nonMDFS := fstest.MapFS{
		"agents/alpha-auditor.toml": {Data: []byte("name = \"alpha-auditor\"\n")},
	}
	if _, err := content.LoadAgentTreeFS(nonMDFS, "agents"); err == nil || !strings.Contains(err.Error(), "not a .md file") {
		t.Fatalf("expected non-.md rejection, got %v", err)
	}

	// FS rejects symlink.
	symFS := fstest.MapFS{
		"agents/alpha-auditor.md": {Data: goodDoc, Mode: fs.ModeSymlink | 0o777},
	}
	if _, err := content.LoadAgentTreeFS(symFS, "agents"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}

	// OS tests: valid pack dir, oversized file, symlink.
	root := t.TempDir()
	packDir := filepath.Join(root, "custom-pack")
	agentsDir := filepath.Join(packDir, "agents")
	if err := os.MkdirAll(agentsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentsDir, "alpha-auditor.md"), goodDoc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentsDir, ".gitkeep"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	pk, err := content.LoadPackDir("custom-pack", packDir)
	if err != nil {
		t.Fatalf("LoadPackDir with agents: %v", err)
	}
	if len(pk.Agents) != 1 || pk.Agents[0].Name != "alpha-auditor" || pk.Agents[0].Source != "pack:custom-pack" {
		t.Fatalf("unexpected pack agents: %+v", pk.Agents)
	}

	// Reject oversized agent file (> 5 MiB).
	bigRoot := t.TempDir()
	bigAgents := filepath.Join(bigRoot, "agents")
	if err := os.MkdirAll(bigAgents, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(bigAgents, "big.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(content.MaxSkillAssetBytes + 1); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := content.LoadAgentTreeOS(bigRoot, bigAgents); err == nil || !strings.Contains(err.Error(), "byte cap") {
		t.Fatalf("expected oversized agent rejection, got %v", err)
	}

	// Reject symlinked agent file on OS (best-effort on Windows without symlink privileges).
	symRoot := t.TempDir()
	symAgents := filepath.Join(symRoot, "agents")
	if err := os.MkdirAll(symAgents, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(symRoot, "outside.md")
	_ = os.WriteFile(outside, goodDoc, 0o644)
	if err := os.Symlink(outside, filepath.Join(symAgents, "alpha-auditor.md")); err == nil {
		if _, err := content.LoadAgentTreeOS(symRoot, symAgents); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected OS symlink agent rejection, got %v", err)
		}
	}
}
