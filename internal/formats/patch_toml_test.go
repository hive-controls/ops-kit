package formats_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"github.com/hive-controls/ops-kit/internal/formats"
)

func TestCodexTOMLHooksExtractAndFilter100PlusBlocks(t *testing.T) {
	var b strings.Builder
	b.WriteString("# Global codex configuration\n")
	b.WriteString("model = \"gpt-5\"\n\n")
	b.WriteString("[features]\n")
	b.WriteString("codex_hooks = true\n\n")

	// Emit 110 two-level [[hooks.<Event>]] + [[hooks.<Event>.hooks]] blocks
	// plus a flat [[hooks.SessionStart]] block and an unrelated kept hook.
	for i := 0; i < 110; i++ {
		ev := "PreToolUse"
		if i%3 == 1 {
			ev = "PostToolUse"
		} else if i%3 == 2 {
			ev = "Stop"
		}
		fmt.Fprintf(&b, "# Legacy hook comment %d\n", i)
		fmt.Fprintf(&b, "[[hooks.%s]]\n", ev)
		if ev != "Stop" {
			fmt.Fprintf(&b, "matcher = \"Bash|Edit\"\n")
		}
		fmt.Fprintf(&b, "\n[[hooks.%s.hooks]]\n", ev)
		fmt.Fprintf(&b, "type = \"command\"\n")
		fmt.Fprintf(&b, "command = \"python3 /Users/example/.codex/hooks/legacy_%03d.py \\\"arg\\\"\"\n\n", i)
		if i == 50 {
			// Sibling healthy hook inside the same [[hooks.Stop]] matcher group must keep parent header!
			fmt.Fprintf(&b, "# Keep healthy sibling hook\n")
			fmt.Fprintf(&b, "[[hooks.%s.hooks]]\n", ev)
			fmt.Fprintf(&b, "type = \"command\"\n")
			fmt.Fprintf(&b, "command = \"healthy-sibling-tool\"\n\n")
		}
	}

	b.WriteString("[[hooks.SessionStart]]\n")
	b.WriteString("type = \"command\"\n")
	b.WriteString("command = \"flat-legacy-hook.sh\"\n\n")

	b.WriteString("# Roblox Studio MCP comment must survive\n")
	b.WriteString("[mcp_servers.robloxstudio]\n")
	b.WriteString("command = \"npx\"\n")
	b.WriteString("args = [\"-y\", \"@roblox/studio-mcp\"]\n")

	src := []byte(b.String())
	extracted, err := formats.ExtractTOMLArrayHooks(src, "codex_toml")
	if err != nil {
		t.Fatalf("ExtractTOMLArrayHooks: %v", err)
	}
	// 110 legacy nested + 1 healthy sibling + 1 flat SessionStart = 112
	if len(extracted) != 112 {
		t.Fatalf("extracted %d hooks, want 112", len(extracted))
	}
	if extracted[0].Command != `python3 /Users/example/.codex/hooks/legacy_000.py "arg"` {
		t.Fatalf("unexpected decoded command with escaped quotes: %q", extracted[0].Command)
	}
	if extracted[0].Matcher != "Bash|Edit" || extracted[0].Event != "PreToolUse" {
		t.Fatalf("unexpected first hook metadata: %+v", extracted[0])
	}

	filtered, err := formats.FilterTOMLArrayHooks(src, "codex_toml", func(group, event, command string) bool {
		return strings.Contains(command, "legacy_") || command == "flat-legacy-hook.sh"
	})
	if err != nil {
		t.Fatalf("FilterTOMLArrayHooks: %v", err)
	}

	out := string(filtered)
	if !strings.Contains(out, "# Global codex configuration") || !strings.Contains(out, "model = \"gpt-5\"") {
		t.Fatalf("root keys or header comment lost:\n%s", out)
	}
	if !strings.Contains(out, "[features]\ncodex_hooks = true") {
		t.Fatalf("[features] section lost or corrupted:\n%s", out)
	}
	if !strings.Contains(out, "# Roblox Studio MCP comment must survive\n[mcp_servers.robloxstudio]\ncommand = \"npx\"") {
		t.Fatalf("[mcp_servers.robloxstudio] or its comment lost:\n%s", out)
	}
	if !strings.Contains(out, "healthy-sibling-tool") || !strings.Contains(out, "# Keep healthy sibling hook") {
		t.Fatalf("healthy sibling hook was stripped:\n%s", out)
	}
	if strings.Contains(out, "legacy_") || strings.Contains(out, "flat-legacy-hook.sh") {
		t.Fatalf("stripped legacy hooks survived:\n%s", out)
	}

	// Verify parent [[hooks.Stop]] was kept ONLY for the healthy sibling (1 occurrence),
	// and all orphaned [[hooks.PreToolUse]] / [[hooks.PostToolUse]] parents were dropped.
	if strings.Contains(out, "[[hooks.PreToolUse]]") || strings.Contains(out, "[[hooks.PostToolUse]]") || strings.Contains(out, "[[hooks.SessionStart]]") {
		t.Fatalf("orphaned parent hook headers remained:\n%s", out)
	}
	if count := strings.Count(out, "[[hooks.Stop]]"); count != 1 {
		t.Fatalf("expected exactly 1 kept [[hooks.Stop]] parent header, got %d:\n%s", count, out)
	}

	var parsed map[string]any
	if err := toml.Unmarshal(filtered, &parsed); err != nil {
		t.Fatalf("filtered TOML failed to parse: %v\n%s", err, out)
	}
}

func TestKimiTOMLHooksExtractAndFilter(t *testing.T) {
	src := []byte(`# Kimi configuration
default_model = "kimi-k2"

[mcp_servers.custom]
command = "python3"

# Broken legacy hook
[[hooks]]
event = "PreToolUse"
matcher = "Bash"
command = "/Users/example/.kimi-code/hooks/missing.sh"

# Healthy user hook
[[hooks]]
event = "Stop"
matcher = ""
command = "notify-send \"done\""
`)

	extracted, err := formats.ExtractTOMLArrayHooks(src, "kimi_toml")
	if err != nil {
		t.Fatalf("ExtractTOMLArrayHooks(kimi_toml): %v", err)
	}
	if len(extracted) != 2 {
		t.Fatalf("extracted %d hooks, want 2: %+v", len(extracted), extracted)
	}
	if extracted[0].Event != "PreToolUse" || extracted[0].Matcher != "Bash" || extracted[0].Command != "/Users/example/.kimi-code/hooks/missing.sh" {
		t.Fatalf("unexpected first kimi hook: %+v", extracted[0])
	}
	if extracted[1].Event != "Stop" || extracted[1].Command != `notify-send "done"` {
		t.Fatalf("unexpected second kimi hook: %+v", extracted[1])
	}

	filtered, err := formats.FilterTOMLArrayHooks(src, "kimi_toml", func(group, event, command string) bool {
		return group == "" && event == "PreToolUse" && strings.Contains(command, "missing.sh")
	})
	if err != nil {
		t.Fatalf("FilterTOMLArrayHooks(kimi_toml): %v", err)
	}
	out := string(filtered)
	if strings.Contains(out, "missing.sh") {
		t.Fatalf("matched [[hooks]] section survived:\n%s", out)
	}
	if !strings.Contains(out, "# Kimi configuration") || !strings.Contains(out, "[mcp_servers.custom]") {
		t.Fatalf("non-hook tables or comments lost:\n%s", out)
	}
	if !strings.Contains(out, "# Healthy user hook") || !strings.Contains(out, `notify-send \"done\"`) {
		t.Fatalf("unmatched [[hooks]] section lost:\n%s", out)
	}
}

func TestTOMLHooksIgnoreNonStringFields(t *testing.T) {
	src := []byte(`
[[hooks]]
event = ["PreToolUse", "PostToolUse"]
matcher = { tool = "Bash" }
command = ["bash", "scripts/array-cmd.sh"]

[[hooks]]
event = "PreToolUse"
matcher = ["Bash", "Edit"]
command = "/Users/example/.kimi-code/hooks/missing.sh"
`)

	extracted, err := formats.ExtractTOMLArrayHooks(src, "kimi_toml")
	if err != nil {
		t.Fatalf("ExtractTOMLArrayHooks should ignore non-string hook fields: %v", err)
	}
	if len(extracted) != 1 || extracted[0].Command != "/Users/example/.kimi-code/hooks/missing.sh" || extracted[0].Matcher != "" {
		t.Fatalf("unexpected extracted hooks: %+v", extracted)
	}

	filtered, err := formats.FilterTOMLArrayHooks(src, "kimi_toml", func(_, _, cmd string) bool {
		return strings.Contains(cmd, "missing.sh")
	})
	if err != nil {
		t.Fatalf("FilterTOMLArrayHooks should ignore non-string hook fields: %v", err)
	}
	if strings.Contains(string(filtered), "missing.sh") {
		t.Fatalf("expected missing.sh hook stripped:\n%s", string(filtered))
	}
	if !strings.Contains(string(filtered), `command = ["bash", "scripts/array-cmd.sh"]`) {
		t.Fatalf("expected non-string hook section preserved:\n%s", string(filtered))
	}
}
