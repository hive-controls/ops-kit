package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/content"
)

func TestLocalAddAgentLocalAndFleetAndValidation(t *testing.T) {
	root := t.TempDir()
	_, cfgDir, _ := isolateEnv(t, root)
	t.Setenv("PATH", "")
	repo := filepath.Join(root, "repo")
	ovDir := filepath.Join(root, "overlay")
	for _, d := range []string{repo, ovDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	profYAML := "version: 1\nharnesses:\n  claude: { enabled: true }\noverlays:\n  - name: test-ov\n    path: " + filepath.ToSlash(ovDir) + "\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Negative controls: reserved built-in name and invalid kebab ID rejected.
	var out, errBuf bytes.Buffer
	if code := runLocal([]string{"add", "agent", "browser", "--repo", repo, "--no-sync"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit for reserved agent name 'browser'")
	}
	errBuf.Reset()
	if code := runLocal([]string{"add", "agent", "Bad_Name", "--repo", repo, "--no-sync"}, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit for invalid agent name 'Bad_Name'")
	}

	// 2. Positive local agent scaffold + automatic repo sync.
	out.Reset()
	errBuf.Reset()
	if code := runLocal([]string{"add", "agent", "my-auditor", "--repo", repo, "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("local add agent failed (code=%d): stderr=%s", code, errBuf.String())
	}
	var rep localAddReport
	if err := unmarshalEnvelopeData(out.Bytes(), &rep); err != nil {
		t.Fatalf("parse local add JSON: %v\n%s", err, out.String())
	}
	if rep.Kind != "agent" || rep.Name != "my-auditor" || !rep.Synced {
		t.Fatalf("unexpected local add report: %+v", rep)
	}
	rawLocal, err := os.ReadFile(filepath.Join(repo, ".opskit", "local-agents", "my-auditor.md"))
	if err != nil {
		t.Fatalf("read scaffolded local agent: %v", err)
	}
	if _, err := content.ParseAgentFrontmatter(string(rawLocal)); err != nil {
		t.Fatalf("scaffolded local agent failed canonical parser: %v\n%s", err, string(rawLocal))
	}
	if _, err := os.Stat(filepath.Join(repo, ".claude", "agents", "my-auditor.md")); err != nil {
		t.Fatalf("expected synced .claude/agents/my-auditor.md: %v", err)
	}

	// 3. Fleet overlay agent scaffold.
	out.Reset()
	errBuf.Reset()
	if code := runLocal([]string{"add", "agent", "fleet-auditor", "--fleet", "--repo", repo, "--no-sync", "--json"}, &out, &errBuf); code != 0 {
		t.Fatalf("local add agent --fleet failed (code=%d): stderr=%s", code, errBuf.String())
	}
	var fleetRep localAddReport
	if err := unmarshalEnvelopeData(out.Bytes(), &fleetRep); err != nil {
		t.Fatalf("parse fleet report: %v", err)
	}
	if !fleetRep.Fleet || !strings.HasSuffix(filepath.ToSlash(fleetRep.Path), "/agents/fleet-auditor.md") {
		t.Fatalf("unexpected fleet agent report: %+v", fleetRep)
	}
	if _, err := os.Stat(fleetRep.Path); err != nil {
		t.Fatalf("expected fleet agent at %s: %v", fleetRep.Path, err)
	}
}

func TestDoctorReportsAgentsCapabilityAndOversizedAgentBudget(t *testing.T) {
	root := t.TempDir()
	home, cfgDir, _ := isolateEnv(t, root)
	t.Setenv("PATH", "")
	repo := filepath.Join(root, "repo")
	for _, d := range []string{
		filepath.Join(home, ".claude"),
		filepath.Join(repo, ".opskit", "local-agents"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	_ = os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte("version: 1\nharnesses:\n  claude: { enabled: true }\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, ".opskit.yaml"), []byte("version: 1\nprofile: standard\npacks:\n  - design-review\n"), 0o644)

	// Write an intentionally oversized (> 12 KiB) local agent to trigger budget.packs warning.
	hugeBody := strings.Repeat("Inspect every token carefully across all views and components. ", 250)
	hugeAgent := "---\nname: huge-auditor\ndescription: Oversized test agent.\nread_only: true\n---\n\n" + hugeBody + "\n"
	if err := os.WriteFile(filepath.Join(repo, ".opskit", "local-agents", "huge-auditor.md"), []byte(hugeAgent), 0o644); err != nil {
		t.Fatal(err)
	}

	var boardOut, errBuf bytes.Buffer
	_ = runDoctor([]string{"--repo", repo, "--board"}, &boardOut, &errBuf)
	boardStr := boardOut.String()
	if !strings.Contains(boardStr, "agents=true") {
		t.Fatalf("expected doctor --board harness.claude row to report agents=true:\n%s", boardStr)
	}
	if !strings.Contains(boardStr, "oversized agent prompts") || !strings.Contains(boardStr, "huge-auditor") {
		t.Fatalf("expected doctor --board budget.packs to warn on oversized agent prompt:\n%s", boardStr)
	}
}
