package syncer

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/harness/antigravity"
	"github.com/hive-controls/ops-kit/internal/harness/claude"
	"github.com/hive-controls/ops-kit/internal/harness/codex"
	"github.com/hive-controls/ops-kit/internal/harness/gemini"
	"github.com/hive-controls/ops-kit/internal/harness/grok"
	"github.com/hive-controls/ops-kit/internal/harness/hermes"
	"github.com/hive-controls/ops-kit/internal/harness/kimi"
	"github.com/hive-controls/ops-kit/internal/harness/opencode"
	"github.com/hive-controls/ops-kit/internal/harness/t3"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

// probeGuard is a guard for a public repository at a temporary root that git lists only
// .opskit.yaml for; no git runs.
func probeGuard(t *testing.T, b harness.IRBundle, adapters ...harness.HarnessAdapter) (*publicGuard, harness.Target) {
	t.Helper()
	tmp := t.TempDir()
	target := harness.Target{RepoRoot: filepath.Join(tmp, "repo"), HomeDir: filepath.Join(tmp, "home"), Paths: paths.Resolver{}, ScopeFilter: harness.ScopeRepo}
	byName := map[string]harness.HarnessAdapter{}
	for _, a := range adapters {
		byName[a.Name()] = a
	}
	b.Opskit.PublicRepo = true
	return newPublicGuard(context.Background(), b, target, byName, probeGit{}), target
}

// probeGit is a git whose index holds only .opskit.yaml and whose ignore rules match nothing.
type probeGit struct{}

func (probeGit) Index(context.Context, string) ([]repos.IndexEntry, error) {
	return []repos.IndexEntry{{Path: ".opskit.yaml"}}, nil
}

func (probeGit) CheckIgnore(_ context.Context, _ string, rels []string) (map[string]repos.IgnoreMatch, error) {
	out := map[string]repos.IgnoreMatch{}
	for _, r := range rels {
		out[r] = repos.IgnoreMatch{}
	}
	return out, nil
}

// TestPublicGuardEmptyOriginIsPrivate: a document no source stamped (Origin "") is private, so a
// new source added to the compiler without an origin is refused rather than published.
func TestPublicGuardEmptyOriginIsPrivate(t *testing.T) {
	g, _ := probeGuard(t, harness.IRBundle{Rules: []harness.RuleDoc{{Name: "new-source.md", Content: "Unstamped rule text.\n"}}})

	found := map[string]bool{}
	g.addDoc(found, "", "")
	if !found[originLabel("")] {
		t.Fatalf("an empty origin was treated as public: %v", found)
	}

	found = map[string]bool{}
	g.instructionSources(harness.PlannedChange{Mode: harness.ModeFile, NewContent: []byte("# Rules\n\nUnstamped rule text.\n")}, "AGENTS.md", found)
	if !found[originLabel("")] {
		t.Fatalf("a rule with an empty origin was treated as public: %v", found)
	}

	found = map[string]bool{}
	g.addDoc(found, harness.OriginKit, "")
	if len(found) != 0 {
		t.Fatalf("kit content was treated as private: %v", found)
	}
}

// TestPublicGuardRulesFileIsJudgedByStructure: a rules file is private when any rule of the bundle
// is, whatever its text shows (here none of the rule's text), and public when every rule ships in
// the binary. Claude's CLAUDE.md pointer is public by its exact content and by nothing else.
func TestPublicGuardRulesFileIsJudgedByStructure(t *testing.T) {
	private := harness.IRBundle{Rules: []harness.RuleDoc{
		{Name: "core.md", Content: "# Core\n", Origin: harness.OriginKit},
		{Name: "private-a.md", Content: "# Private\n", Origin: harness.OriginOverlay},
	}}
	kitOnly := harness.IRBundle{Rules: private.Rules[:1]}
	cases := []struct {
		name    string
		bundle  harness.IRBundle
		key     string
		content string
		want    bool
	}{
		{"private rule, text not shown", private, "AGENTS.md", "<!-- opskit:begin -->\n# Core\n<!-- opskit:end -->\n", true},
		{"private rule, override file", private, "CLAUDE.local.md", "unrelated\n", true},
		{"kit rules only", kitOnly, "AGENTS.md", "# Core\n", false},
		{"pointer", private, "CLAUDE.md", harness.ClaudeMDPointer, false},
		{"CLAUDE.md that is not the pointer", private, "CLAUDE.md", harness.ClaudeMDPointer + "# Private\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, target := probeGuard(t, tc.bundle)
			found := map[string]bool{}
			g.instructionSources(harness.PlannedChange{Path: filepath.Join(target.RepoRoot, tc.key), NewContent: []byte(tc.content)}, tc.key, found)
			if got := len(found) > 0; got != tc.want {
				t.Fatalf("private=%t, want %t (%v)", got, tc.want, found)
			}
		})
	}
}

// TestPublicGuardMCPBeforeHook pins that a file which is both an MCP and a hook surface
// (.gemini/settings.json) is judged as MCP: judged as a hook file it would pass any MCP.
func TestPublicGuardMCPBeforeHook(t *testing.T) {
	b := harness.IRBundle{
		RepoMCPs:       map[string]formats.MCPServerSpec{"pmcp": {Command: "private-bin"}},
		RepoMCPOrigins: map[string]string{"pmcp": harness.OriginOverlay},
	}
	a := gemini.New()
	g, target := probeGuard(t, b, a)
	surf := a.Surfaces(target)
	if !hasMCP(surf, harness.ScopeRepo, ".gemini/settings.json") || !hasHook(surf, harness.ScopeRepo, ".gemini/settings.json") {
		t.Fatal("setup: .gemini/settings.json is no longer both an MCP and a hook surface; pick another file")
	}
	src := g.privateSources(harness.PlannedChange{Adapter: a.Name(), Scope: harness.ScopeRepo, LockKey: ".gemini/settings.json"})
	if len(src) != 1 || src[0] != originLabel(harness.OriginOverlay) {
		t.Fatalf("an overlay MCP in .gemini/settings.json was not found: %v", src)
	}
}

func probeBundle(origin, projection string) harness.IRBundle {
	on := true
	return harness.IRBundle{
		Opskit:  formats.OpskitConfig{Version: 1, PublicRepo: true, Projection: projection},
		Profile: formats.ProfileConfig{Version: 1, Hooks: &formats.HooksConfig{Enabled: &on}},
		Rules:   []harness.RuleDoc{{Name: "zz-private.md", Content: "# P\n\nPRIVATE RULE TEXT\n", Origin: origin}},
		RepoSkills: []harness.SkillDoc{{Name: "pskill", Description: "d", Content: "---\nname: pskill\ndescription: d\n---\nPRIVATE SKILL\n",
			Assets: []harness.SkillAsset{{RelPath: "references/x.md", Content: []byte("PRIVATE ASSET\n")}}, Origin: origin}},
		RepoAgents:     []harness.AgentDoc{{Name: "pagent", Description: "d", Body: "PRIVATE AGENT\n", Raw: "---\nname: pagent\ndescription: d\n---\nPRIVATE AGENT\n", Origin: origin}},
		RepoMCPs:       map[string]formats.MCPServerSpec{"pmcp": {Command: "private-bin"}},
		RepoMCPOrigins: map[string]string{"pmcp": origin},
	}
}

// TestPublicGuardEveryAdapterEveryProjection runs every adapter's repo plan, for every projection,
// once with every document from the overlay and once with every document from the kit. With the
// overlay every repo change has a private source, except files that by design carry none (a hook
// config, the CLAUDE.md pointer); with the kit none has one.
func TestPublicGuardEveryAdapterEveryProjection(t *testing.T) {
	adapters := []harness.HarnessAdapter{antigravity.New(), claude.New(), codex.New(), gemini.New(), grok.New(), hermes.New(), kimi.New(), opencode.New(), t3.New()}
	for _, projection := range []string{"", "local", "committed"} {
		for _, a := range adapters {
			for _, origin := range []string{harness.OriginOverlay, harness.OriginKit} {
				b := probeBundle(origin, projection)
				g, target := probeGuard(t, b, a)
				changes, err := a.Plan(context.Background(), g.bundle, target)
				if err != nil {
					t.Fatalf("%s projection=%q: plan: %v", a.Name(), projection, err)
				}
				for _, ch := range changes {
					if ch.Scope != harness.ScopeRepo {
						continue
					}
					if ch.Adapter == "" {
						ch.Adapter = a.Name()
					}
					key := paths.NormalizeLockKey(ch.LockKey)
					src := g.privateSources(ch)
					carries := strings.Contains(string(ch.NewContent), "PRIVATE") || strings.Contains(string(ch.NewContent), "private-bin")
					bydesign := hasHook(g.surfacesForMust(t, a.Name()), harness.ScopeRepo, key) && !hasMCP(g.surfacesForMust(t, a.Name()), harness.ScopeRepo, key) || string(ch.NewContent) == harness.ClaudeMDPointer
					switch {
					case origin == harness.OriginKit && len(src) > 0:
						t.Errorf("%s projection=%q %s: kit content refused as %v", a.Name(), projection, key, src)
					case origin != harness.OriginKit && len(src) == 0 && (carries || !bydesign):
						t.Errorf("%s projection=%q %s: overlay content has no private source (carries private text: %t)", a.Name(), projection, key, carries)
					}
				}
			}
		}
	}
}

func (g *publicGuard) surfacesForMust(t *testing.T, adapter string) harness.HarnessSurfaces {
	t.Helper()
	s, ok := g.surfacesFor(adapter)
	if !ok {
		t.Fatalf("no surfaces for %s", adapter)
	}
	return s
}
