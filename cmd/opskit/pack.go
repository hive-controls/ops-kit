package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/budget"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

const packUsage = `usage:
  opskit pack list [--repo <dir>] [--json]
  opskit pack show <name> [--repo <dir>] [--json]`

type packListEntry struct {
	Name            string   `json:"name"`
	Source          string   `json:"source"`
	ShadowedSources []string `json:"shadowed_sources,omitempty"`
	Active          string   `json:"active"`
	Rules           int      `json:"rules"`
	Skills          int      `json:"skills"`
	Agents          int      `json:"agents"`
	EstTokens       int      `json:"est_tokens"`
	Bytes           int      `json:"bytes"`
}

type packListReport struct {
	RepoRoot string          `json:"repo_root,omitempty"`
	Packs    []packListEntry `json:"packs"`
}

type packRuleDetail struct {
	Name      string `json:"name"`
	ID        string `json:"id"`
	Bytes     int    `json:"bytes"`
	EstTokens int    `json:"est_tokens"`
}

type packSkillDetail struct {
	Name              string `json:"name"`
	Description       string `json:"description"`
	Assets            int    `json:"assets"`
	MetadataEstTokens int    `json:"metadata_est_tokens"`
}

type packAgentDetail struct {
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Mode              string   `json:"mode"`
	ReadOnly          bool     `json:"read_only"`
	Tools             []string `json:"tools,omitempty"`
	ModelTier         string   `json:"model_tier"`
	MaxTurns          int      `json:"max_turns,omitempty"`
	Skills            []string `json:"skills,omitempty"`
	BodyEstTokens     int      `json:"body_est_tokens"`
	MetadataEstTokens int      `json:"metadata_est_tokens"`
}

type packShowReport struct {
	Name            string            `json:"name"`
	Source          string            `json:"source"`
	Path            string            `json:"path"`
	ShadowedSources []string          `json:"shadowed_sources,omitempty"`
	Active          string            `json:"active"`
	EstTokens       int               `json:"est_tokens"`
	Bytes           int               `json:"bytes"`
	Rules           []packRuleDetail  `json:"rules"`
	Skills          []packSkillDetail `json:"skills"`
	Agents          []packAgentDetail `json:"agents"`
}

type packInspectContext struct {
	cfgDir       string
	repoRoot     string
	overlays     []overlay.Overlay
	machinePacks map[string]bool
	repoPacks    map[string]bool
}

func (c packInspectContext) activeScope(name string) string {
	m := c.machinePacks[name]
	r := c.repoPacks[name]
	switch {
	case m && r:
		return "both"
	case m:
		return "machine"
	case r:
		return "repo"
	default:
		return "-"
	}
}

func runPack(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, packUsage)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, packUsage)
		return 0
	case "list":
		return runPackList(args[1:], stdout, stderr)
	case "show":
		return runPackShow(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "opskit pack: unknown subcommand %q\n", args[0])
		fmt.Fprintln(stderr, packUsage)
		return 2
	}
}

func runPackList(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindPackList, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("pack list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root for repo-scoped active pack detection (defaults to detected repo root)")
	jsonFlag := fs.Bool("json", false, "output JSON")

	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if len(positional) != 0 {
		fmt.Fprintf(stderr, "opskit pack list: unexpected argument %q\n", positional[0])
		fmt.Fprintln(stderr, "usage: opskit pack list [--repo <dir>] [--json]")
		return 2
	}

	pctx, exitCode := loadPackInspectContext("pack list", *repoFlag, stderr)
	if exitCode != 0 {
		return exitCode
	}

	resolved, err := overlay.DiscoverPacks(pctx.overlays, pctx.cfgDir)
	if err != nil {
		fmt.Fprintf(stderr, "opskit pack list: %v\n", err)
		return 1
	}

	rep := packListReport{
		RepoRoot: pctx.repoRoot,
		Packs:    make([]packListEntry, 0, len(resolved)),
	}
	for _, r := range resolved {
		pk, err := r.Load()
		if err != nil {
			fmt.Fprintf(stderr, "opskit pack list: load pack %q (%s): %v\n", r.Name, r.Source, err)
			return 1
		}
		footprint := measurePackFootprint(pk)
		rep.Packs = append(rep.Packs, packListEntry{
			Name:            r.Name,
			Source:          r.Source,
			ShadowedSources: r.ShadowedSources,
			Active:          pctx.activeScope(r.Name),
			Rules:           len(pk.Rules),
			Skills:          len(pk.Skills),
			Agents:          len(pk.Agents),
			EstTokens:       footprint.EstimatedTokens,
			Bytes:           footprint.TotalBytes,
		})
	}

	if *jsonFlag {
		env.payload(kindPackList, rep)
		return 0
	}

	anyShadowed := false
	for _, e := range rep.Packs {
		if len(e.ShadowedSources) > 0 {
			anyShadowed = true
			break
		}
	}

	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	if anyShadowed {
		fmt.Fprintln(tw, "NAME\tSOURCE\tACTIVE\tRULES\tSKILLS\tAGENTS\tEST_TOKENS\tBYTES\tSHADOWED")
	} else {
		fmt.Fprintln(tw, "NAME\tSOURCE\tACTIVE\tRULES\tSKILLS\tAGENTS\tEST_TOKENS\tBYTES")
	}
	for _, e := range rep.Packs {
		if anyShadowed {
			shadowed := "-"
			if len(e.ShadowedSources) > 0 {
				shadowed = strings.Join(e.ShadowedSources, ", ")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\t%s\n",
				e.Name, e.Source, e.Active, e.Rules, e.Skills, e.Agents, e.EstTokens, e.Bytes, shadowed)
		} else {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t%d\n",
				e.Name, e.Source, e.Active, e.Rules, e.Skills, e.Agents, e.EstTokens, e.Bytes)
		}
	}
	_ = tw.Flush()
	return 0
}

func runPackShow(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindPackShow, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("pack show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root for repo-scoped active pack detection (defaults to detected repo root)")
	jsonFlag := fs.Bool("json", false, "output JSON")

	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if len(positional) != 1 {
		fmt.Fprintln(stderr, "usage: opskit pack show <name> [--repo <dir>] [--json]")
		return 2
	}

	packName := strings.TrimSpace(positional[0])
	if err := formats.ValidateSafeKebabID("pack", packName); err != nil {
		fmt.Fprintf(stderr, "opskit pack show: %v\n", err)
		return 2
	}

	pctx, exitCode := loadPackInspectContext("pack show", *repoFlag, stderr)
	if exitCode != 0 {
		return exitCode
	}

	res, found, err := overlay.ResolvePackAll(pctx.overlays, pctx.cfgDir, packName)
	if err != nil {
		fmt.Fprintf(stderr, "opskit pack show: %v\n", err)
		return 1
	}
	if !found {
		fmt.Fprintf(stderr, "opskit pack show: unknown pack %q (run `opskit pack list` to see available packs)\n", packName)
		return 1
	}

	pk, err := res.Load()
	if err != nil {
		fmt.Fprintf(stderr, "opskit pack show: load pack %q (%s): %v\n", res.Name, res.Source, err)
		return 1
	}

	footprint := measurePackFootprint(pk)
	resolvedPath := res.Dir
	if resolvedPath == "" {
		resolvedPath = "embedded"
	}

	rep := packShowReport{
		Name:            res.Name,
		Source:          res.Source,
		Path:            resolvedPath,
		ShadowedSources: res.ShadowedSources,
		Active:          pctx.activeScope(res.Name),
		EstTokens:       footprint.EstimatedTokens,
		Bytes:           footprint.TotalBytes,
		Rules:           make([]packRuleDetail, 0, len(pk.Rules)),
		Skills:          make([]packSkillDetail, 0, len(pk.Skills)),
		Agents:          make([]packAgentDetail, 0, len(pk.Agents)),
	}

	rulePrefix := "pack-" + pk.Name + "-"
	for _, r := range pk.Rules {
		fileName := strings.TrimPrefix(r.Name, rulePrefix)
		rep.Rules = append(rep.Rules, packRuleDetail{
			Name:      fileName,
			ID:        r.Name,
			Bytes:     len(r.Content),
			EstTokens: budget.EstimateTokens(r.Content),
		})
	}
	for _, s := range pk.Skills {
		rep.Skills = append(rep.Skills, packSkillDetail{
			Name:              s.Name,
			Description:       s.Description,
			Assets:            len(s.Assets),
			MetadataEstTokens: budget.EstimateTokens(s.Metadata),
		})
	}
	for _, a := range pk.Agents {
		rep.Agents = append(rep.Agents, packAgentDetail{
			Name:              a.Name,
			Description:       a.Description,
			Mode:              a.Mode,
			ReadOnly:          a.ReadOnly,
			Tools:             append([]string(nil), a.Tools...),
			ModelTier:         a.ModelTier,
			MaxTurns:          a.MaxTurns,
			Skills:            append([]string(nil), a.Skills...),
			BodyEstTokens:     budget.EstimateTokens(a.Body),
			MetadataEstTokens: budget.EstimateTokens(a.Metadata()),
		})
	}

	if *jsonFlag {
		env.payload(kindPackShow, rep)
		return 0
	}

	fmt.Fprintf(stdout, "Pack:     %s\n", rep.Name)
	fmt.Fprintf(stdout, "Source:   %s\n", rep.Source)
	fmt.Fprintf(stdout, "Path:     %s\n", rep.Path)
	if len(rep.ShadowedSources) > 0 {
		fmt.Fprintf(stdout, "Shadowed: %s\n", strings.Join(rep.ShadowedSources, ", "))
	}
	fmt.Fprintf(stdout, "Active:   %s\n", rep.Active)
	fmt.Fprintf(stdout, "Budget:   %d est. tokens / %d bytes (always-on footprint)\n", rep.EstTokens, rep.Bytes)

	fmt.Fprintf(stdout, "\nRules (%d):\n", len(rep.Rules))
	if len(rep.Rules) == 0 {
		fmt.Fprintln(stdout, "  (none)")
	} else {
		for _, r := range rep.Rules {
			fmt.Fprintf(stdout, "  - %s (%s) — %d est. tokens / %d bytes\n", r.Name, r.ID, r.EstTokens, r.Bytes)
		}
	}

	fmt.Fprintf(stdout, "\nSkills (%d):\n", len(rep.Skills))
	if len(rep.Skills) == 0 {
		fmt.Fprintln(stdout, "  (none)")
	} else {
		for _, s := range rep.Skills {
			fmt.Fprintf(stdout, "  - %s (assets=%d, meta=%d est. tokens)\n", s.Name, s.Assets, s.MetadataEstTokens)
			fmt.Fprintf(stdout, "    %s\n", s.Description)
		}
	}

	fmt.Fprintf(stdout, "\nAgents (%d):\n", len(rep.Agents))
	if len(rep.Agents) == 0 {
		fmt.Fprintln(stdout, "  (none)")
	} else {
		for _, a := range rep.Agents {
			tools := "default"
			if len(a.Tools) > 0 {
				tools = "[" + strings.Join(a.Tools, ", ") + "]"
			}
			metaParts := []string{
				"mode=" + a.Mode,
				fmt.Sprintf("read_only=%t", a.ReadOnly),
				"tools=" + tools,
				"model_tier=" + a.ModelTier,
			}
			if a.MaxTurns > 0 {
				metaParts = append(metaParts, fmt.Sprintf("max_turns=%d", a.MaxTurns))
			}
			if len(a.Skills) > 0 {
				metaParts = append(metaParts, "skills=["+strings.Join(a.Skills, ", ")+"]")
			}
			fmt.Fprintf(stdout, "  - %s (%s)\n", a.Name, strings.Join(metaParts, ", "))
			fmt.Fprintf(stdout, "    %s\n", a.Description)
			fmt.Fprintf(stdout, "    tokens: body=%d, metadata=%d\n", a.BodyEstTokens, a.MetadataEstTokens)
		}
	}
	return 0
}

func loadPackInspectContext(cmdLabel, repoFlag string, stderr io.Writer) (packInspectContext, int) {
	ctx := context.Background()
	resolver := paths.Default()

	repoRoot, err := resolveOptionalRepo(repoFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit %s: %v\n", cmdLabel, err)
		return packInspectContext{}, 2
	}
	if repoRoot != "" {
		if abs, aerr := filepath.Abs(repoRoot); aerr == nil {
			repoRoot = abs
		}
	}

	cfgDir, err := resolver.ConfigDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit %s: resolve config dir: %v\n", cmdLabel, err)
		return packInspectContext{}, 1
	}

	var profileCfg formats.ProfileConfig
	if pPath, err := resolver.ProfilePath(); err != nil {
		fmt.Fprintf(stderr, "opskit %s: resolve profile.yaml: %v\n", cmdLabel, err)
		return packInspectContext{}, 1
	} else {
		if err := paths.RejectSymlinks(filepath.Dir(pPath), pPath); err != nil {
			fmt.Fprintf(stderr, "opskit %s: %v\n", cmdLabel, err)
			return packInspectContext{}, 1
		}
		if raw, rerr := os.ReadFile(pPath); rerr == nil {
			parsed, perr := formats.LoadProfileYAML(raw)
			if perr != nil {
				fmt.Fprintf(stderr, "opskit %s: parse %s: %v\n", cmdLabel, pPath, perr)
				return packInspectContext{}, 1
			}
			profileCfg = parsed
		} else if !errors.Is(rerr, os.ErrNotExist) {
			fmt.Fprintf(stderr, "opskit %s: read %s: %v\n", cmdLabel, pPath, rerr)
			return packInspectContext{}, 1
		}
	}

	overlays, err := overlay.ResolveOverlays(resolver, profileCfg)
	if err != nil {
		fmt.Fprintf(stderr, "opskit %s: resolve overlays: %v\n", cmdLabel, err)
		return packInspectContext{}, 1
	}

	machinePacks := make(map[string]bool, len(profileCfg.Packs))
	for _, p := range profileCfg.Packs {
		if clean := strings.TrimSpace(p); clean != "" {
			machinePacks[clean] = true
		}
	}

	repoPacks := make(map[string]bool)
	if repoRoot != "" {
		var opskitCfg formats.OpskitConfig
		opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
		if err := paths.RejectSymlinks(repoRoot, opskitPath); err != nil {
			fmt.Fprintf(stderr, "opskit %s: %v\n", cmdLabel, err)
			return packInspectContext{}, 1
		}
		if raw, rerr := os.ReadFile(opskitPath); rerr == nil {
			parsed, perr := formats.LoadOpskitYAML(raw)
			if perr != nil {
				fmt.Fprintf(stderr, "opskit %s: parse %s: %v\n", cmdLabel, opskitPath, perr)
				return packInspectContext{}, 1
			}
			opskitCfg = parsed
		} else if !errors.Is(rerr, os.ErrNotExist) {
			fmt.Fprintf(stderr, "opskit %s: read %s: %v\n", cmdLabel, opskitPath, rerr)
			return packInspectContext{}, 1
		}
		if len(overlays) > 0 {
			slug, serr := repos.ResolveProjectSlug(ctx, repoRoot, "")
			if serr != nil {
				fmt.Fprintf(stderr, "opskit %s: could not identify repository %s: %v\n", cmdLabel, repoRoot, serr)
				return packInspectContext{}, 1
			}
			if slug != "" {
				ovCfg, oerr := overlay.LoadRepoOverrideConfig(overlays, slug)
				if oerr != nil {
					fmt.Fprintf(stderr, "opskit %s: load repo overlay config: %v\n", cmdLabel, oerr)
					return packInspectContext{}, 1
				}
				if ovCfg != nil {
					opskitCfg = overlay.MergeRepoOverrideIntoOpskit(opskitCfg, *ovCfg)
				}
			}
		}
		for _, p := range opskitCfg.Packs {
			if clean := strings.TrimSpace(p); clean != "" {
				repoPacks[clean] = true
			}
		}
	}

	return packInspectContext{
		cfgDir:       cfgDir,
		repoRoot:     repoRoot,
		overlays:     overlays,
		machinePacks: machinePacks,
		repoPacks:    repoPacks,
	}, 0
}

func measurePackFootprint(pk content.Pack) budget.Report {
	items := make([]budget.Item, 0, len(pk.Rules)+len(pk.Skills)+len(pk.Agents))
	for _, r := range pk.Rules {
		items = append(items, budget.Item{Name: r.Name, Text: r.Content})
	}
	for _, s := range pk.Skills {
		items = append(items, budget.Item{Name: s.Name, Text: s.Metadata})
	}
	for _, a := range pk.Agents {
		items = append(items, budget.Item{Name: "agent:" + a.Name, Text: a.Metadata()})
	}
	return budget.Measure(items)
}
