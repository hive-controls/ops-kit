package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/doclint"
	"github.com/hive-controls/ops-kit/internal/formats"
)

func runDocs(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, `usage: opskit docs <subcommand> [flags]

Subcommands:
  lint      Validate doc frontmatter contracts, slug uniqueness, and [[wikilinks]]
  llms      Generate or freshness-check <repo>/llms.txt from canonical docs
  scaffold  Initialize docs/design/playbook starter templates safely
  catchup   Read-only audit of missing/incomplete frontmatter, dead links, and orphans
  graph     Build derived doc-link graph (nodes + wikilink/mdlink/supersession edges)
  score     Compute deterministic personalized PageRank link-value scores across docs`)
		return 0
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "lint":
		return runDocsLint(rest, stdout, stderr)
	case "llms":
		return runDocsLLMs(rest, stdout, stderr)
	case "scaffold":
		return runDocsScaffold(rest, stdout, stderr)
	case "catchup":
		return runDocsCatchup(rest, stdout, stderr)
	case "graph":
		return runDocsGraph(rest, stdout, stderr)
	case "score":
		return runDocsScore(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "opskit docs: unknown subcommand %q\n", sub)
		return 2
	}
}

func resolveDocsTarget(repoFlag string) (string, *formats.DocsConfig, error) {
	root, err := resolveOptionalRepo(repoFlag)
	if err != nil {
		return "", nil, err
	}
	if root == "" {
		wd, werr := os.Getwd()
		if werr != nil {
			return "", nil, werr
		}
		root = wd
	}
	var cfgDocs *formats.DocsConfig
	opskitPath := filepath.Join(root, ".opskit.yaml")
	raw, rerr := os.ReadFile(opskitPath)
	if rerr == nil {
		cfg, perr := formats.LoadOpskitYAML(raw)
		if perr != nil {
			return "", nil, fmt.Errorf("parse %s: %w", opskitPath, perr)
		}
		cfgDocs = cfg.Docs
	} else if !errors.Is(rerr, os.ErrNotExist) {
		return "", nil, fmt.Errorf("read %s: %w", opskitPath, rerr)
	}
	return root, cfgDocs, nil
}

func runDocsLint(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDocsLint, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("docs lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root")
	strict := fs.Bool("strict", false, "require zero dead links and fail on missing frontmatter")
	reqFM := fs.Bool("require-frontmatter", false, "fail on markdown files missing YAML frontmatter")
	updateBase := fs.Bool("update-baseline", false, "write current dead-link count to ratchet baseline")
	jsonOut := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	root, docsCfg, err := resolveDocsTarget(*repoFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs lint: %v\n", err)
		return 1
	}

	opts := doclint.LintOptions{
		Strict:             *strict,
		RequireFrontmatter: *reqFM,
		UpdateBaseline:     *updateBase,
	}
	if docsCfg != nil {
		opts.Roots = docsCfg.Roots
		opts.BaselineFile = docsCfg.BaselineFile
	}

	rep, err := doclint.Lint(root, opts)
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs lint: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindDocsLint, rep)
		if !rep.Passed {
			return env.fail(1, errCodeDocsLintFailed, "docs lint failed", "see data for contract errors, dead links, and missing frontmatter")
		}
		return 0
	}

	status := "PASS"
	if !rep.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(stdout, "docs lint [%s]: scanned=%d tracked=%d canonical=%d contract_errors=%d duplicate_names=%d dead_links=%d missing_frontmatter=%d",
		status, rep.ScannedFiles, rep.TrackedDocs, rep.CanonicalDocs, len(rep.ContractErrors), len(rep.DuplicateNames), len(rep.DeadLinks), len(rep.MissingFrontmatter))
	if rep.Baseline != nil {
		fmt.Fprintf(stdout, " baseline=%d", *rep.Baseline)
	}
	fmt.Fprintln(stdout)
	for _, ce := range rep.ContractErrors {
		fmt.Fprintf(stdout, "  contract: %s\n", ce)
	}
	for _, de := range rep.DuplicateNames {
		fmt.Fprintf(stdout, "  duplicate: %s\n", de)
	}
	for _, dl := range rep.DeadLinks {
		fmt.Fprintf(stdout, "  dead-link: %s:%d %s -> %s\n", dl.File, dl.Line, dl.Raw, dl.Target)
	}
	if !rep.Passed {
		return 1
	}
	return 0
}

func runDocsLLMs(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDocsLLMs, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("docs llms", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root")
	checkMode := fs.Bool("check", false, "exit 1 if llms.txt would change without writing")
	allowEmpty := fs.Bool("allow-empty", false, "allow overwriting non-empty llms.txt with 0 canonical docs")
	jsonOut := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	root, docsCfg, err := resolveDocsTarget(*repoFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs llms: %v\n", err)
		return 1
	}
	var roots []string
	if docsCfg != nil {
		roots = docsCfg.Roots
	}

	res, err := doclint.GenerateLLMsTxt(root, doclint.LLMsOptions{
		Roots:      roots,
		Check:      *checkMode,
		AllowEmpty: *allowEmpty,
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs llms: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindDocsLLMs, res)
		if *checkMode && res.Changed {
			return env.fail(1, errCodeDocsLLMsStale, "llms.txt would change", "run `opskit docs llms` to regenerate it")
		}
		return 0
	}

	fmt.Fprintf(stdout, "docs llms: canonical=%d changed=%t written=%t path=%s\n",
		res.CanonicalCount, res.Changed, res.Written, res.OutputPath)
	if *checkMode && res.Changed {
		return 1
	}
	return 0
}

func runDocsScaffold(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDocsScaffold, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("docs scaffold", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root")
	layoutFlag := fs.String("layout", "", "docs layout (standard or minimal)")
	dryRun := fs.Bool("dry-run", false, "preview files to create without writing")
	jsonOut := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	root, docsCfg, err := resolveDocsTarget(*repoFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs scaffold: %v\n", err)
		return 1
	}
	layout := strings.TrimSpace(*layoutFlag)
	if layout == "" && docsCfg != nil {
		layout = docsCfg.Layout
	}
	res, err := doclint.Scaffold(root, doclint.ScaffoldOptions{
		Layout: layout,
		DryRun: *dryRun,
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs scaffold: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindDocsScaffold, res)
		return 0
	}
	fmt.Fprintf(stdout, "docs scaffold (layout=%s dry_run=%t): created=%d skipped=%d\n",
		res.Layout, res.DryRun, len(res.Created), len(res.Skipped))
	for _, p := range res.Created {
		fmt.Fprintf(stdout, "  + %s\n", p)
	}
	return 0
}

func runDocsCatchup(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDocsCatchup, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("docs catchup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root")
	_ = fs.Bool("audit", true, "read-only frontmatter and wikilink catchup inventory")
	jsonOut := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	root, docsCfg, err := resolveDocsTarget(*repoFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs catchup: %v\n", err)
		return 1
	}
	var roots []string
	if docsCfg != nil {
		roots = docsCfg.Roots
	}

	rep, err := doclint.CatchupAudit(root, doclint.LintOptions{Roots: roots})
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs catchup: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindDocsCatchup, rep)
		return 0
	}

	fmt.Fprintf(stdout, "docs catchup (read-only): scanned=%d canonical=%d missing_fm=%d incomplete_fm=%d dead_links=%d orphans=%d llms.txt=%s\n",
		rep.ScannedFiles, rep.CanonicalCount, len(rep.MissingFrontmatter), len(rep.IncompleteFrontmatter), len(rep.DeadLinks), len(rep.OrphanDocs), rep.LLMsTxtStatus)
	for _, c := range rep.MissingFrontmatter {
		fmt.Fprintf(stdout, "  missing-fm: %s (suggested name=%q title=%q)\n", c.RelPath, c.SuggestedName, c.SuggestedTitle)
	}
	for _, c := range rep.IncompleteFrontmatter {
		fmt.Fprintf(stdout, "  incomplete-fm: %s (%s)\n", c.RelPath, strings.Join(c.Issues, "; "))
	}
	for _, dl := range rep.DeadLinks {
		fmt.Fprintf(stdout, "  dead-link: %s:%d %s\n", dl.File, dl.Line, dl.Raw)
	}
	return 0
}

func runDocsGraph(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDocsGraph, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("docs graph", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root")
	outDirFlag := fs.String("out-dir", "", "repository-relative output dir for nodes.tsv and edges.tsv (implies --write)")
	writeFlag := fs.Bool("write", false, "write derived nodes.tsv and edges.tsv to .opskit/doc-link-graph (or --out-dir)")
	jsonOut := fs.Bool("json", false, "output JSON graph report")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	if outDir := strings.TrimSpace(*outDirFlag); outDir != "" && filepath.IsAbs(filepath.FromSlash(outDir)) {
		fmt.Fprintf(stderr, "opskit docs graph: --out-dir must be repository-relative (got %q)\n", outDir)
		return 2
	}

	root, docsCfg, err := resolveDocsTarget(*repoFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs graph: %v\n", err)
		return 1
	}
	var roots []string
	if docsCfg != nil {
		roots = docsCfg.Roots
	}

	rep, err := doclint.BuildGraph(root, doclint.GraphOptions{
		Roots:  roots,
		OutDir: *outDirFlag,
		Write:  *writeFlag,
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs graph: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindDocsGraph, rep)
		return 0
	}

	fmt.Fprintf(stdout, "docs graph: %d nodes, %d edges (%d wikilink, %d mdlink, %d supersession), %d dead, %d skipped-md-targets",
		len(rep.Nodes), len(rep.Edges), rep.WikilinkCount, rep.MDLinkCount, rep.SupersessionCount, rep.DeadEdges, rep.SkippedMDTargets)
	if rep.Written {
		fmt.Fprintf(stdout, " -> %s", rep.OutDir)
	}
	fmt.Fprintln(stdout)
	return 0
}

func runDocsScore(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindDocsScore, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("docs score", flag.ContinueOnError)
	fs.SetOutput(stderr)
	repoFlag := fs.String("repo", "", "repository root")
	outDirFlag := fs.String("out-dir", "", "repository-relative output dir for nodes.tsv, edges.tsv, and scores.tsv (implies --write)")
	writeFlag := fs.Bool("write", false, "write derived graph and scores.tsv to .opskit/doc-link-graph (or --out-dir)")
	topFlag := fs.Int("top", 10, "maximum ranked entries to print in text mode (0 for all)")
	jsonOut := fs.Bool("json", false, "output JSON score report")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	if *topFlag < 0 {
		fmt.Fprintf(stderr, "opskit docs score: --top must be >= 0 (got %d)\n", *topFlag)
		return 2
	}
	if outDir := strings.TrimSpace(*outDirFlag); outDir != "" && filepath.IsAbs(filepath.FromSlash(outDir)) {
		fmt.Fprintf(stderr, "opskit docs score: --out-dir must be repository-relative (got %q)\n", outDir)
		return 2
	}

	root, docsCfg, err := resolveDocsTarget(*repoFlag)
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs score: %v\n", err)
		return 1
	}
	var roots []string
	if docsCfg != nil {
		roots = docsCfg.Roots
	}

	rep, err := doclint.ScoreRepo(root, doclint.ScoreOptions{
		Roots:  roots,
		OutDir: *outDirFlag,
		Write:  *writeFlag,
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit docs score: %v\n", err)
		return 1
	}
	if *jsonOut {
		env.payload(kindDocsScore, rep)
		return 0
	}

	if rep.NodesScored == 0 {
		if rep.Written {
			fmt.Fprintf(stdout, "docs score: 0 nodes scored -> %s\n", rep.OutDir)
		} else {
			fmt.Fprintln(stdout, "docs score: 0 nodes scored")
		}
		return 0
	}
	fmt.Fprintf(stdout, "docs score: %d nodes scored, top: %s (%.4f)", rep.NodesScored, rep.TopSlug, rep.TopScore)
	if rep.Written {
		fmt.Fprintf(stdout, " -> %s", rep.OutDir)
	}
	fmt.Fprintln(stdout)
	limit := len(rep.Entries)
	if *topFlag > 0 && *topFlag < limit {
		limit = *topFlag
	}
	for _, e := range rep.Entries[:limit] {
		fmt.Fprintf(stdout, "  #%d  %-32s  score=%.4f  prior=%.4f  inbound=%.4f\n",
			e.Rank, e.Slug, e.Score, e.Prior, e.InboundWeighted)
	}
	return 0
}
