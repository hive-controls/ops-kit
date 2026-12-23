package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/enroll"
	"github.com/hive-controls/ops-kit/internal/fleet"
	"github.com/hive-controls/ops-kit/internal/fleetindex"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/provenance"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

var reValidOverlayName = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

type fleetInitReport struct {
	Name        string   `json:"name"`
	Dir         string   `json:"dir"`
	ProfilePath string   `json:"profile_path,omitempty"`
	Registered  bool     `json:"registered"`
	Created     []string `json:"created,omitempty"`
	Skipped     []string `json:"skipped,omitempty"`
}

type fleetOverlayStatus struct {
	Name            string   `json:"name"`
	Path            string   `json:"path"`
	Enabled         bool     `json:"enabled"`
	Exists          bool     `json:"exists"`
	HasFleetIndex   bool     `json:"has_fleet_index"`
	HasProviders    bool     `json:"has_providers"`
	HasDispatch     bool     `json:"has_dispatch_targets"`
	Packs           []string `json:"packs,omitempty"`
	RuleCount       int      `json:"rule_count"`
	SkillCount      int      `json:"skill_count"`
	ValidationError string   `json:"validation_error,omitempty"`
}

type fleetStatusReport struct {
	Version          int                  `json:"version"`
	ProfilePath      string               `json:"profile_path"`
	ProfileExists    bool                 `json:"profile_exists"`
	FleetIndexSource string               `json:"fleet_index_source,omitempty"`
	FleetIndexError  string               `json:"fleet_index_error,omitempty"`
	Overlays         []fleetOverlayStatus `json:"overlays,omitempty"`
}

type fleetJoinCLIReport struct {
	Version int `json:"version"`
	fleet.JoinReport
	Synced bool                `json:"synced"`
	Sync   *syncer.ApplyResult `json:"sync,omitempty"`
}

type fleetUpdateCLIReport struct {
	Version int `json:"version"`
	fleet.UpdateReport
	Synced     bool                `json:"synced"`
	Sync       *syncer.ApplyResult `json:"sync,omitempty"`
	Provenance *provenance.Report  `json:"provenance,omitempty"`
}

type fleetTrustReport struct {
	Version           int    `json:"version"`
	Name              string `json:"name"`
	TrustedAdoptRules bool   `json:"trusted_adopt_rules"`
	ProfilePath       string `json:"profile_path"`
}

func runFleet(args []string, stdout, stderr io.Writer) int {
	return runFleetWithStdin(args, os.Stdin, stdout, stderr)
}

func runFleetWithStdin(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: opskit fleet <init|status|join|update|trust|nodes> [flags]")
		return 2
	}
	res := paths.Default()
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "usage: opskit fleet <init|status|join|update|trust|nodes> [flags]")
		fmt.Fprintln(stdout, "\n"+fleetNodesUsage)
		return 0
	case "init":
		return runFleetInit(res, args[1:], stdout, stderr)
	case "status":
		return runFleetStatus(res, args[1:], stdout, stderr)
	case "join":
		return runFleetJoin(res, args[1:], stdin, stdout, stderr)
	case "update":
		return runFleetUpdate(res, args[1:], stdin, stdout, stderr)
	case "trust":
		return runFleetTrust(res, args[1:], stdinGate(stdin), stdout, stderr)
	case "nodes":
		return runFleetNodes(res, args[1:], stdout, stderr, os.LookupEnv, nil)
	default:
		fmt.Fprintf(stderr, "opskit fleet: unknown subcommand %q\n", args[0])
		return 2
	}
}

func runFleetInit(res paths.Resolver, args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindFleetInit, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("fleet init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	nameFlag := fs.String("name", "my-fleet", "overlay name (lowercase slug)")
	noRegister := fs.Bool("no-register", false, "scaffold directory without registering overlay in profile.yaml")
	force := fs.Bool("force", false, "overwrite existing template files")
	jsonOut := fs.Bool("json", false, "output JSON")

	// Allow `opskit fleet init <dir> [flags]` OR `opskit fleet init [flags] [dir]`.
	subArgs := args
	positionalDir := ""
	if len(subArgs) > 0 && !strings.HasPrefix(subArgs[0], "-") {
		positionalDir = subArgs[0]
		subArgs = subArgs[1:]
	}
	if err := fs.Parse(subArgs); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	rawDir := strings.TrimSpace(positionalDir)
	if rawDir == "" && fs.NArg() > 0 {
		rawDir = strings.TrimSpace(fs.Arg(0))
	}
	if rawDir == "" {
		rawDir = filepath.Join(".", "my-fleet")
	}

	ovName := strings.TrimSpace(*nameFlag)
	if !reValidOverlayName.MatchString(ovName) {
		fmt.Fprintf(stderr, "opskit fleet init: invalid --name %q (must match ^[a-z][a-z0-9-]*$)\n", ovName)
		return 2
	}

	expanded, err := res.ExpandHome(rawDir)
	if err != nil {
		fmt.Fprintf(stderr, "opskit fleet init: resolve path %q: %v\n", rawDir, err)
		return 1
	}
	absDir, err := filepath.Abs(expanded)
	if err != nil {
		fmt.Fprintf(stderr, "opskit fleet init: resolve absolute path %q: %v\n", expanded, err)
		return 1
	}

	if info, lerr := os.Lstat(absDir); lerr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			fmt.Fprintf(stderr, "opskit fleet init: target %s is a symlink (symlinks disallowed)\n", absDir)
			return 1
		}
		if !info.IsDir() {
			fmt.Fprintf(stderr, "opskit fleet init: target %s exists and is not a directory\n", absDir)
			return 1
		}
	}

	for _, sub := range []string{"", "packs", "rules", "skills"} {
		d := filepath.Join(absDir, sub)
		if sub != "" {
			if info, lerr := os.Lstat(d); lerr == nil {
				if info.Mode()&os.ModeSymlink != 0 {
					fmt.Fprintf(stderr, "opskit fleet init: subdirectory %s is a symlink (symlinks disallowed)\n", d)
					return 1
				}
				if !info.IsDir() {
					fmt.Fprintf(stderr, "opskit fleet init: path %s exists and is not a directory\n", d)
					return 1
				}
			}
		}
		if err := os.MkdirAll(d, 0o755); err != nil {
			fmt.Fprintf(stderr, "opskit fleet init: mkdir %s: %v\n", d, err)
			return 1
		}
	}

	var backupDir string
	maxBackups := 0
	if dataDir, derr := res.DataDir(); derr == nil && strings.TrimSpace(dataDir) != "" {
		backupDir = filepath.Join(dataDir, "backups")
		maxBackups = atomicfile.DefaultMaxBackups
	}

	files := []struct {
		rel  string
		body string
		perm os.FileMode
	}{
		{"README.md", fleetTemplateReadme(ovName), 0o644},
		{".gitignore", fleetTemplateGitignore, 0o644},
		{"fleet-index.yaml", fleetTemplateIndex, 0o644},
		{"providers.yaml", fleetTemplateProviders, 0o644},
		{"dispatch-targets.yaml", fleetTemplateDispatchTargets, 0o644},
		{filepath.Join("packs", ".gitkeep"), "", 0o644},
		{filepath.Join("rules", ".gitkeep"), "", 0o644},
		{filepath.Join("skills", ".gitkeep"), "", 0o644},
	}

	rep := fleetInitReport{
		Name: ovName,
		Dir:  absDir,
	}

	for _, f := range files {
		dst := filepath.Join(absDir, f.rel)
		if dInfo, lerr := os.Lstat(dst); lerr == nil && dInfo.Mode()&os.ModeSymlink != 0 {
			fmt.Fprintf(stderr, "opskit fleet init: target %s is a symlink (symlinks disallowed)\n", dst)
			return 1
		}
		snap, serr := atomicfile.ReadSnapshot(dst)
		if serr != nil {
			fmt.Fprintf(stderr, "opskit fleet init: inspect %s: %v\n", dst, serr)
			return 1
		}
		if snap.Exists && !*force {
			rep.Skipped = append(rep.Skipped, filepath.ToSlash(f.rel))
			continue
		}
		if err := atomicfile.WriteAtomic(dst, []byte(f.body), f.perm, atomicfile.WriteOptions{
			CheckCAS:       true,
			ExpectedSHA256: snap.SHA256,
			Backup:         *force && snap.Exists,
			BackupDir:      backupDir,
			MaxBackups:     maxBackups,
		}); err != nil {
			fmt.Fprintf(stderr, "opskit fleet init: write %s: %v\n", dst, err)
			return 1
		}
		rep.Created = append(rep.Created, filepath.ToSlash(f.rel))
	}

	if !*noRegister {
		svc := enroll.NewProfileService(res)
		profPath, err := res.ProfilePath()
		if err != nil {
			fmt.Fprintf(stderr, "opskit fleet init: resolve profile.yaml: %v\n", err)
			return 1
		}
		if _, statErr := os.Stat(profPath); errors.Is(statErr, os.ErrNotExist) {
			if _, initErr := svc.InitProfile("standard", false); initErr != nil {
				fmt.Fprintf(stderr, "opskit fleet init: %v\n", initErr)
				return 1
			}
		}
		en := true
		regPath, err := svc.RegisterOverlay(formats.OverlaySpec{
			Name:    ovName,
			Path:    absDir,
			Enabled: &en,
		})
		if err != nil {
			fmt.Fprintf(stderr, "opskit fleet init: %v\n", err)
			return 1
		}
		rep.ProfilePath = regPath
		rep.Registered = true
	}

	if *jsonOut {
		env.payload(kindFleetInit, rep)
		return 0
	}

	fmt.Fprintf(stdout, "Initialized fleet overlay %q at %s\n", rep.Name, rep.Dir)
	if len(rep.Created) > 0 {
		fmt.Fprintf(stdout, "  Created: %s\n", strings.Join(rep.Created, ", "))
	}
	if len(rep.Skipped) > 0 {
		fmt.Fprintf(stdout, "  Skipped (existing): %s\n", strings.Join(rep.Skipped, ", "))
	}
	if rep.Registered {
		fmt.Fprintf(stdout, "  Registered overlay in %s\n", rep.ProfilePath)
	}
	fmt.Fprintln(stdout, "\nNext steps:")
	fmt.Fprintln(stdout, "  1. Keep this directory in a PRIVATE git repo (never commit plaintext keys; use env.*/bws: refs).")
	fmt.Fprintln(stdout, "  2. Edit fleet-index.yaml, providers.yaml, and dispatch-targets.yaml for your machines & models.")
	fmt.Fprintln(stdout, "  3. Add custom packs under packs/<name>/, global rules under rules/, and skills under skills/.")
	fmt.Fprintln(stdout, "  4. Verify with `opskit fleet status` and apply with `opskit sync`.")
	return 0
}

func runFleetStatus(res paths.Resolver, args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindFleetStatus, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("fleet status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	profPath, err := res.ProfilePath()
	if err != nil {
		fmt.Fprintf(stderr, "opskit fleet status: %v\n", err)
		return 1
	}
	rep := fleetStatusReport{
		Version:     1,
		ProfilePath: profPath,
	}

	rawProf, err := os.ReadFile(profPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(stderr, "opskit fleet status: read %s: %v\n", profPath, err)
			return 1
		}
	} else {
		rep.ProfileExists = true
		prof, perr := formats.LoadProfileYAML(rawProf)
		if perr != nil {
			fmt.Fprintf(stderr, "opskit fleet status: load %s: %v\n", profPath, perr)
			return 1
		}
		for _, ovSpec := range prof.Overlays {
			enabled := ovSpec.Enabled == nil || *ovSpec.Enabled
			expanded, eerr := overlay.ResolveOverlayRoot(res, ovSpec.Path)
			if eerr != nil {
				expanded = ovSpec.Path
			}
			st := fleetOverlayStatus{
				Name:    ovSpec.Name,
				Path:    expanded,
				Enabled: enabled,
			}
			info, lerr := os.Lstat(expanded)
			if lerr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
				st.Exists = true
				single := []overlay.Overlay{{Name: ovSpec.Name, Root: expanded}}
				st.HasFleetIndex = len(overlay.FleetIndexPaths(single)) > 0
				st.HasProviders = len(overlay.ProvidersPaths(single)) > 0
				st.HasDispatch = len(overlay.DispatchTargetsPaths(single)) > 0
				if rules, rerr := overlay.LoadRules(single); rerr == nil {
					st.RuleCount = len(rules)
				} else {
					st.ValidationError = rerr.Error()
				}
				if skills, serr := overlay.LoadSkills(single); serr == nil {
					st.SkillCount = len(skills)
				} else if st.ValidationError == "" {
					st.ValidationError = serr.Error()
				}
				packsDir := filepath.Join(expanded, "packs")
				if pInfo, perr := os.Lstat(packsDir); perr == nil {
					if pInfo.Mode()&os.ModeSymlink != 0 {
						if st.ValidationError == "" {
							st.ValidationError = fmt.Sprintf("packs dir %s is a symlink (symlinks disallowed)", packsDir)
						}
					} else if pInfo.IsDir() {
						if packEntries, derr := os.ReadDir(packsDir); derr == nil {
							for _, pe := range packEntries {
								if !strings.HasPrefix(pe.Name(), ".") && pe.Type()&os.ModeSymlink == 0 && pe.IsDir() {
									st.Packs = append(st.Packs, pe.Name())
								}
							}
						}
					}
				}
			} else if lerr != nil {
				st.ValidationError = lerr.Error()
			} else {
				st.ValidationError = "path must be a non-symlink directory"
			}
			rep.Overlays = append(rep.Overlays, st)
		}
	}

	if _, src, ferr := fleetindex.Load(res); ferr == nil {
		rep.FleetIndexSource = src
	} else {
		rep.FleetIndexError = ferr.Error()
	}

	if *jsonOut {
		env.payload(kindFleetStatus, rep)
		return 0
	}

	fmt.Fprintf(stdout, "Profile: %s (exists=%t)\n", rep.ProfilePath, rep.ProfileExists)
	if rep.FleetIndexSource != "" {
		fmt.Fprintf(stdout, "Fleet Index source: %s\n", rep.FleetIndexSource)
	} else if rep.FleetIndexError != "" {
		fmt.Fprintf(stdout, "Fleet Index error: %s\n", rep.FleetIndexError)
	} else {
		fmt.Fprintln(stdout, "Fleet Index source: none")
	}
	if len(rep.Overlays) == 0 {
		fmt.Fprintln(stdout, "Overlays: none configured (run `opskit fleet init` to seed one)")
		return 0
	}
	fmt.Fprintln(stdout, "Overlays:")
	for _, ov := range rep.Overlays {
		state := "enabled"
		if !ov.Enabled {
			state = "disabled"
		}
		if !ov.Exists {
			state += ", missing"
		}
		fmt.Fprintf(stdout, "  - %s (%s): %s [rules=%d skills=%d packs=%v fleet_index=%t providers=%t dispatch=%t]\n",
			ov.Name, state, ov.Path, ov.RuleCount, ov.SkillCount, ov.Packs, ov.HasFleetIndex, ov.HasProviders, ov.HasDispatch)
		if ov.ValidationError != "" {
			fmt.Fprintf(stdout, "    warn: %s\n", ov.ValidationError)
		}
	}
	return 0
}

func fleetTemplateReadme(name string) string {
	return fmt.Sprintf(`# %s (Private Fleet Overlay)

This directory is your private, operator-specific **ops-kit overlay** (keep it in a private git repository; never push secrets or PII to public repos).

## Layout
- fleet-index.yaml      Machine inventory, access notes, operational guards, and local/cloud model tips
- providers.yaml        Model & API provider catalog using secret references only (env.*, bws:, keychain:)
- dispatch-targets.yaml Bus v2 repo seats and optional always-on bot/worker targets for async-dispatch
- rules/*.md            Global rules compiled alongside ops-kit core rules
- skills/*/SKILL.md     Global skills synced across all enabled harnesses
- packs/<name>/         Custom private packs (rules/*.md, skills/*/SKILL.md) OR overrides of built-in packs

## Workflow
1. Fill out fleet-index.yaml, providers.yaml, and dispatch-targets.yaml.
2. Check wiring: opskit fleet status
3. Preview changes: opskit sync --dry-run
4. Apply across harnesses: opskit sync
`, name)
}

const fleetTemplateGitignore = `# Never commit raw secrets or machine-local scratch files
.env
.env.*
*.secret
*.key
*.pem
*.local.yaml
.DS_Store
Thumbs.db
`

const fleetTemplateIndex = `# Private Fleet Index — keep private; use secret refs only where credentials apply.
version: 1
summary: Example personal or team fleet overlay
machines:
  - name: workstation
    role: primary workstation
    status: active
    hardware: Developer workstation
    guard: Ask before destructive force-pushes or resetting dirty worktrees
  # - name: gpu-host
  #   role: local inference workstation
  #   status: idle
  #   hardware: Multi-GPU host
  #   gpus: ["GPU-0 24GiB"]
  #   access: ssh operator@gpu-host.example.invalid
  # - name: prod-node
  #   role: always-on cockpit & CI host
  #   status: unknown
  #   guard: NEVER deploy or restart production services outside CI runbooks
reach_for_first:
  - need: Semantic code search
    use: Codebase knowledge graph search before grep
conventions:
  - "Store secrets exclusively via env.*/bws:/keychain: references in equip.yaml or providers.yaml"
channels:
  - name: ops-sync
    kind: cockpit
    address: room://ops-sync
`

const fleetTemplateProviders = `# Provider & Model Catalog for ops_providers / ops_assign / ops_decide.
# Never store raw API keys here; always use secret_ref bindings (env.*, bws:, keychain:, credman:).
version: 1
providers: []
  # Example entries (replace "providers: []" above when uncommenting):
  # - name: anthropic
  #   kind: llm
  #   protocol: anthropic-messages
  #   base_url: https://api.anthropic.com
  #   env_var: ANTHROPIC_API_KEY
  #   secret_ref: env.ANTHROPIC_API_KEY
  #   capabilities: [chat, assign]
  #   models:
  #     - id: claude-sonnet-4-6
  #       alias: peer-review
  #       tier: high
  #       context_window: 200000
  #       max_output: 16384
  #       input_price_per_m: 3.0
  #       output_price_per_m: 15.0
  # - name: local-inference
  #   kind: llm
  #   protocol: openai-compat
  #   base_url: http://gpu-host.example.invalid:8090/v1
  #   capabilities: [chat, assign, decide]
  #   models:
  #     - id: local-chat-model
  #       alias: local-chat
  #       tier: standard
  #       context_window: 131072
`

const fleetTemplateDispatchTargets = `# Targets for the async-dispatch pack (/dispatch and /research-request).
version: 1
# knowledge_repo: knowledge-library
targets:
  # - name: knowledge-library
  #   kind: repo-seat
  #   repo: knowledge-library
  #   runtime: claude
  #   wake: true
  #   notes: Receives structured /research-request briefs and maintains wiki-linked docs.
  # - name: codex-worker
  #   kind: always-on-bot
  #   transport: bus-v2
  #   channel: room://workers
  #   notes: Always-on worker bot handling bounded verification/refactoring briefs.
`

func runFleetJoin(res paths.Resolver, args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindFleetJoin, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("fleet join", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dirFlag := fs.String("dir", "", "clone destination directory (defaults to <data-dir>/overlays/<name>)")
	nameFlag := fs.String("name", "", "overlay name slug (defaults to normalized URL basename)")
	dryRun := fs.Bool("dry-run", false, "preview join destination and registration without cloning or writing")
	yesFlag := fs.Bool("yes", false, "approve newly added or modified executable live.mcps without prompting")
	noSync := fs.Bool("no-sync", false, "skip running opskit sync after joining")
	jsonOut := fs.Bool("json", false, "output JSON")

	subArgs := args
	positionalURL := ""
	if len(subArgs) > 0 && !strings.HasPrefix(subArgs[0], "-") {
		positionalURL = subArgs[0]
		subArgs = subArgs[1:]
	}
	if err := fs.Parse(subArgs); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	repoURL := positionalURL
	if repoURL == "" && fs.NArg() > 0 {
		repoURL = fs.Arg(0)
	}
	if strings.TrimSpace(repoURL) == "" {
		fmt.Fprintln(stderr, "usage: opskit fleet join <git-url> [--dir <path>] [--name <slug>] [--dry-run] [--yes] [--no-sync] [--json]")
		return 2
	}

	ctx := context.Background()
	opts := fleet.JoinOptions{
		RepoURL:         repoURL,
		Dir:             *dirFlag,
		Name:            *nameFlag,
		CurrentVersion:  version,
		DryRun:          *dryRun,
		ApproveLiveMCPs: *yesFlag,
		Resolver:        res,
	}
	rep, err := fleet.Join(ctx, opts)
	if err != nil && errors.Is(err, fleet.ErrMCPApprovalRequired) && !*yesFlag && !*dryRun && !*jsonOut && isStdinTTY(stdin) {
		if promptMCPApproval(stdin, stdout, stderr, rep.PendingMCPApprovals) {
			opts.ApproveLiveMCPs = true
			rep, err = fleet.Join(ctx, opts)
		}
	}

	cliRep := fleetJoinCLIReport{Version: 1, JoinReport: rep}
	if err != nil {
		if *jsonOut && rep.Name != "" {
			env.payload(kindFleetJoin, cliRep)
		}
		if errors.Is(err, fleet.ErrMCPApprovalRequired) && !*yesFlag && !*jsonOut {
			renderPendingMCPs(stderr, rep.PendingMCPApprovals)
			fmt.Fprintln(stderr, "re-run with --yes (or interactively in a TTY) to approve these executable MCP commands")
		}
		fmt.Fprintf(stderr, "opskit fleet join: %v\n", err)
		if errors.Is(err, fleet.ErrMCPApprovalRequired) {
			return env.fail(1, errCodeMCPApprovalRequired, err.Error(), "re-run with --yes to approve these executable MCP commands")
		}
		return 1
	}

	if !*dryRun && !*noSync {
		syncRes, syncErr, syncCode := runPostFleetSync(*jsonOut, stdout, stderr)
		if syncCode != 0 {
			if *jsonOut {
				env.payload(kindFleetJoin, cliRep)
			} else {
				renderJoinSummary(stdout, rep)
			}
			if syncErr != nil && syncErr.Code == errCodeSyncRefused {
				return env.fail(syncCode, errCodeSyncRefused, syncErr.Message, syncErr.Hint)
			}
			return syncCode
		}
		cliRep.Synced = true
		cliRep.Sync = syncRes
	}

	if *jsonOut {
		env.payload(kindFleetJoin, cliRep)
		return 0
	}

	if rep.DryRun {
		fmt.Fprintf(stdout, "Dry-run: would join overlay %q from %s into %s\n", rep.Name, rep.RepoURL, rep.Dir)
		if rep.DaemonEnabledHint != nil && *rep.DaemonEnabledHint {
			fmt.Fprintln(stdout, "  Daemon hint: seed.daemon.enabled=true (run `opskit daemon install` to enable background daemon)")
		}
		renderJoinSecretHints(stdout, rep)
		return 0
	}

	renderJoinSummary(stdout, rep)
	return 0
}

func runFleetUpdate(res paths.Resolver, args []string, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindFleetUpdate, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("fleet update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	nameFlag := fs.String("name", "", "update only the named overlay")
	dryRun := fs.Bool("dry-run", false, "preview incoming commits, changed files, and live diffs without pulling")
	yesFlag := fs.Bool("yes", false, "approve newly added or modified executable live.mcps without prompting")
	noSync := fs.Bool("no-sync", false, "skip running opskit sync after updating")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	ctx := context.Background()
	opts := fleet.UpdateOptions{
		Name:            strings.TrimSpace(*nameFlag),
		DryRun:          *dryRun,
		ApproveLiveMCPs: *yesFlag,
		Resolver:        res,
	}
	rep, err := fleet.Update(ctx, opts)
	if err != nil && errors.Is(err, fleet.ErrMCPApprovalRequired) && !*yesFlag && !*dryRun && !*jsonOut && isStdinTTY(stdin) {
		if promptMCPApproval(stdin, stdout, stderr, rep.PendingMCPApprovals) {
			opts.ApproveLiveMCPs = true
			rep, err = fleet.Update(ctx, opts)
		}
	}

	cliRep := fleetUpdateCLIReport{Version: 1, UpdateReport: rep}
	if err != nil {
		if *jsonOut {
			env.payload(kindFleetUpdate, cliRep)
		}
		if errors.Is(err, fleet.ErrMCPApprovalRequired) && !*yesFlag && !*jsonOut {
			renderPendingMCPs(stderr, rep.PendingMCPApprovals)
			fmt.Fprintln(stderr, "re-run with --yes (or interactively in a TTY) to approve these executable MCP commands")
		}
		fmt.Fprintf(stderr, "opskit fleet update: %v\n", err)
		if errors.Is(err, fleet.ErrMCPApprovalRequired) {
			return env.fail(1, errCodeMCPApprovalRequired, err.Error(), "re-run with --yes to approve these executable MCP commands")
		}
		return 1
	}

	if !*dryRun && !*noSync {
		syncRes, syncErr, syncCode := runPostFleetSync(*jsonOut, stdout, stderr)
		if syncCode != 0 {
			if *jsonOut {
				env.payload(kindFleetUpdate, cliRep)
			}
			if syncErr != nil && syncErr.Code == errCodeSyncRefused {
				return env.fail(syncCode, errCodeSyncRefused, syncErr.Message, syncErr.Hint)
			}
			return syncCode
		}
		cliRep.Synced = true
		cliRep.Sync = syncRes
	}

	prov, provErr := buildFleetUpdateProvenance(ctx, res, rep, cliRep.Sync, *dryRun, *noSync)
	if provErr != nil {
		if *jsonOut {
			env.payload(kindFleetUpdate, cliRep)
		}
		fmt.Fprintf(stderr, "opskit fleet update: %v\n", provErr)
		return 1
	}
	cliRep.Provenance = prov

	if *jsonOut {
		env.payload(kindFleetUpdate, cliRep)
		return 0
	}

	if len(rep.Overlays) == 0 {
		fmt.Fprintln(stdout, "No enabled overlays configured in profile.yaml")
		return 0
	}
	for _, ov := range rep.Overlays {
		fmt.Fprintf(stdout, "- %s (%s): %s\n", ov.Name, ov.Status, ov.Path)
		if len(ov.IncomingCommits) > 0 {
			fmt.Fprintf(stdout, "  incoming commits (%d):\n", len(ov.IncomingCommits))
			for _, c := range ov.IncomingCommits {
				fmt.Fprintf(stdout, "    %s\n", c)
			}
		}
		if len(ov.ChangedFiles) > 0 {
			fmt.Fprintf(stdout, "  changed files: %s\n", strings.Join(ov.ChangedFiles, ", "))
		}
		if len(ov.LivePacksAdded) > 0 {
			fmt.Fprintf(stdout, "  live packs added: %s\n", strings.Join(ov.LivePacksAdded, ", "))
		}
		if len(ov.LiveMCPDiff) > 0 {
			for _, d := range ov.LiveMCPDiff {
				if d.Existing != nil {
					fmt.Fprintf(stdout, "  live mcp %s (%s): existing=[%s] incoming=[%s]\n",
						d.Name, d.Action, formatMCPSummary(*d.Existing), formatMCPSummary(d.Incoming))
				} else {
					fmt.Fprintf(stdout, "  live mcp %s (%s): %s\n",
						d.Name, d.Action, formatMCPSummary(d.Incoming))
				}
			}
		}
		if ov.Error != "" {
			fmt.Fprintf(stdout, "  error: %s\n", ov.Error)
		}
	}
	if rep.DryRun && rep.ApprovalRequired {
		fmt.Fprintln(stdout, "note: executable MCP command changes above will require --yes or interactive confirmation on apply")
	}
	if prov != nil {
		fmt.Fprintf(stdout, "\nProvenance Summary:\n%s\n", provenance.FormatSummary(*prov))
	}
	return 0
}

func runFleetTrust(res paths.Resolver, args []string, gate humanGate, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindFleetTrust, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("fleet trust", flag.ContinueOnError)
	fs.SetOutput(stderr)
	revoke := fs.Bool("revoke", false, "revoke trusted_adopt_rules from the named overlay")
	jsonOut := fs.Bool("json", false, "output JSON")

	subArgs := args
	positionalName := ""
	if len(subArgs) > 0 && !strings.HasPrefix(subArgs[0], "-") {
		positionalName = subArgs[0]
		subArgs = subArgs[1:]
	}
	if err := fs.Parse(subArgs); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)
	name := strings.TrimSpace(positionalName)
	if name == "" && fs.NArg() > 0 {
		name = strings.TrimSpace(fs.Arg(0))
	}
	if name == "" {
		fmt.Fprintln(stderr, "usage: opskit fleet trust <name> [--revoke] [--json]")
		return 2
	}

	trusted := !*revoke
	if trusted {
		if !gate.admit("fleet trust", stderr) ||
			!gate.confirm("fleet trust", []string{fmt.Sprintf("trusted_adopt_rules to overlay %q: its adopt rules may then do more than keep files (an untrusted overlay's are capped to keep)", name)}, stderr) {
			return 1
		}
	}
	svc := enroll.NewProfileService(res)
	profilePath, err := svc.SetOverlayTrust(name, trusted, gate.isTTY != nil && gate.isTTY())
	if err != nil {
		fmt.Fprintf(stderr, "opskit fleet trust: %v\n", err)
		return 1
	}

	rep := fleetTrustReport{
		Version:           1,
		Name:              name,
		TrustedAdoptRules: trusted,
		ProfilePath:       profilePath,
	}
	if *jsonOut {
		env.payload(kindFleetTrust, rep)
		return 0
	}
	if trusted {
		fmt.Fprintf(stdout, "Granted trusted_adopt_rules to overlay %q in %s\n", name, profilePath)
	} else {
		fmt.Fprintf(stdout, "Revoked trusted_adopt_rules from overlay %q in %s\n", name, profilePath)
	}
	return 0
}

func buildFleetUpdateProvenance(
	ctx context.Context,
	res paths.Resolver,
	rep fleet.UpdateReport,
	syncRes *syncer.ApplyResult,
	dryRun, noSync bool,
) (*provenance.Report, error) {
	var overlays []provenance.OverlayDelta
	for _, ov := range rep.Overlays {
		if len(ov.IncomingCommits) == 0 && len(ov.ChangedFiles) == 0 && ov.Status != "updated" && ov.Status != "pending_update" {
			continue
		}
		overlays = append(overlays, provenance.OverlayDelta{
			Name:         ov.Name,
			CommitCount:  len(ov.IncomingCommits),
			Commits:      ov.IncomingCommits,
			ChangedFiles: ov.ChangedFiles,
		})
	}
	var built provenance.Report
	switch {
	case dryRun && !noSync:
		syncPreview, err := previewSyncPlan(ctx, res)
		if err != nil {
			return nil, fmt.Errorf("sync preview: %w", err)
		}
		built = provenance.Build(nil, overlays, syncPreview)
	case syncRes != nil:
		built = provenance.BuildFromApply(nil, overlays, syncRes)
	default:
		built = provenance.Build(nil, overlays, nil)
	}
	if !provenance.HasChanges(built) {
		return nil, nil
	}
	return &built, nil
}

// runPostFleetSync runs sync after a fleet change. On failure it also returns the sync's own
// error (its code and hint), so the fleet command can report a refusal (sync_refused) as its own.
func runPostFleetSync(jsonOut bool, stdout, stderr io.Writer) (*syncer.ApplyResult, *envelopeError, int) {
	var syncBuf bytes.Buffer
	code := runSync([]string{"--json"}, &syncBuf, stderr)
	if code != 0 {
		var failed cliEnvelope
		if json.Unmarshal(syncBuf.Bytes(), &failed) == nil && failed.Error != nil && failed.Error.Code != "" {
			return nil, failed.Error, code
		}
		return nil, nil, code
	}
	var res syncer.ApplyResult
	if err := decodeEnvelope(syncBuf.Bytes(), kindSyncApply, &res); err != nil {
		fmt.Fprintf(stderr, "opskit fleet: decode sync output: %v\n", err)
		return nil, nil, 1
	}
	if !jsonOut {
		fmt.Fprintf(stdout, "sync complete: applied=%d healed=%d skipped=%d protected=%d pruned=%d\n",
			res.Applied, res.Healed, res.Skipped, res.Protected, res.Pruned)
	}
	return &res, nil, 0
}

func renderJoinSummary(w io.Writer, rep fleet.JoinReport) {
	fmt.Fprintf(w, "Joined fleet overlay %q at %s\n", rep.Name, rep.Dir)
	if rep.ProfilePath != "" {
		fmt.Fprintf(w, "  Profile: %s\n", rep.ProfilePath)
	}
	if len(rep.SeedApplied) > 0 {
		fmt.Fprintf(w, "  Seed applied: %s\n", strings.Join(rep.SeedApplied, ", "))
	}
	if len(rep.SeedSkipped) > 0 {
		fmt.Fprintf(w, "  Seed preserved (existing): %s\n", strings.Join(rep.SeedSkipped, ", "))
	}
	if len(rep.LivePacksAdded) > 0 {
		fmt.Fprintf(w, "  Live packs added: %s\n", strings.Join(rep.LivePacksAdded, ", "))
	}
	if len(rep.LiveMCPDiff) > 0 {
		fmt.Fprintf(w, "  Live MCPs updated: %d\n", len(rep.LiveMCPDiff))
	}
	if rep.DaemonEnabledHint != nil && *rep.DaemonEnabledHint {
		fmt.Fprintln(w, "  Daemon hint: seed.daemon.enabled=true (run `opskit daemon install` to enable background daemon)")
	}
	renderJoinSecretHints(w, rep)
}

func renderJoinSecretHints(w io.Writer, rep fleet.JoinReport) {
	if len(rep.RequiredSecrets) > 0 {
		fmt.Fprintln(w, "  Required secret hints:")
		for _, s := range rep.RequiredSecrets {
			if s.RefExample != "" {
				fmt.Fprintf(w, "    - %s: %s (e.g. %s)\n", s.Key, s.Hint, s.RefExample)
			} else {
				fmt.Fprintf(w, "    - %s: %s\n", s.Key, s.Hint)
			}
		}
	}
	if len(rep.SecretChecks) > 0 {
		fmt.Fprintln(w, "  Secret readiness (equip check):")
		for _, sc := range rep.SecretChecks {
			status := "ok"
			if !sc.OK {
				if !sc.Configured {
					status = "missing"
				} else {
					status = "unmet"
				}
			}
			line := fmt.Sprintf("    - [%-7s] %s", status, sc.Key)
			if sc.Ref != "" {
				line += fmt.Sprintf(" (%s)", sc.Ref)
			}
			if sc.Error != "" {
				line += fmt.Sprintf(": %s", sc.Error)
			}
			if !sc.OK && sc.Hint != "" {
				line += fmt.Sprintf(" — hint: %s", sc.Hint)
			}
			fmt.Fprintln(w, line)
		}
	}
}

func formatMCPSummary(spec formats.MCPServerSpec) string {
	var parts []string
	if spec.Command != "" {
		parts = append(parts, fmt.Sprintf("command=%q", spec.Command))
		parts = append(parts, fmt.Sprintf("args=%v", spec.Args))
	}
	if spec.URL != "" {
		parts = append(parts, fmt.Sprintf("url=%q", spec.URL))
	}
	parts = append(parts, fmt.Sprintf("env_refs=%s", formatEnvRefs(spec.EnvRefs)))
	return strings.Join(parts, " ")
}

func formatEnvRefs(envRefs map[string]string) string {
	if len(envRefs) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(envRefs))
	for k := range envRefs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, k+"="+envRefs[k])
	}
	return "{" + strings.Join(pairs, ", ") + "}"
}

func renderPendingMCPs(w io.Writer, diffs []fleet.MCPDiff) {
	if len(diffs) == 0 {
		return
	}
	fmt.Fprintln(w, "Pending executable MCP server approvals:")
	for _, d := range diffs {
		ovPrefix := ""
		if d.Overlay != "" {
			ovPrefix = d.Overlay + "/"
		}
		if d.Existing != nil {
			fmt.Fprintf(w, "  - %s%s (%s):\n      existing: %s\n      incoming: %s\n",
				ovPrefix, d.Name, d.Action, formatMCPSummary(*d.Existing), formatMCPSummary(d.Incoming))
		} else {
			fmt.Fprintf(w, "  - %s%s (%s): %s\n",
				ovPrefix, d.Name, d.Action, formatMCPSummary(d.Incoming))
		}
	}
}

func promptMCPApproval(stdin io.Reader, stdout, stderr io.Writer, pending []fleet.MCPDiff) bool {
	renderPendingMCPs(stderr, pending)
	fmt.Fprint(stderr, "Approve adding/updating these executable MCP commands? [y/N]: ")
	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return false
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes"
}
