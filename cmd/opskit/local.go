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

	"github.com/hive-controls/ops-kit/content"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/syncer"
)

type localAddReport struct {
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	Fleet       bool   `json:"fleet"`
	Overlay     string `json:"overlay,omitempty"`
	Slug        string `json:"slug,omitempty"`
	Synced      bool   `json:"synced"`
	SyncApplied int    `json:"sync_applied"`
}

func runLocal(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: opskit local add <rule|skill|agent> <name> [--fleet] [--overlay <name>] [--repo <dir>] [--force] [--no-sync] [--json]")
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "usage: opskit local add <rule|skill|agent> <name> [--fleet] [--overlay <name>] [--repo <dir>] [--force] [--no-sync] [--json]")
		return 0
	case "add":
		return runLocalAdd(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "opskit local: unknown subcommand %q\n", args[0])
		fmt.Fprintln(stderr, "usage: opskit local add <rule|skill|agent> <name> [--fleet] [--overlay <name>] [--repo <dir>] [--force] [--no-sync] [--json]")
		return 2
	}
}

func runLocalAdd(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindLocalAdd, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("local add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fleetFlag := fs.Bool("fleet", false, "scaffold into <overlay>/repos/<slug>/ instead of .opskit/local-*")
	overlayFlag := fs.String("overlay", "", "target overlay name when --fleet is set (defaults to first enabled overlay)")
	repoFlag := fs.String("repo", "", "repository root (defaults to detected repo root)")
	forceFlag := fs.Bool("force", false, "overwrite existing target file with 0600 backup")
	noSyncFlag := fs.Bool("no-sync", false, "skip running opskit sync after scaffolding")
	jsonFlag := fs.Bool("json", false, "output JSON")

	positional, parseExit := parseInterleavedFlags(fs, args)
	if parseExit != 0 {
		return env.fail(parseExit, errCodeUsage, "invalid flags", "run the command with --help for its flags")
	}
	env.bind(*jsonFlag)
	if len(positional) != 2 {
		fmt.Fprintln(stderr, "usage: opskit local add <rule|skill|agent> <name> [--fleet] [--overlay <name>] [--repo <dir>] [--force] [--no-sync] [--json]")
		return 2
	}

	kind := strings.TrimSpace(positional[0])
	if kind != "rule" && kind != "skill" && kind != "agent" {
		fmt.Fprintf(stderr, "opskit local add: invalid kind %q (must be \"rule\", \"skill\", or \"agent\")\n", positional[0])
		return 2
	}
	name := positional[1]
	if err := validateLocalName(kind, name); err != nil {
		fmt.Fprintf(stderr, "opskit local add: %v\n", err)
		return 2
	}
	if strings.TrimSpace(*overlayFlag) != "" && !*fleetFlag {
		fmt.Fprintln(stderr, "opskit local add: --overlay requires --fleet")
		return 2
	}

	repoRoot, exitCode := resolveRequiredRepoRoot(*repoFlag, stderr)
	if exitCode != 0 {
		return exitCode
	}

	ctx := context.Background()
	resolver := paths.Default()

	containRoot := repoRoot
	var targetPath, overlayName, slug string
	if *fleetFlag {
		var slugErr error
		slug, slugErr = repos.ResolveProjectSlug(ctx, repoRoot, "")
		if slugErr != nil {
			fmt.Fprintf(stderr, "opskit local add: could not identify repository %s; nothing was written: %v\n", repoRoot, slugErr)
			return 1
		}
		if !repos.IsSafeSlug(slug) {
			fmt.Fprintf(stderr, "opskit local add: could not resolve safe repository slug for %s\n", repoRoot)
			return 1
		}
		ov, err := resolveTargetOverlay(resolver, *overlayFlag)
		if err != nil {
			fmt.Fprintf(stderr, "opskit local add: %v\n", err)
			return 1
		}
		containRoot = ov.Root
		overlayName = ov.Name
		switch kind {
		case "rule":
			targetPath = filepath.Join(ov.Root, "repos", slug, "rules", name+".md")
		case "skill":
			targetPath = filepath.Join(ov.Root, "repos", slug, "skills", name, "SKILL.md")
		case "agent":
			targetPath = filepath.Join(ov.Root, "repos", slug, "agents", name+".md")
		}
	} else {
		switch kind {
		case "rule":
			targetPath = filepath.Join(repoRoot, ".opskit", "local-rules", name+".md")
		case "skill":
			targetPath = filepath.Join(repoRoot, ".opskit", "local-skills", name, "SKILL.md")
		case "agent":
			targetPath = filepath.Join(repoRoot, ".opskit", "local-agents", name+".md")
		}
	}

	if err := writeLocalTemplate(resolver, containRoot, targetPath, renderLocalTemplate(kind, name), *forceFlag); err != nil {
		fmt.Fprintf(stderr, "opskit local add: %v\n", err)
		return 1
	}

	rep := localAddReport{
		Kind:    kind,
		Name:    name,
		Path:    targetPath,
		Fleet:   *fleetFlag,
		Overlay: overlayName,
		Slug:    slug,
	}

	if !*noSyncFlag {
		homeDir, err := resolver.Home()
		if err != nil {
			fmt.Fprintf(stderr, "opskit local add: resolve home: %v\n", err)
			return 1
		}
		engine := syncer.NewEngine(defaultAdapters(), resolver, syncer.NewFileLedgerStore())
		syncRes, err := engine.Apply(ctx, syncer.Options{
			RepoRoot: repoRoot,
			HomeDir:  homeDir,
			RepoOnly: true,
		})
		if err != nil {
			fmt.Fprintf(stderr, "opskit local add: sync after adding %s: %v\n", targetPath, err)
			return 1
		}
		for _, it := range syncRes.Items {
			if it.Action == syncer.ActionConflictCAS {
				fmt.Fprintf(stderr, "opskit local add: sync conflict on %s: %s\n", it.LockKey, it.Reason)
				return 1
			}
		}
		if syncRes.Refused > 0 {
			return reportRefusals(env, stderr, "opskit local add", syncRes.Items)
		}
		rep.Synced = true
		rep.SyncApplied = syncRes.Applied + syncRes.Healed
	}

	if *jsonFlag {
		env.payload(kindLocalAdd, rep)
		return 0
	}

	if rep.Synced {
		fmt.Fprintf(stdout, "added %s %q at %s (synced, applied=%d)\n", rep.Kind, rep.Name, rep.Path, rep.SyncApplied)
	} else {
		fmt.Fprintf(stdout, "added %s %q at %s (sync skipped)\n", rep.Kind, rep.Name, rep.Path)
	}
	return 0
}

func parseInterleavedFlags(fs *flag.FlagSet, args []string) ([]string, int) {
	var positional []string
	sub := args
	for len(sub) > 0 {
		if sub[0] == "--" {
			positional = append(positional, sub[1:]...)
			break
		}
		if strings.HasPrefix(sub[0], "-") {
			if err := fs.Parse(sub); err != nil {
				return nil, 2
			}
			sub = fs.Args()
			continue
		}
		positional = append(positional, sub[0])
		sub = sub[1:]
	}
	return positional, 0
}

func validateLocalName(kind, name string) error {
	if err := formats.ValidateSafeKebabID(kind, name); err != nil {
		return err
	}
	if err := harness.ValidateSkillName(name); err != nil {
		return err
	}
	switch kind {
	case "skill":
		coreSkills, err := content.LoadSkills()
		if err != nil {
			return fmt.Errorf("load core skills: %w", err)
		}
		for _, sk := range coreSkills {
			if sk.Name == name {
				return fmt.Errorf("skill %q collides with built-in core skill", name)
			}
		}
	case "agent":
		if content.IsReservedAgentName(name) {
			return fmt.Errorf("agent %q collides with reserved built-in agent", name)
		}
	}
	return nil
}

func resolveRequiredRepoRoot(repoFlag string, stderr io.Writer) (string, int) {
	trimmed := strings.TrimSpace(repoFlag)
	if trimmed != "" {
		info, err := os.Stat(trimmed)
		if err != nil {
			fmt.Fprintf(stderr, "opskit local add: invalid --repo %q: %v\n", trimmed, err)
			return "", 2
		}
		if !info.IsDir() {
			fmt.Fprintf(stderr, "opskit local add: invalid --repo %q: not a directory\n", trimmed)
			return "", 2
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			fmt.Fprintf(stderr, "opskit local add: resolve --repo %q: %v\n", trimmed, err)
			return "", 1
		}
		return abs, 0
	}
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(stderr, "opskit local add: %v\n", err)
		return "", 1
	}
	found, ok := findRepoRoot(wd)
	if !ok {
		fmt.Fprintln(stderr, "opskit local add: not inside a repository (pass --repo <dir>)")
		return "", 2
	}
	return found, 0
}

func resolveTargetOverlay(resolver paths.Resolver, wantedName string) (overlay.Overlay, error) {
	profPath, err := resolver.ProfilePath()
	if err != nil {
		return overlay.Overlay{}, fmt.Errorf("resolve profile.yaml: %w", err)
	}
	if err := paths.RejectSymlinks(filepath.Dir(profPath), profPath); err != nil {
		return overlay.Overlay{}, err
	}
	raw, err := os.ReadFile(profPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return overlay.Overlay{}, fmt.Errorf("--fleet requires an enabled overlay in %s (file not found)", profPath)
		}
		return overlay.Overlay{}, fmt.Errorf("read %s: %w", profPath, err)
	}
	profCfg, err := formats.LoadProfileYAML(raw)
	if err != nil {
		return overlay.Overlay{}, fmt.Errorf("parse %s: %w", profPath, err)
	}
	overlays, err := overlay.ResolveOverlays(resolver, profCfg)
	if err != nil {
		return overlay.Overlay{}, fmt.Errorf("resolve overlays: %w", err)
	}
	if len(overlays) == 0 {
		return overlay.Overlay{}, fmt.Errorf("no enabled overlays configured in %s", profPath)
	}
	want := strings.TrimSpace(wantedName)
	if want == "" {
		return overlays[0], nil
	}
	for _, ov := range overlays {
		if ov.Name == want {
			return ov, nil
		}
	}
	return overlay.Overlay{}, fmt.Errorf("overlay %q not found or not enabled in %s", want, profPath)
}

func writeLocalTemplate(resolver paths.Resolver, containRoot, targetPath, body string, force bool) error {
	if err := paths.RejectSymlinks(containRoot, targetPath); err != nil {
		return err
	}
	if info, err := os.Lstat(targetPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink target %s", targetPath)
		}
		if info.IsDir() {
			return fmt.Errorf("target %s is a directory", targetPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", targetPath, err)
	}

	snap, err := atomicfile.ReadSnapshot(targetPath)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", targetPath, err)
	}
	if snap.Exists && !force {
		return fmt.Errorf("%s already exists (pass --force to overwrite)", targetPath)
	}

	var backupDir string
	if force && snap.Exists {
		dataDir, dErr := resolver.DataDir()
		if dErr != nil {
			return fmt.Errorf("resolve backup data dir: %w", dErr)
		}
		if strings.TrimSpace(dataDir) == "" {
			return fmt.Errorf("resolve backup data dir: empty path")
		}
		backupDir = filepath.Join(dataDir, "backups")
	}

	if err := atomicfile.WriteAtomic(targetPath, []byte(body), 0o644, atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
		Backup:         force && snap.Exists,
		BackupDir:      backupDir,
		MaxBackups:     atomicfile.DefaultMaxBackups,
	}); err != nil {
		return fmt.Errorf("write %s: %w", targetPath, err)
	}
	return nil
}

func renderLocalTemplate(kind, name string) string {
	switch kind {
	case "rule":
		return fmt.Sprintf("# %s\n\nAdd repository-specific guidance here.\n", name)
	case "agent":
		return fmt.Sprintf("---\nname: %s\ndescription: Repository subagent %s.\nmode: subagent\nread_only: true\ntools:\n  - read\n  - search\nmodel_tier: inherit\n---\n\n# %s\n\nDescribe this subagent's role, inspection scope, and output contract.\n", name, name, name)
	default:
		return fmt.Sprintf("---\nname: %s\ndescription: Repository skill %s\n---\n\n# %s\n\nDescribe when to use this skill and the steps to follow.\n", name, name, name)
	}
}
