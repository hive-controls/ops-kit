package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/secrets"
)

func runEquip(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: opskit equip <check|secret> [flags]")
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, "usage: opskit equip <check|secret> [flags]")
		return 0
	case "check":
		fs := flag.NewFlagSet("equip check", flag.ContinueOnError)
		fs.SetOutput(stderr)
		equipFlag := fs.String("equip", "", "path to equip.yaml")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		equipPath := *equipFlag
		if equipPath == "" {
			var err error
			equipPath, err = paths.Default().EquipPath()
			if err != nil {
				fmt.Fprintf(stderr, "opskit equip check: %v\n", err)
				return 1
			}
		}
		raw, err := os.ReadFile(equipPath)
		if err != nil {
			if os.IsNotExist(err) && strings.TrimSpace(*equipFlag) == "" {
				fmt.Fprintf(stdout, "standalone offline mode: no equip.yaml configured (%s)\n", equipPath)
				return 0
			}
			fmt.Fprintf(stderr, "opskit equip check: read %s: %v\n", equipPath, err)
			return 1
		}
		cfg, err := formats.LoadEquipYAML(raw)
		if err != nil {
			fmt.Fprintf(stderr, "opskit equip check: %v\n", err)
			return 1
		}
		results := secrets.NewRegistryWithEquipSecrets(cfg.Secrets).CheckAll(context.Background(), cfg.Secrets)
		unmet := 0
		for _, r := range results {
			fmt.Fprintf(stdout, "%-8s %-20s %s", r.State, r.Name, r.Ref)
			if r.Reason != "" {
				fmt.Fprintf(stdout, " (%s)", r.Reason)
			}
			fmt.Fprintln(stdout)
			if r.State == secrets.StateUnmet {
				unmet++
			}
		}
		if unmet > 0 {
			return 1
		}
		return 0

	case "secret":
		fs := flag.NewFlagSet("equip secret", flag.ContinueOnError)
		fs.SetOutput(stderr)
		equipFlag := fs.String("equip", "", "path to equip.yaml")
		subArgs := args[1:]
		var positional []string
		for len(subArgs) > 0 && !strings.HasPrefix(subArgs[0], "-") {
			positional = append(positional, subArgs[0])
			subArgs = subArgs[1:]
		}
		if err := fs.Parse(subArgs); err != nil {
			return 2
		}
		positional = append(positional, fs.Args()...)
		if len(positional) != 2 {
			fmt.Fprintln(stderr, "usage: opskit equip secret <NAME> <REF> [--equip <path>]")
			return 2
		}
		name := strings.TrimSpace(positional[0])
		ref := strings.TrimSpace(positional[1])
		if name == "" || ref == "" {
			fmt.Fprintln(stderr, "usage: opskit equip secret <NAME> <REF> [--equip <path>]")
			return 2
		}

		equipPath := strings.TrimSpace(*equipFlag)
		if equipPath == "" {
			var err error
			equipPath, err = paths.Default().EquipPath()
			if err != nil {
				fmt.Fprintf(stderr, "opskit equip secret: %v\n", err)
				return 1
			}
		}

		snap, err := atomicfile.ReadSnapshot(equipPath)
		if err != nil {
			fmt.Fprintf(stderr, "opskit equip secret: read %s: %v\n", equipPath, err)
			return 1
		}
		src := snap.Bytes
		if snap.Exists && len(strings.TrimSpace(string(src))) > 0 {
			if _, err := formats.LoadEquipYAML(src); err != nil {
				fmt.Fprintf(stderr, "opskit equip secret: existing %s invalid: %v\n", equipPath, err)
				return 1
			}
		} else {
			src = []byte("version: 1\nsecrets: {}\n")
		}

		updated, err := formats.PatchYAML(src, []string{"secrets"}, map[string]any{name: ref}, nil)
		if err != nil {
			fmt.Fprintf(stderr, "opskit equip secret: patch %s: %v\n", equipPath, err)
			return 1
		}
		if _, err := formats.LoadEquipYAML(updated); err != nil {
			fmt.Fprintf(stderr, "opskit equip secret: %v\n", err)
			return 2
		}
		var backupDir string
		var maxBackups int
		if dataDir, dErr := paths.Default().DataDir(); dErr == nil && strings.TrimSpace(dataDir) != "" {
			backupDir = filepath.Join(dataDir, "backups")
			maxBackups = atomicfile.DefaultMaxBackups
		}
		if err := atomicfile.WriteAtomic(equipPath, updated, 0o600, atomicfile.WriteOptions{
			CheckCAS:       true,
			ExpectedSHA256: snap.SHA256,
			Backup:         true,
			BackupDir:      backupDir,
			MaxBackups:     maxBackups,
		}); err != nil {
			fmt.Fprintf(stderr, "opskit equip secret: write %s: %v\n", equipPath, err)
			return 1
		}
		fmt.Fprintf(stdout, "updated secret %s in %s\n", name, equipPath)
		return 0

	default:
		fmt.Fprintln(stderr, "usage: opskit equip <check|secret> [flags]")
		return 2
	}
}

func runExecEnv(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("exec-env", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var secretNames stringSliceFlag
	equipFlag := fs.String("equip", "", "path to equip.yaml")
	fs.Var(&secretNames, "secret", "secret name in equip.yaml to inject into child process memory (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		fmt.Fprintln(stderr, "usage: opskit exec-env [--equip <path>] [--secret KEY ...] -- <command> [args...]")
		return 2
	}

	env := os.Environ()
	if len(secretNames) > 0 {
		refs, err := resolveExecEnvSecretRefs(strings.TrimSpace(*equipFlag), secretNames)
		if err != nil {
			fmt.Fprintf(stderr, "opskit exec-env: %v\n", err)
			return 1
		}
		reg := loadSecretRegistry(paths.Default(), strings.TrimSpace(*equipFlag))
		ctx := context.Background()
		for _, name := range secretNames {
			val, err := reg.Resolve(ctx, refs[name])
			if err != nil {
				fmt.Fprintf(stderr, "opskit exec-env: resolve %s: %v\n", name, err)
				return 1
			}
			env = setEnvDedup(env, name, val, runtime.GOOS == "windows")
		}
	}

	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(stderr, "opskit exec-env: %v\n", err)
		return 1
	}
	return 0
}

func resolveExecEnvSecretRefs(explicitEquipPath string, secretNames []string) (map[string]string, error) {
	resolver := paths.Default()
	equipSecrets := map[string]string{}

	equipPath := explicitEquipPath
	if equipPath != "" {
		raw, err := os.ReadFile(equipPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", equipPath, err)
		}
		cfg, err := formats.LoadEquipYAML(raw)
		if err != nil {
			return nil, err
		}
		if cfg.Secrets != nil {
			equipSecrets = cfg.Secrets
		}
	} else if p, err := resolver.EquipPath(); err == nil {
		raw, err := os.ReadFile(p)
		if err == nil {
			cfg, err := formats.LoadEquipYAML(raw)
			if err != nil {
				return nil, fmt.Errorf("load %s: %w", p, err)
			}
			if cfg.Secrets != nil {
				equipSecrets = cfg.Secrets
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
	}

	out := make(map[string]string, len(secretNames))
	var needFallback []string
	for _, name := range secretNames {
		if ref, ok := equipSecrets[name]; ok {
			out[name] = ref
		} else {
			needFallback = append(needFallback, name)
		}
	}
	if len(needFallback) == 0 {
		return out, nil
	}

	var profileRefs map[string]string
	var profileConflicts map[string]bool
	if profilePath, err := resolver.ProfilePath(); err == nil {
		raw, err := os.ReadFile(profilePath)
		if err == nil {
			cfg, err := formats.LoadProfileYAML(raw)
			if err != nil {
				return nil, fmt.Errorf("load %s: %w", profilePath, err)
			}
			profileRefs, profileConflicts = collectMCPEnvRefs(cfg.MCPs)
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("read %s: %w", profilePath, err)
		}
	}

	var repoRefs map[string]string
	var repoConflicts map[string]bool
	if wd, err := os.Getwd(); err == nil {
		if repoRoot, ok := findRepoRoot(wd); ok {
			opskitPath := filepath.Join(repoRoot, ".opskit.yaml")
			raw, err := os.ReadFile(opskitPath)
			if err == nil {
				cfg, err := formats.LoadOpskitYAML(raw)
				if err != nil {
					return nil, fmt.Errorf("load %s: %w", opskitPath, err)
				}
				repoRefs, repoConflicts = collectMCPEnvRefs(cfg.MCPs)
			} else if !os.IsNotExist(err) {
				return nil, fmt.Errorf("read %s: %w", opskitPath, err)
			}
		}
	}

	for _, name := range needFallback {
		if profileConflicts[name] {
			return nil, fmt.Errorf("secret %q has conflicting env_refs in profile.yaml; declare it explicitly via `opskit equip secret %s <REF>`", name, name)
		}
		if ref, ok := profileRefs[name]; ok {
			out[name] = ref
			continue
		}
		if repoConflicts[name] {
			return nil, fmt.Errorf("secret %q has conflicting env_refs in .opskit.yaml; declare it explicitly via `opskit equip secret %s <REF>`", name, name)
		}
		if ref, ok := repoRefs[name]; ok {
			out[name] = ref
			continue
		}
		return nil, fmt.Errorf("secret %q not declared in equip.yaml or profile/repo env_refs", name)
	}
	return out, nil
}

func collectMCPEnvRefs(mcps map[string]formats.MCPServerSpec) (map[string]string, map[string]bool) {
	refs := make(map[string]string)
	conflicts := make(map[string]bool)
	if len(mcps) == 0 {
		return refs, conflicts
	}
	mcpNames := make([]string, 0, len(mcps))
	for name := range mcps {
		mcpNames = append(mcpNames, name)
	}
	sort.Strings(mcpNames)
	for _, mcpName := range mcpNames {
		spec := mcps[mcpName]
		for k, v := range spec.EnvRefs {
			key := strings.TrimSpace(k)
			val := strings.TrimSpace(v)
			if key == "" || val == "" {
				continue
			}
			if prev, exists := refs[key]; exists && prev != val {
				conflicts[key] = true
				continue
			}
			refs[key] = val
		}
	}
	return refs, conflicts
}

func setEnvDedup(env []string, key, val string, caseInsensitive bool) []string {
	match := func(existingKey string) bool {
		if caseInsensitive {
			return strings.EqualFold(existingKey, key)
		}
		return existingKey == key
	}
	out := make([]string, 0, len(env)+1)
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq > 0 && match(entry[:eq]) {
			continue
		}
		out = append(out, entry)
	}
	return append(out, key+"="+val)
}
