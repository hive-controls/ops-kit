// Package enroll manages repository enrollment (.opskit.yaml) and machine-global
// profile configuration (<config-dir>/profile.yaml) with schema validation, atomic CAS
// writes, and comment-preserving YAML patching.
package enroll

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/proctree"
)

const defaultOpskitProfile = "standard"

// EnrollOptions configures repository enrollment in .opskit.yaml.
type EnrollOptions struct {
	Profile    string
	PublicRepo bool
	Packs      []string
	Force      bool
	BackupDir  string
}

// EnrollRepo writes a schema-validated <repoRoot>/.opskit.yaml using atomicfile.WriteAtomic.
// It refuses to overwrite an existing .opskit.yaml unless opts.Force is true.
func EnrollRepo(repoRoot string, opts EnrollOptions) (string, error) {
	root := strings.TrimSpace(repoRoot)
	if root == "" {
		return "", fmt.Errorf("enroll repo: repoRoot must not be empty")
	}
	info, err := os.Stat(root)
	if err != nil {
		return "", fmt.Errorf("enroll repo %s: %w", root, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("enroll repo: %s is not a directory", root)
	}

	target := filepath.Join(root, ".opskit.yaml")
	snap, err := atomicfile.ReadSnapshot(target)
	if err != nil {
		return "", fmt.Errorf("enroll repo: %w", err)
	}
	if snap.Exists && !opts.Force {
		return "", fmt.Errorf("enroll repo: %s already exists (set Force to overwrite)", target)
	}

	profile := strings.TrimSpace(opts.Profile)
	if profile == "" {
		profile = defaultOpskitProfile
	}

	var packs []string
	if len(opts.Packs) > 0 {
		packs = slices.Clone(opts.Packs)
	}

	cfg := formats.OpskitConfig{
		Version:    1,
		Profile:    profile,
		PublicRepo: opts.PublicRepo,
		Packs:      packs,
	}
	if opts.PublicRepo {
		// Rules go to untracked local files from the first sync, so no tracked file takes private text.
		cfg.Projection = "local"
	}
	data, err := encodeYAML(cfg)
	if err != nil {
		return "", fmt.Errorf("enroll repo: encode .opskit.yaml: %w", err)
	}
	if _, err := formats.LoadOpskitYAML(data); err != nil {
		return "", fmt.Errorf("enroll repo: %w", err)
	}

	maxBackups := 0
	if strings.TrimSpace(opts.BackupDir) != "" {
		maxBackups = atomicfile.DefaultMaxBackups
	}
	writeOpts := atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
		Backup:         opts.Force && snap.Exists,
		BackupDir:      opts.BackupDir,
		MaxBackups:     maxBackups,
	}
	if err := atomicfile.WriteAtomic(target, data, 0o644, writeOpts); err != nil {
		return "", fmt.Errorf("enroll repo: write %s: %w", target, err)
	}
	return target, nil
}

// ProfileService manages machine-global <config-dir>/profile.yaml.
type ProfileService struct {
	resolver        paths.Resolver
	isAgentAncestor func() (bool, string)
}

// NewProfileService constructs a ProfileService backed by resolver.
// A zero-value Resolver defaults to paths.Default().
func NewProfileService(resolver paths.Resolver) *ProfileService {
	if resolver.GOOS == "" && resolver.HomeDir == nil && resolver.LookupEnv == nil {
		resolver = paths.Default()
	}
	return &ProfileService{
		resolver:        resolver,
		isAgentAncestor: defaultIsAgentAncestor,
	}
}

func defaultIsAgentAncestor() (bool, string) {
	chain, err := proctree.InspectAncestry()
	if err != nil {
		return true, fmt.Sprintf("process ancestry check failed: %v", err)
	}
	return proctree.IsAgentAncestor(chain)
}

func (s *ProfileService) backupDir() (string, int) {
	dataDir, err := s.resolver.DataDir()
	if err != nil || strings.TrimSpace(dataDir) == "" {
		return "", 0
	}
	return filepath.Join(dataDir, "backups"), atomicfile.DefaultMaxBackups
}

// InitProfile creates <config-dir>/profile.yaml with Version 1, defaultProfile (default "standard"),
// and the default opskit MCP entry. Refuses overwrite unless force is true.
func (s *ProfileService) InitProfile(defaultProfile string, force bool) (string, error) {
	profilePath, err := s.resolver.ProfilePath()
	if err != nil {
		return "", fmt.Errorf("init profile: %w", err)
	}

	snap, err := atomicfile.ReadSnapshot(profilePath)
	if err != nil {
		return "", fmt.Errorf("init profile: %w", err)
	}
	if snap.Exists && !force {
		return "", fmt.Errorf("init profile: %s already exists (set force to overwrite)", profilePath)
	}

	prof := strings.TrimSpace(defaultProfile)
	if prof == "" {
		prof = defaultOpskitProfile
	}

	cfg := formats.ProfileConfig{
		Version:        1,
		DefaultProfile: prof,
		MCPs: map[string]formats.MCPServerSpec{
			"opskit": {
				Command: "opskit",
				Args:    []string{"mcp"},
			},
		},
	}
	data, err := encodeYAML(cfg)
	if err != nil {
		return "", fmt.Errorf("init profile: encode profile.yaml: %w", err)
	}
	if _, err := formats.LoadProfileYAML(data); err != nil {
		return "", fmt.Errorf("init profile: %w", err)
	}

	backupDir, maxBackups := s.backupDir()
	writeOpts := atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
		Backup:         force && snap.Exists,
		BackupDir:      backupDir,
		MaxBackups:     maxBackups,
	}
	if err := atomicfile.WriteAtomic(profilePath, data, 0o600, writeOpts); err != nil {
		return "", fmt.Errorf("init profile: write %s: %w", profilePath, err)
	}
	return profilePath, nil
}

// LoadProfile reads, validates, and returns the machine-global profile.yaml and its path.
func (s *ProfileService) LoadProfile() (formats.ProfileConfig, string, error) {
	profilePath, err := s.resolver.ProfilePath()
	if err != nil {
		return formats.ProfileConfig{}, "", fmt.Errorf("load profile: %w", err)
	}
	data, err := os.ReadFile(profilePath)
	if err != nil {
		return formats.ProfileConfig{}, profilePath, fmt.Errorf("load profile %s: %w", profilePath, err)
	}
	cfg, err := formats.LoadProfileYAML(data)
	if err != nil {
		return formats.ProfileConfig{}, profilePath, fmt.Errorf("load profile %s: %w", profilePath, err)
	}
	return cfg, profilePath, nil
}

// SetHarness updates one harness entry in profile.yaml via surgical YAML patching,
// preserving existing comments and validating against profile.schema.json.
func (s *ProfileService) SetHarness(name string, enabled bool, configPath string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return fmt.Errorf("set harness: name must not be empty")
	}
	pref := formats.HarnessPref{
		Enabled:    enabled,
		ConfigPath: strings.TrimSpace(configPath),
	}
	return s.patchProfileSection("harnesses", trimmed, pref)
}

// SetMCP updates one MCP entry under mcps in profile.yaml via surgical YAML patching,
// preserving existing comments and validating against profile.schema.json.
func (s *ProfileService) SetMCP(name string, spec formats.MCPServerSpec) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return fmt.Errorf("set mcp: name must not be empty")
	}
	return s.patchProfileSection("mcps", trimmed, spec)
}

// RegisterOverlay upserts one OverlaySpec entry under overlays in profile.yaml via surgical YAML
// patching, preserving existing comments, existing trusted_adopt_rules: true, and validating against
// profile.schema.json. Unguarded attempts to grant trusted_adopt_rules: true are rejected; callers
// must use SetOverlayTrust.
func (s *ProfileService) RegisterOverlay(ov formats.OverlaySpec) (string, error) {
	ov.Name = strings.TrimSpace(ov.Name)
	ov.Path = strings.TrimSpace(ov.Path)
	if ov.Name == "" || ov.Path == "" {
		return "", fmt.Errorf("register overlay: name and path must not be empty")
	}
	profilePath, err := s.resolver.ProfilePath()
	if err != nil {
		return "", fmt.Errorf("register overlay: %w", err)
	}
	snap, err := atomicfile.ReadSnapshot(profilePath)
	if err != nil {
		return "", fmt.Errorf("register overlay: %w", err)
	}
	if !snap.Exists {
		return "", fmt.Errorf("register overlay %s: %w", profilePath, os.ErrNotExist)
	}
	cfg, err := formats.LoadProfileYAML(snap.Bytes)
	if err != nil {
		return "", fmt.Errorf("register overlay %s: %w", profilePath, err)
	}

	var existingTrusted bool
	for _, existing := range cfg.Overlays {
		if existing.Name == ov.Name {
			existingTrusted = existing.TrustedAdoptRules
			break
		}
	}
	if ov.TrustedAdoptRules && !existingTrusted {
		return "", fmt.Errorf("register overlay %q: cannot grant trusted_adopt_rules via RegisterOverlay; use SetOverlayTrust from an interactive terminal", ov.Name)
	}

	patched, err := formats.UpsertYAMLSequenceItemByKey(snap.Bytes, nil, "overlays", "name", ov.Name, ov, []string{"name", "path", "enabled"})
	if err != nil {
		return "", fmt.Errorf("register overlay %s: %w", profilePath, err)
	}
	if _, err := formats.LoadProfileYAML(patched); err != nil {
		return "", fmt.Errorf("register overlay %s: %w", profilePath, err)
	}
	if err := s.writePatchedProfile(profilePath, snap, patched); err != nil {
		return "", fmt.Errorf("register overlay %s: %w", profilePath, err)
	}
	return profilePath, nil
}

// SetOverlayTrust grants or revokes trusted_adopt_rules for a registered overlay in profile.yaml.
// Granting trust (trusted == true) fails closed unless interactiveTTY is true and no agent
// harness process is detected in the caller's process ancestry.
func (s *ProfileService) SetOverlayTrust(name string, trusted bool, interactiveTTY bool) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("set overlay trust: name must not be empty")
	}
	if trusted {
		if !interactiveTTY {
			return "", fmt.Errorf("set overlay trust %q: standard input is not a terminal. %s", trimmed, proctree.HumanTerminalAdvice)
		}
		checkAgent := s.isAgentAncestor
		if checkAgent == nil {
			checkAgent = defaultIsAgentAncestor
		}
		if isAgent, who := checkAgent(); isAgent {
			return "", fmt.Errorf("set overlay trust %q: refused: it runs under the agent program %q. %s", trimmed, who, proctree.HumanTerminalAdvice)
		}
	}

	profilePath, err := s.resolver.ProfilePath()
	if err != nil {
		return "", fmt.Errorf("set overlay trust: %w", err)
	}
	snap, err := atomicfile.ReadSnapshot(profilePath)
	if err != nil {
		return "", fmt.Errorf("set overlay trust: %w", err)
	}
	if !snap.Exists {
		return "", fmt.Errorf("set overlay trust %s: %w", profilePath, os.ErrNotExist)
	}
	cfg, err := formats.LoadProfileYAML(snap.Bytes)
	if err != nil {
		return "", fmt.Errorf("set overlay trust %s: %w", profilePath, err)
	}

	var existing *formats.OverlaySpec
	for i := range cfg.Overlays {
		if cfg.Overlays[i].Name == trimmed {
			existing = &cfg.Overlays[i]
			break
		}
	}
	if existing == nil {
		return "", fmt.Errorf("set overlay trust: overlay %q not found in %s", trimmed, profilePath)
	}

	updated := formats.OverlaySpec{
		Name:              existing.Name,
		Path:              existing.Path,
		Enabled:           existing.Enabled,
		TrustedAdoptRules: trusted,
	}
	patched, err := formats.UpsertYAMLSequenceItemByKey(
		snap.Bytes,
		nil,
		"overlays",
		"name",
		trimmed,
		updated,
		[]string{"name", "path", "enabled", "trusted_adopt_rules"},
	)
	if err != nil {
		return "", fmt.Errorf("set overlay trust %s: %w", profilePath, err)
	}
	if _, err := formats.LoadProfileYAML(patched); err != nil {
		return "", fmt.Errorf("set overlay trust %s: %w", profilePath, err)
	}
	if err := s.writePatchedProfile(profilePath, snap, patched); err != nil {
		return "", fmt.Errorf("set overlay trust %s: %w", profilePath, err)
	}
	return profilePath, nil
}

func (s *ProfileService) patchProfileSection(section, key string, val any) error {
	profilePath, err := s.resolver.ProfilePath()
	if err != nil {
		return fmt.Errorf("update profile: %w", err)
	}
	snap, err := atomicfile.ReadSnapshot(profilePath)
	if err != nil {
		return fmt.Errorf("update profile: %w", err)
	}
	if !snap.Exists {
		return fmt.Errorf("update profile %s: %w", profilePath, os.ErrNotExist)
	}

	patched, err := formats.PatchYAML(snap.Bytes, []string{section}, map[string]any{key: val}, nil)
	if err != nil {
		return fmt.Errorf("update profile %s: %w", profilePath, err)
	}
	if _, err := formats.LoadProfileYAML(patched); err != nil {
		return fmt.Errorf("update profile %s: %w", profilePath, err)
	}
	if err := s.writePatchedProfile(profilePath, snap, patched); err != nil {
		return fmt.Errorf("update profile %s: %w", profilePath, err)
	}
	return nil
}

func (s *ProfileService) writePatchedProfile(profilePath string, snap atomicfile.Snapshot, patched []byte) error {
	if bytes.Equal(snap.Bytes, patched) {
		return nil
	}
	backupDir, maxBackups := s.backupDir()
	writeOpts := atomicfile.WriteOptions{
		CheckCAS:       true,
		ExpectedSHA256: snap.SHA256,
		Backup:         true,
		BackupDir:      backupDir,
		MaxBackups:     maxBackups,
	}
	return atomicfile.WriteAtomic(profilePath, patched, 0, writeOpts)
}

func encodeYAML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
