package daemon

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

const nodeInventoryVersion = 1

// NodeInventory is the read-only workstation state snapshot exposed over GET /v1/inventory.
type NodeInventory struct {
	Version       int                `json:"version"`
	MachineID     string             `json:"machine_id,omitempty"`
	OpskitVersion string             `json:"opskit_version,omitempty"`
	Commit        string             `json:"commit,omitempty"`
	OS            string             `json:"os"`
	Arch          string             `json:"arch"`
	UpdateCheck   *UpdateCheckState  `json:"update_check,omitempty"`
	Overlays      []OverlayInventory `json:"overlays,omitempty"`
	Repos         []RepoInventory    `json:"repos,omitempty"`
	CollectedAt   string             `json:"collected_at"`
}

// OverlayInventory summarizes one overlay declared in profile.yaml without leaking secrets.
type OverlayInventory struct {
	Name              string `json:"name"`
	Path              string `json:"path"`
	Enabled           bool   `json:"enabled"`
	TrustedAdoptRules bool   `json:"trusted_adopt_rules,omitempty"`
	Exists            bool   `json:"exists"`
	HeadCommit        string `json:"head_commit,omitempty"`
}

// RepoInventory summarizes one enrolled repository tracked in <data-dir>/repos.json.
type RepoInventory struct {
	Root       string `json:"root"`
	Slug       string `json:"slug"`
	Projection string `json:"projection,omitempty"`
	PublicRepo bool   `json:"public_repo,omitempty"`
	Exists     bool   `json:"exists"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

// InventoryOptions configures CollectNodeInventory.
type InventoryOptions struct {
	DataDir       string
	ConfigDir     string
	MachineID     string
	OpskitVersion string
	Commit        string
	Resolver      paths.Resolver
	Now           func() time.Time
}

// CollectNodeInventory gathers strictly read-only node inventory telemetry without
// reading secret stores (equip.yaml, providers.yaml, daemon.token, or .env).
func CollectNodeInventory(ctx context.Context, opts InventoryOptions) NodeInventory {
	if ctx == nil {
		ctx = context.Background()
	}
	res := opts.Resolver
	if res.GOOS == "" && res.HomeDir == nil && res.LookupEnv == nil {
		res = paths.Default()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	goos := strings.TrimSpace(res.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}

	dataDir := strings.TrimSpace(opts.DataDir)
	if dataDir == "" {
		if d, err := res.DataDir(); err == nil {
			dataDir = strings.TrimSpace(d)
		}
	}
	configDir := strings.TrimSpace(opts.ConfigDir)
	if configDir == "" {
		if c, err := res.ConfigDir(); err == nil {
			configDir = strings.TrimSpace(c)
		}
	}
	res = bindInventoryResolver(res, dataDir, configDir)

	inv := NodeInventory{
		Version:       nodeInventoryVersion,
		MachineID:     strings.TrimSpace(opts.MachineID),
		OpskitVersion: strings.TrimSpace(opts.OpskitVersion),
		Commit:        strings.TrimSpace(opts.Commit),
		OS:            goos,
		Arch:          runtime.GOARCH,
		CollectedAt:   nowFn().UTC().Format(time.RFC3339),
	}

	if dataDir != "" {
		if st, ok, err := LoadUpdateCheckFor(dataDir, opts.OpskitVersion); err == nil && ok {
			inv.UpdateCheck = &st
		}
		if reg, err := repos.Load(dataDir); err == nil && len(reg.Repos) > 0 {
			inv.Repos = make([]RepoInventory, 0, len(reg.Repos))
			for _, entry := range reg.Repos {
				inv.Repos = append(inv.Repos, RepoInventory{
					Root:       entry.Root,
					Slug:       entry.Slug,
					Projection: entry.Projection,
					PublicRepo: entry.PublicRepo,
					Exists:     isNonSymlinkDir(entry.Root),
					UpdatedAt:  entry.UpdatedAt,
				})
			}
		}
	}

	if configDir != "" {
		if prof, ok := loadInventoryProfile(configDir); ok {
			if inv.MachineID == "" && prof.Cockpit != nil {
				inv.MachineID = strings.TrimSpace(prof.Cockpit.MachineID)
			}
			if len(prof.Overlays) > 0 {
				inv.Overlays = make([]OverlayInventory, 0, len(prof.Overlays))
				for _, ovSpec := range prof.Overlays {
					enabled := ovSpec.Enabled == nil || *ovSpec.Enabled
					resolvedPath, err := overlay.ResolveOverlayRoot(res, ovSpec.Path)
					if err != nil {
						resolvedPath = strings.TrimSpace(ovSpec.Path)
					}
					exists := isNonSymlinkDir(resolvedPath)
					headCommit := ""
					if exists {
						headCommit = readOverlayHeadShort(ctx, resolvedPath)
					}
					inv.Overlays = append(inv.Overlays, OverlayInventory{
						Name:              ovSpec.Name,
						Path:              resolvedPath,
						Enabled:           enabled,
						TrustedAdoptRules: ovSpec.TrustedAdoptRules,
						Exists:            exists,
						HeadCommit:        headCommit,
					})
				}
			}
		}
	}

	return inv
}

func bindInventoryResolver(base paths.Resolver, dataDir, configDir string) paths.Resolver {
	res := base
	if strings.TrimSpace(res.GOOS) == "" {
		res.GOOS = runtime.GOOS
	}
	trimmedData := strings.TrimSpace(dataDir)
	trimmedCfg := strings.TrimSpace(configDir)
	if trimmedData == "" && trimmedCfg == "" {
		return res
	}
	prevLookup := res.LookupEnv
	res.LookupEnv = func(k string) (string, bool) {
		if k == "OPSKIT_CONFIG_DIR" && trimmedCfg != "" {
			return trimmedCfg, true
		}
		if k == "OPSKIT_DATA_DIR" && trimmedData != "" {
			return trimmedData, true
		}
		if prevLookup != nil {
			return prevLookup(k)
		}
		return os.LookupEnv(k)
	}
	return res
}

func loadInventoryProfile(configDir string) (formats.ProfileConfig, bool) {
	if !isNonSymlinkDir(configDir) {
		return formats.ProfileConfig{}, false
	}
	profPath := filepath.Join(configDir, "profile.yaml")
	if err := paths.RejectSymlinks(configDir, profPath); err != nil {
		return formats.ProfileConfig{}, false
	}
	info, err := os.Lstat(profPath)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return formats.ProfileConfig{}, false
	}
	raw, err := os.ReadFile(profPath)
	if err != nil {
		return formats.ProfileConfig{}, false
	}
	prof, err := formats.LoadProfileYAML(raw)
	if err != nil {
		return formats.ProfileConfig{}, false
	}
	return prof, true
}

func isNonSymlinkDir(dir string) bool {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return false
	}
	info, err := os.Lstat(trimmed)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

func readOverlayHeadShort(ctx context.Context, overlayRoot string) string {
	gitMarker := filepath.Join(overlayRoot, ".git")
	info, err := os.Lstat(gitMarker)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return ""
	}
	if err := paths.RejectSymlinks(overlayRoot, gitMarker); err != nil {
		return ""
	}
	subCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(subCtx, "git", "-C", overlayRoot, "rev-parse", "--short", "HEAD")
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
