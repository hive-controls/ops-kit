// Package providers loads, merges, queries, and renders client snippets for
// user-configured providers.yaml catalogs across overlays and machine config.
package providers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// ResolvedModel binds a matched ProviderModelSpec to its owning ProviderSpec.
type ResolvedModel struct {
	Provider formats.ProviderSpec
	Model    formats.ProviderModelSpec
}

// ParseFile parses and schema-validates JSON or YAML providers config bytes.
func ParseFile(raw []byte, hintPath string) (*formats.ProvidersConfig, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty providers config")
	}
	if strings.EqualFold(filepath.Ext(hintPath), ".json") || trimmed[0] == '{' {
		if err := formats.ValidateProvidersJSON(trimmed); err != nil {
			return nil, err
		}
		var cfg formats.ProvidersConfig
		if err := json.Unmarshal(trimmed, &cfg); err != nil {
			return nil, fmt.Errorf("decode JSON providers config: %w", err)
		}
		return &cfg, nil
	}
	cfg, err := formats.LoadProvidersYAML(trimmed)
	if err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Load reads and merges providers.yaml across OPSKIT_PROVIDERS, enabled profile overlays,
// and <config-dir>/providers.yaml (later sources override matching provider names).
// Returns (nil, "", nil) cleanly when no providers file exists.
func Load(resolver paths.Resolver) (*formats.ProvidersConfig, string, error) {
	if resolver.LookupEnv != nil {
		if override, ok := resolver.LookupEnv("OPSKIT_PROVIDERS"); ok && strings.TrimSpace(override) != "" {
			p := strings.TrimSpace(override)
			raw, err := os.ReadFile(p)
			if err != nil {
				return nil, "", fmt.Errorf("read OPSKIT_PROVIDERS %s: %w", p, err)
			}
			cfg, err := ParseFile(raw, p)
			if err != nil {
				return nil, "", fmt.Errorf("load %s: %w", p, err)
			}
			return cfg, "env:" + p, nil
		}
	}

	var ovCfg, cfgLocal *formats.ProvidersConfig

	if profPath, err := resolver.ProfilePath(); err == nil && strings.TrimSpace(profPath) != "" {
		if rawProf, rerr := os.ReadFile(profPath); rerr == nil {
			prof, perr := formats.LoadProfileYAML(rawProf)
			if perr != nil {
				return nil, "", fmt.Errorf("load %s: %w", profPath, perr)
			}
			overlays, oerr := overlay.ResolveOverlays(resolver, prof)
			if oerr != nil {
				return nil, "", oerr
			}
			for _, p := range overlay.ProvidersPaths(overlays) {
				raw, rerr := os.ReadFile(p)
				if rerr != nil {
					return nil, "", fmt.Errorf("read %s: %w", p, rerr)
				}
				parsed, perr := ParseFile(raw, p)
				if perr != nil {
					return nil, "", fmt.Errorf("load %s: %w", p, perr)
				}
				ovCfg = Merge(ovCfg, parsed)
			}
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nil, "", fmt.Errorf("read %s: %w", profPath, rerr)
		}
	}

	if cfgPath, err := resolver.ProvidersConfigPath(); err == nil && strings.TrimSpace(cfgPath) != "" {
		if raw, rerr := os.ReadFile(cfgPath); rerr == nil {
			parsed, perr := ParseFile(raw, cfgPath)
			if perr != nil {
				return nil, "", fmt.Errorf("load %s: %w", cfgPath, perr)
			}
			cfgLocal = parsed
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nil, "", fmt.Errorf("read %s: %w", cfgPath, rerr)
		}
	}

	switch {
	case ovCfg == nil && cfgLocal == nil:
		return nil, "", nil
	case ovCfg != nil && cfgLocal == nil:
		return ovCfg, "overlay", nil
	case ovCfg == nil && cfgLocal != nil:
		return cfgLocal, "config", nil
	default:
		return Merge(ovCfg, cfgLocal), "overlay+config", nil
	}
}

// Merge layers override providers onto base, replacing matching provider names cleanly.
func Merge(base, override *formats.ProvidersConfig) *formats.ProvidersConfig {
	if base == nil {
		return override
	}
	if override == nil {
		return base
	}
	out := &formats.ProvidersConfig{
		Version: 1,
	}
	merged := make([]formats.ProviderSpec, len(base.Providers))
	copy(merged, base.Providers)
	byName := make(map[string]int, len(merged))
	for i, p := range merged {
		byName[strings.ToLower(strings.TrimSpace(p.Name))] = i
	}
	for _, p := range override.Providers {
		key := strings.ToLower(strings.TrimSpace(p.Name))
		if idx, ok := byName[key]; ok {
			merged[idx] = p
		} else {
			byName[key] = len(merged)
			merged = append(merged, p)
		}
	}
	out.Providers = merged
	return out
}

// FindProvider returns the configured provider matching name (case-insensitive).
func FindProvider(cat *formats.ProvidersConfig, name string) (formats.ProviderSpec, bool) {
	if cat == nil {
		return formats.ProviderSpec{}, false
	}
	want := strings.ToLower(strings.TrimSpace(name))
	if want == "" {
		return formats.ProviderSpec{}, false
	}
	for _, p := range cat.Providers {
		if strings.ToLower(strings.TrimSpace(p.Name)) == want {
			return p, true
		}
	}
	return formats.ProviderSpec{}, false
}

// EffectiveCapabilities returns model-level capabilities if declared, else provider capabilities.
func EffectiveCapabilities(p formats.ProviderSpec, m formats.ProviderModelSpec) []string {
	if len(m.Capabilities) > 0 {
		return m.Capabilities
	}
	return p.Capabilities
}

// ListMatches returns all enabled provider/model pairs matching optional capability and tier filters.
func ListMatches(cat *formats.ProvidersConfig, capability, tier string) []ResolvedModel {
	if cat == nil {
		return nil
	}
	wantCap := strings.ToLower(strings.TrimSpace(capability))
	wantTier := strings.ToLower(strings.TrimSpace(tier))
	var out []ResolvedModel
	for _, p := range cat.Providers {
		if p.Enabled != nil && !*p.Enabled {
			continue
		}
		for _, m := range p.Models {
			if wantTier != "" && strings.ToLower(strings.TrimSpace(m.Tier)) != wantTier {
				continue
			}
			if wantCap != "" && !hasCap(EffectiveCapabilities(p, m), wantCap) {
				continue
			}
			out = append(out, ResolvedModel{Provider: p, Model: m})
		}
	}
	return out
}

// ResolveModel selects an enabled provider/model matching optional query (provider/model, alias, or id),
// requiredCap, and optional tier. When requiredCap is "assign", "chat" models also qualify as fallback.
func ResolveModel(cat *formats.ProvidersConfig, query, requiredCap, tier string) (ResolvedModel, error) {
	if cat == nil || len(cat.Providers) == 0 {
		return ResolvedModel{}, fmt.Errorf("no providers.yaml configured; run `opskit fleet init` or populate providers.yaml")
	}
	q := strings.TrimSpace(query)
	wantCap := strings.ToLower(strings.TrimSpace(requiredCap))
	wantTier := strings.ToLower(strings.TrimSpace(tier))

	if q != "" {
		var targetProv, targetModel string
		if provPart, modPart, hasSlash := strings.Cut(q, "/"); hasSlash {
			targetProv = strings.ToLower(strings.TrimSpace(provPart))
			targetModel = strings.ToLower(strings.TrimSpace(modPart))
			if targetProv == "" || targetModel == "" {
				return ResolvedModel{}, fmt.Errorf("invalid model specifier %q (expected provider/model)", q)
			}
		} else {
			targetModel = strings.ToLower(q)
		}

		var candidates []ResolvedModel
		for _, p := range cat.Providers {
			if p.Enabled != nil && !*p.Enabled {
				continue
			}
			if targetProv != "" && strings.ToLower(strings.TrimSpace(p.Name)) != targetProv {
				continue
			}
			for _, m := range p.Models {
				if strings.ToLower(strings.TrimSpace(m.Alias)) == targetModel || strings.ToLower(strings.TrimSpace(m.ID)) == targetModel {
					candidates = append(candidates, ResolvedModel{Provider: p, Model: m})
				}
			}
		}
		if len(candidates) == 0 {
			return ResolvedModel{}, fmt.Errorf("model %q not found in enabled providers", q)
		}
		if wantCap != "" {
			for _, c := range candidates {
				if hasCap(EffectiveCapabilities(c.Provider, c.Model), wantCap) {
					return c, nil
				}
			}
			if wantCap == "assign" {
				for _, c := range candidates {
					if hasCap(EffectiveCapabilities(c.Provider, c.Model), "chat") {
						return c, nil
					}
				}
			}
			return ResolvedModel{}, fmt.Errorf("model %q does not support capability %q", q, wantCap)
		}
		return candidates[0], nil
	}

	if matches := ListMatches(cat, wantCap, wantTier); len(matches) > 0 {
		return matches[0], nil
	}
	if wantCap == "assign" {
		if matches := ListMatches(cat, "chat", wantTier); len(matches) > 0 {
			return matches[0], nil
		}
	}
	return ResolvedModel{}, fmt.Errorf("no enabled model matches capability=%q tier=%q", wantCap, wantTier)
}

func hasCap(caps []string, want string) bool {
	for _, c := range caps {
		if strings.ToLower(strings.TrimSpace(c)) == want {
			return true
		}
	}
	return false
}
