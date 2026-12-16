// Package fleetindex loads, merges, and renders vendor-neutral Fleet Index
// topology and capability metadata from operator config (<config-dir>/fleet-index.yaml)
// and live Cockpit cache (<data-dir>/fleet-index.json). The data types live in
// cockpitapi because the Cockpit server serves the same document.
package fleetindex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// Parse decodes raw YAML or JSON bytes into a FleetIndex.
func Parse(raw []byte, hintExt string) (*cockpitapi.FleetIndex, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty fleet index")
	}
	var idx cockpitapi.FleetIndex
	if strings.EqualFold(filepath.Ext(hintExt), ".json") || trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &idx); err != nil {
			return nil, fmt.Errorf("decode JSON fleet index: %w", err)
		}
		return &idx, nil
	}
	if err := yaml.Unmarshal(trimmed, &idx); err != nil {
		return nil, fmt.Errorf("decode YAML fleet index: %w", err)
	}
	return &idx, nil
}

// Load reads user-configured overlays (<overlay>/fleet-index.yaml), machine config
// (<config-dir>/fleet-index.yaml), and daemon-cached live snapshot (<data-dir>/fleet-index.json),
// merging later static layers over earlier ones and overlaying live telemetry without ever
// dropping static guards. Returns (nil, "", nil) cleanly when no sources exist.
func Load(resolver paths.Resolver) (*cockpitapi.FleetIndex, string, error) {
	if resolver.LookupEnv != nil {
		if override, ok := resolver.LookupEnv("OPSKIT_FLEET_INDEX"); ok && strings.TrimSpace(override) != "" {
			p := strings.TrimSpace(override)
			raw, err := os.ReadFile(p)
			if err != nil {
				return nil, "", fmt.Errorf("read OPSKIT_FLEET_INDEX %s: %w", p, err)
			}
			idx, err := Parse(raw, p)
			if err != nil {
				return nil, "", err
			}
			return idx, "env:" + p, nil
		}
	}

	var overlayIdx, cfgIdx, cacheIdx *cockpitapi.FleetIndex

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
			for _, ovPath := range overlay.FleetIndexPaths(overlays) {
				raw, rerr := os.ReadFile(ovPath)
				if rerr != nil {
					return nil, "", fmt.Errorf("read %s: %w", ovPath, rerr)
				}
				parsed, perr := Parse(raw, ovPath)
				if perr != nil {
					return nil, "", fmt.Errorf("load %s: %w", ovPath, perr)
				}
				if overlayIdx == nil {
					overlayIdx = parsed
				} else {
					overlayIdx = MergeStatic(overlayIdx, parsed)
				}
			}
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nil, "", fmt.Errorf("read %s: %w", profPath, rerr)
		}
	}

	if cfgPath, err := resolver.FleetIndexConfigPath(); err == nil && strings.TrimSpace(cfgPath) != "" {
		if raw, rerr := os.ReadFile(cfgPath); rerr == nil {
			parsed, perr := Parse(raw, cfgPath)
			if perr != nil {
				return nil, "", fmt.Errorf("load %s: %w", cfgPath, perr)
			}
			cfgIdx = parsed
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nil, "", fmt.Errorf("read %s: %w", cfgPath, rerr)
		}
	}

	if cachePath, err := resolver.FleetIndexCachePath(); err == nil && strings.TrimSpace(cachePath) != "" {
		if raw, rerr := os.ReadFile(cachePath); rerr == nil {
			parsed, perr := Parse(raw, cachePath)
			if perr != nil {
				return nil, "", fmt.Errorf("load %s: %w", cachePath, perr)
			}
			cacheIdx = parsed
		} else if !errors.Is(rerr, os.ErrNotExist) {
			return nil, "", fmt.Errorf("read %s: %w", cachePath, rerr)
		}
	}

	var staticBase *cockpitapi.FleetIndex
	staticSrc := ""
	switch {
	case overlayIdx != nil && cfgIdx != nil:
		staticBase = MergeStatic(overlayIdx, cfgIdx)
		staticSrc = "overlay+config"
	case overlayIdx != nil:
		staticBase = overlayIdx
		staticSrc = "overlay"
	case cfgIdx != nil:
		staticBase = cfgIdx
		staticSrc = "config"
	}

	switch {
	case staticBase == nil && cacheIdx == nil:
		return nil, "", nil
	case staticBase != nil && cacheIdx == nil:
		return staticBase, staticSrc, nil
	case staticBase == nil && cacheIdx != nil:
		return cacheIdx, "cache", nil
	default:
		return Merge(staticBase, cacheIdx), "merged", nil
	}
}

// MergeStatic layers non-empty static operator annotations from override onto base.
func MergeStatic(base, override *cockpitapi.FleetIndex) *cockpitapi.FleetIndex {
	if base == nil {
		return override
	}
	if override == nil {
		return base
	}
	out := *base
	if override.Version != 0 {
		out.Version = override.Version
	}
	if strings.TrimSpace(override.GeneratedAt) != "" {
		out.GeneratedAt = override.GeneratedAt
	}
	if strings.TrimSpace(override.Summary) != "" {
		out.Summary = override.Summary
	}

	mergedMachines := make([]cockpitapi.FleetMachine, len(base.Machines))
	copy(mergedMachines, base.Machines)
	byKey := make(map[string]int, len(mergedMachines))
	for i, m := range mergedMachines {
		byKey[strings.ToLower(strings.TrimSpace(m.Name))] = i
	}
	for _, om := range override.Machines {
		key := strings.ToLower(strings.TrimSpace(om.Name))
		if idx, ok := byKey[key]; ok {
			dst := mergedMachines[idx]
			if strings.TrimSpace(om.Role) != "" {
				dst.Role = om.Role
			}
			if strings.TrimSpace(om.Status) != "" {
				dst.Status = om.Status
			}
			if strings.TrimSpace(om.Hardware) != "" {
				dst.Hardware = om.Hardware
			}
			if len(om.GPUs) > 0 {
				dst.GPUs = append([]string(nil), om.GPUs...)
			}
			if strings.TrimSpace(om.Access) != "" {
				dst.Access = om.Access
			}
			if strings.TrimSpace(om.Guard) != "" {
				dst.Guard = om.Guard
			}
			if strings.TrimSpace(om.LastTelemetry) != "" {
				dst.LastTelemetry = om.LastTelemetry
			}
			if strings.TrimSpace(om.Notes) != "" {
				dst.Notes = om.Notes
			}
			mergedMachines[idx] = dst
		} else {
			mergedMachines = append(mergedMachines, om)
		}
	}
	out.Machines = mergedMachines

	if len(override.LocalModels) > 0 {
		out.LocalModels = append([]cockpitapi.FleetModelGroup(nil), override.LocalModels...)
	}
	if len(override.CloudCapacity) > 0 {
		out.CloudCapacity = append([]cockpitapi.FleetCloudSlot(nil), override.CloudCapacity...)
	}
	if len(override.Providers) > 0 {
		out.Providers = append([]cockpitapi.FleetProvider(nil), override.Providers...)
	}
	if len(override.ReachForFirst) > 0 {
		out.ReachForFirst = append([]cockpitapi.FleetTip(nil), override.ReachForFirst...)
	}
	if len(override.Conventions) > 0 {
		out.Conventions = append([]string(nil), override.Conventions...)
	}
	if len(override.Channels) > 0 {
		out.Channels = append([]cockpitapi.FleetChannel(nil), override.Channels...)
	}
	return &out
}

// Merge overlays live telemetry from live onto the static config base while preserving
// static guards, access hints, roles, and fallback metadata when omitted by live cache.
func Merge(base, live *cockpitapi.FleetIndex) *cockpitapi.FleetIndex {
	if base == nil {
		return live
	}
	if live == nil {
		return base
	}
	out := *base
	if live.Version != 0 {
		out.Version = live.Version
	}
	if strings.TrimSpace(live.GeneratedAt) != "" {
		out.GeneratedAt = live.GeneratedAt
	}
	if strings.TrimSpace(live.Summary) != "" {
		out.Summary = live.Summary
	}

	mergedMachines := make([]cockpitapi.FleetMachine, len(base.Machines))
	copy(mergedMachines, base.Machines)
	byKey := make(map[string]int, len(mergedMachines))
	for i, m := range mergedMachines {
		byKey[strings.ToLower(strings.TrimSpace(m.Name))] = i
	}
	for _, lm := range live.Machines {
		key := strings.ToLower(strings.TrimSpace(lm.Name))
		if idx, ok := byKey[key]; ok {
			dst := mergedMachines[idx]
			if strings.TrimSpace(lm.Status) != "" {
				dst.Status = lm.Status
			}
			if strings.TrimSpace(lm.LastTelemetry) != "" {
				dst.LastTelemetry = lm.LastTelemetry
			}
			if strings.TrimSpace(lm.Hardware) != "" {
				dst.Hardware = lm.Hardware
			}
			if len(lm.GPUs) > 0 {
				dst.GPUs = append([]string(nil), lm.GPUs...)
			}
			if strings.TrimSpace(dst.Role) == "" {
				dst.Role = lm.Role
			}
			if strings.TrimSpace(dst.Access) == "" {
				dst.Access = lm.Access
			}
			// Always preserve static Guard if present; adopt live Guard only when static has none.
			if strings.TrimSpace(dst.Guard) == "" && strings.TrimSpace(lm.Guard) != "" {
				dst.Guard = lm.Guard
			}
			if strings.TrimSpace(dst.Notes) == "" {
				dst.Notes = lm.Notes
			}
			mergedMachines[idx] = dst
		} else {
			mergedMachines = append(mergedMachines, lm)
		}
	}
	out.Machines = mergedMachines

	if len(live.LocalModels) > 0 {
		out.LocalModels = append([]cockpitapi.FleetModelGroup(nil), live.LocalModels...)
	}
	if len(live.CloudCapacity) > 0 {
		out.CloudCapacity = append([]cockpitapi.FleetCloudSlot(nil), live.CloudCapacity...)
	}
	if len(live.Providers) > 0 && len(out.Providers) == 0 {
		out.Providers = append([]cockpitapi.FleetProvider(nil), live.Providers...)
	}
	if len(live.ReachForFirst) > 0 && len(out.ReachForFirst) == 0 {
		out.ReachForFirst = append([]cockpitapi.FleetTip(nil), live.ReachForFirst...)
	}
	if len(live.Conventions) > 0 && len(out.Conventions) == 0 {
		out.Conventions = append([]string(nil), live.Conventions...)
	}
	if len(live.Channels) > 0 && len(out.Channels) == 0 {
		out.Channels = append([]cockpitapi.FleetChannel(nil), live.Channels...)
	}
	return &out
}
