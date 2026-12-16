package fleetindex

import (
	"fmt"
	"strings"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

const maxCompactTips = 5

// FormatCompact renders a bounded SessionStart fleet summary (~10-15 lines) preserving
// every machine's GUARD verbatim and pointing to full hydration helpers.
func FormatCompact(idx *cockpitapi.FleetIndex) string {
	if idx == nil {
		return ""
	}
	loadedModels, totalModels := countModels(idx.LocalModels)
	var sb strings.Builder
	if len(idx.Providers) > 0 {
		fmt.Fprintf(&sb, "Fleet Index: %d machine(s) | %d/%d local model(s) loaded | %d provider(s)\n",
			len(idx.Machines), loadedModels, totalModels, len(idx.Providers))
	} else {
		fmt.Fprintf(&sb, "Fleet Index: %d machine(s) | %d/%d local model(s) loaded\n",
			len(idx.Machines), loadedModels, totalModels)
	}

	for _, m := range idx.Machines {
		status := nonEmpty(m.Status, "unknown")
		var meta []string
		if m.Role != "" {
			meta = append(meta, m.Role)
		}
		if m.Hardware != "" {
			meta = append(meta, m.Hardware)
		}
		if len(m.GPUs) > 0 {
			meta = append(meta, strings.Join(m.GPUs, ", "))
		}
		line := fmt.Sprintf("  - %s [%s]", m.Name, status)
		if len(meta) > 0 {
			line += ": " + strings.Join(meta, " | ")
		}
		if strings.TrimSpace(m.Guard) != "" {
			line += " | GUARD: " + strings.TrimSpace(m.Guard)
		}
		sb.WriteString(line + "\n")
	}

	if len(idx.ReachForFirst) > 0 {
		sb.WriteString("  Reach-for-first:\n")
		limit := len(idx.ReachForFirst)
		if limit > maxCompactTips {
			limit = maxCompactTips
		}
		for _, tip := range idx.ReachForFirst[:limit] {
			fmt.Fprintf(&sb, "    - %s -> %s\n", tip.Need, tip.Use)
		}
	}

	sb.WriteString("  (Hydrate full roster/models: ops_fleet(detail=true) or `opskit context --full`)\n")
	return strings.TrimRight(sb.String(), "\n")
}

// FormatFull renders the complete Fleet Index including hardware, GPUs, access notes,
// local models, cloud capacity, providers, tips, conventions, and channels.
func FormatFull(idx *cockpitapi.FleetIndex) string {
	if idx == nil {
		return ""
	}
	loadedModels, totalModels := countModels(idx.LocalModels)
	var sb strings.Builder
	if len(idx.Providers) > 0 {
		fmt.Fprintf(&sb, "Fleet Index (%d machine(s), %d/%d local model(s) loaded, %d provider(s))\n",
			len(idx.Machines), loadedModels, totalModels, len(idx.Providers))
	} else {
		fmt.Fprintf(&sb, "Fleet Index (%d machine(s), %d/%d local model(s) loaded)\n",
			len(idx.Machines), loadedModels, totalModels)
	}
	if idx.GeneratedAt != "" {
		fmt.Fprintf(&sb, "Generated: %s\n", idx.GeneratedAt)
	}
	if idx.Summary != "" {
		fmt.Fprintf(&sb, "Summary: %s\n", idx.Summary)
	}

	if len(idx.Machines) > 0 {
		sb.WriteString("\nMachines:\n")
		for _, m := range idx.Machines {
			fmt.Fprintf(&sb, "  - %s [%s] %s\n", m.Name, nonEmpty(m.Status, "unknown"), m.Role)
			if m.Hardware != "" {
				fmt.Fprintf(&sb, "    hardware: %s\n", m.Hardware)
			}
			if len(m.GPUs) > 0 {
				fmt.Fprintf(&sb, "    gpus: %s\n", strings.Join(m.GPUs, ", "))
			}
			if m.Access != "" {
				fmt.Fprintf(&sb, "    access: %s\n", m.Access)
			}
			if m.Guard != "" {
				fmt.Fprintf(&sb, "    GUARD: %s\n", m.Guard)
			}
			if m.LastTelemetry != "" {
				fmt.Fprintf(&sb, "    telemetry: %s\n", m.LastTelemetry)
			}
			if m.Notes != "" {
				fmt.Fprintf(&sb, "    notes: %s\n", m.Notes)
			}
		}
	}

	if len(idx.LocalModels) > 0 {
		sb.WriteString("\nLocal Models:\n")
		for _, g := range idx.LocalModels {
			loaded := g.Loaded
			total := g.Total
			if total == 0 {
				total = len(g.Models)
			}
			header := fmt.Sprintf("  - %s", g.Host)
			if g.Device != "" {
				header += " / " + g.Device
			}
			header += fmt.Sprintf(" (%d/%d loaded)", loaded, total)
			if g.Endpoint != "" {
				header += " @ " + g.Endpoint
			}
			sb.WriteString(header + "\n")
			for _, m := range g.Models {
				var attrs []string
				if m.Lane != "" {
					attrs = append(attrs, m.Lane)
				}
				if m.Profile != "" {
					attrs = append(attrs, m.Profile)
				}
				if m.Slots != "" {
					attrs = append(attrs, m.Slots)
				}
				if m.Context != "" {
					attrs = append(attrs, m.Context)
				}
				if m.VRAM != "" {
					attrs = append(attrs, m.VRAM)
				}
				if m.Loaded {
					attrs = append(attrs, "loaded")
				}
				if len(attrs) > 0 {
					fmt.Fprintf(&sb, "      * %s (%s)\n", m.Name, strings.Join(attrs, ", "))
				} else {
					fmt.Fprintf(&sb, "      * %s\n", m.Name)
				}
			}
		}
	}

	if len(idx.CloudCapacity) > 0 {
		sb.WriteString("\nCloud Capacity:\n")
		for _, c := range idx.CloudCapacity {
			fmt.Fprintf(&sb, "  - %s", c.Provider)
			if c.Lane != "" {
				fmt.Fprintf(&sb, " [%s]", c.Lane)
			}
			if c.Model != "" {
				fmt.Fprintf(&sb, " %s", c.Model)
			}
			if c.Limit != "" {
				fmt.Fprintf(&sb, " (%s)", c.Limit)
			}
			sb.WriteByte('\n')
		}
	}

	if len(idx.Providers) > 0 {
		sb.WriteString("\nProviders:\n")
		for _, p := range idx.Providers {
			line := "  - " + p.Name
			if p.Kind != "" {
				line += " [" + p.Kind + "]"
			}
			if len(p.Models) > 0 {
				line += ": " + strings.Join(p.Models, ", ")
			}
			if p.Notes != "" {
				line += " (" + p.Notes + ")"
			}
			sb.WriteString(line + "\n")
		}
	}

	if len(idx.ReachForFirst) > 0 {
		sb.WriteString("\nReach-for-first:\n")
		for _, t := range idx.ReachForFirst {
			fmt.Fprintf(&sb, "  - %s -> %s\n", t.Need, t.Use)
		}
	}

	if len(idx.Conventions) > 0 {
		sb.WriteString("\nConventions:\n")
		for _, c := range idx.Conventions {
			fmt.Fprintf(&sb, "  - %s\n", c)
		}
	}

	if len(idx.Channels) > 0 {
		sb.WriteString("\nChannels:\n")
		for _, ch := range idx.Channels {
			fmt.Fprintf(&sb, "  - %s", ch.Name)
			if ch.Kind != "" {
				fmt.Fprintf(&sb, " [%s]", ch.Kind)
			}
			if ch.Address != "" {
				fmt.Fprintf(&sb, ": %s", ch.Address)
			}
			if ch.Notes != "" {
				fmt.Fprintf(&sb, " (%s)", ch.Notes)
			}
			sb.WriteByte('\n')
		}
	}

	return strings.TrimRight(sb.String(), "\n")
}

func countModels(groups []cockpitapi.FleetModelGroup) (loaded, total int) {
	for _, g := range groups {
		if g.Total > 0 {
			total += g.Total
			loaded += g.Loaded
			continue
		}
		total += len(g.Models)
		for _, m := range g.Models {
			if m.Loaded {
				loaded++
			}
		}
	}
	return loaded, total
}

func nonEmpty(v, fallback string) string {
	if s := strings.TrimSpace(v); s != "" {
		return s
	}
	return fallback
}
