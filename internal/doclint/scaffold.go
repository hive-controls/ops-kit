package doclint

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

type scaffoldFile struct {
	rel     string
	content string
}

// Scaffold initializes standard (`docs/`, `design/`, `playbook/`) or minimal (`docs/`)
// documentation starters under repoRoot without overwriting any existing files.
func Scaffold(repoRoot string, opts ScaffoldOptions) (ScaffoldResult, error) {
	absRoot, err := filepath.Abs(strings.TrimSpace(repoRoot))
	if err != nil {
		return ScaffoldResult{}, err
	}
	layout := strings.ToLower(strings.TrimSpace(opts.Layout))
	if layout == "" {
		layout = "standard"
	}
	if layout != "standard" && layout != "minimal" {
		return ScaffoldResult{}, fmt.Errorf("scaffold layout must be 'standard' or 'minimal', got %q", opts.Layout)
	}

	files := []scaffoldFile{
		{
			rel: "docs/architecture.md",
			content: `---
name: architecture
title: Repository Architecture Map
purpose: High-level component layout, data flows, and invariants for human and agent orientation.
status: canonical
canonical: true
---

# Architecture

Describe the primary entry points, packages, external boundaries, and invariants here.
`,
		},
		{
			rel: "docs/adr/0000-template.md",
			content: `---
name: adr-template
title: Architectural Decision Record Template
purpose: Standard format for documenting durable technical decisions and trade-offs.
status: reference
---

# ADR-0000: Decision Title

## Context

What forces or constraints motivate this decision?

## Decision

What did we decide?

## Consequences

What becomes easier, harder, or constrained going forward?
`,
		},
	}

	if layout == "standard" {
		files = append(files,
			scaffoldFile{
				rel: "design/README.md",
				content: `---
name: design-index
title: Design Index
purpose: Working specs, UI flows, and visual review notes ahead of canonical graduation.
status: reference
---

# Design

Place component designs and UX specs here; promote durable architecture contracts into [[architecture]].
`,
			},
			scaffoldFile{
				rel: "playbook/README.md",
				content: `---
name: playbook-index
title: Operational Playbooks
purpose: Recurring runbooks, verification checklists, and workflow procedures.
status: reference
---

# Playbooks

Place operational runbooks and checklists here. Keep durable system facts in [[architecture]].
`,
			},
		)
	}

	res := ScaffoldResult{
		Layout: layout,
		DryRun: opts.DryRun,
	}

	for _, f := range files {
		absTarget := filepath.Join(absRoot, filepath.FromSlash(f.rel))
		if _, err := os.Lstat(absTarget); err == nil {
			res.Skipped = append(res.Skipped, f.rel)
			continue
		} else if !os.IsNotExist(err) {
			return res, fmt.Errorf("stat %s: %w", f.rel, err)
		}
		res.Created = append(res.Created, f.rel)
		if opts.DryRun {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(absTarget), 0o755); err != nil {
			return res, fmt.Errorf("mkdir %s: %w", filepath.Dir(absTarget), err)
		}
		if err := atomicfile.WriteAtomic(absTarget, []byte(f.content), 0o644, atomicfile.WriteOptions{}); err != nil {
			return res, fmt.Errorf("write %s: %w", f.rel, err)
		}
	}

	return res, nil
}
