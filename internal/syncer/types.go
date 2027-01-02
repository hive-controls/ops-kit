// Package syncer defines the 3-way heal-vs-protect sync engine contract and
// dual-scope kit.lock ledger interfaces implemented in Phase 1 Beat 2.
package syncer

import (
	"context"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
)

// ActionKind classifies how the 3-way sync decision treats a target path/subtree.
type ActionKind string

const (
	ActionCreate          ActionKind = "create"
	ActionHeal            ActionKind = "heal"
	ActionSkipUnchanged   ActionKind = "skip_unchanged"
	ActionProtectModified ActionKind = "protect_modified"
	ActionConflictCAS     ActionKind = "conflict_cas"
	ActionPrune           ActionKind = "prune"
	// ActionRefusePrivate is a target sync will not write: in a public_repo repository git tracks
	// it, and its content would include text from a private source. sync and sync --check exit 1.
	ActionRefusePrivate ActionKind = "refuse_private"
)

// Options configures a sync Plan or Apply execution.
type Options struct {
	RepoRoot    string
	HomeDir     string
	DryRun      bool
	Check       bool
	Force       bool
	RepoOnly    bool
	MachineOnly bool
}

// PlanItem describes one planned sync decision paired with its underlying adapter change.
type PlanItem struct {
	Action  ActionKind            `json:"action"`
	Scope   harness.Scope         `json:"scope"`
	LockKey string                `json:"lock_key"`
	Path    string                `json:"path"`
	Reason  string                `json:"reason,omitempty"`
	Fix     string                `json:"fix,omitempty"` // refuse_private: the one step past the refusal
	Change  harness.PlannedChange `json:"-"`

	refusal *refusalCause // refuse_private: why, so refusals that share a cause are reported once
}

// PlanResult aggregates all repo-scope and machine-scope decisions before execution.
type PlanResult struct {
	Items      []PlanItem `json:"items"`
	NeedsApply bool       `json:"needs_apply"`
	Protected  int        `json:"protected"`
	Refused    int        `json:"refused,omitempty"`
}

// ApplyResult summarizes an executed sync pass.
type ApplyResult struct {
	Applied   int        `json:"applied"`
	Healed    int        `json:"healed"`
	Skipped   int        `json:"skipped"`
	Protected int        `json:"protected"`
	Pruned    int        `json:"pruned"`
	Refused   int        `json:"refused,omitempty"`
	Items     []PlanItem `json:"items"`
}

// LedgerStore persists and loads repo-scope and machine-scope kit.lock ledgers.
type LedgerStore interface {
	Load(path string, scope harness.Scope) (formats.KitLock, error)
	Save(path string, lock formats.KitLock) error
}

// Engine plans and applies idempotent, CAS-protected cross-harness syncs.
type Engine interface {
	Plan(ctx context.Context, opts Options) (PlanResult, error)
	Apply(ctx context.Context, opts Options) (ApplyResult, error)
}
