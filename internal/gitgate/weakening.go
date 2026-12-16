package gitgate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// PolicyApproval says which of the floor-weakening settings of an .opskit.yaml take effect on this machine.
type PolicyApproval struct {
	// Root is the repository whose identity an approval is pinned to: the enclosing git root of the
	// .opskit.yaml, or its own directory outside git. ApprovalInstruction names it.
	Root string
	// Requested is every weakening item the file asks for (policy.Weakenings).
	Requested []string
	// Approved is the part of Requested that takes effect; Unapproved the part that is ignored.
	Approved   []string
	Unapproved []string
	// Err is set when the trust ledger or the repository root's own .opskit.yaml could not be read; nothing is
	// then approved.
	Err error
}

// ApplyPolicyApproval returns pol, read from configDir/.opskit.yaml, without every weakening a human has not
// approved for this repository (opskit git-gate trust --policy). Settings that tighten the floor stay. With no
// weakening in pol it returns at once, without touching the disk.
//
// An approval is pinned to the repository identity the trust ledger already uses for pre_commit_commands (the
// common git directory, so a repository's linked worktrees share it) and lists the approved items: an item not in
// it, however the file changes, is ignored; removing an item needs no approval. A .opskit.yaml in a subdirectory
// of a git repository is honoured only for items the repository root's own .opskit.yaml also asks for and that are
// approved, so it can never weaken what the root enforces. An unreadable or corrupt ledger approves nothing.
func ApplyPolicyApproval(dataDir, configDir string, pol formats.PolicyConfig) (formats.PolicyConfig, PolicyApproval) {
	requested := policy.Weakenings(pol)
	if len(requested) == 0 {
		return pol, PolicyApproval{}
	}
	root := PolicyApprovalRoot(configDir)
	a := PolicyApproval{Root: root, Requested: requested}
	allowed := requested
	if !samePath(root, configDir) {
		rootCfg, err := loadRepoConfig(root)
		if err != nil {
			a.Err = err
			allowed = nil
		} else {
			var rootPol formats.PolicyConfig
			if rootCfg.Policy != nil {
				rootPol = *rootCfg.Policy
			}
			allowed = intersect(allowed, policy.Weakenings(rootPol))
		}
	}
	if len(allowed) > 0 {
		approved, err := ApprovedPolicyWeakenings(dataDir, root)
		if err != nil {
			a.Err = err
		}
		a.Approved = intersect(allowed, approved)
	}
	a.Unapproved = subtract(requested, a.Approved)
	return policy.RestrictWeakenings(pol, a.Approved), a
}

// PolicyApprovalRoot returns the directory an approval for dir/.opskit.yaml is pinned to: the nearest enclosing
// directory (dir included) that holds a .git entry, or dir itself when there is none.
func PolicyApprovalRoot(dir string) string {
	abs, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil {
		return dir
	}
	for cur := abs; ; {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs
		}
		cur = parent
	}
}

// ApprovedPolicyWeakenings returns the weakening items a human approved for the repository at root.
func ApprovedPolicyWeakenings(dataDir, root string) ([]string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, fmt.Errorf("trust ledger data dir is unknown")
	}
	key, _, err := canonicalTrustKeys(root)
	if err != nil {
		return nil, err
	}
	ledger, _, err := readTrustLedger(dataDir)
	if err != nil {
		return nil, err
	}
	return ledger.PolicyWeakenings[key], nil
}

// RecordPolicyApproval pins items as the approved weakenings of the repository at root, replacing any earlier
// approval; no items removes it. Only a human at an interactive terminal may call it (opskit git-gate trust --policy).
func RecordPolicyApproval(dataDir, root string, items []string) error {
	key, _, err := canonicalTrustKeys(root)
	if err != nil {
		return err
	}
	return updateTrustLedger(dataDir, func(ledger *trustedHooksLedger) {
		if len(items) == 0 {
			delete(ledger.PolicyWeakenings, key)
			return
		}
		ledger.PolicyWeakenings[key] = append([]string(nil), items...)
	})
}

// gateApprovalNote is the line git-gate adds to a block that one of items (policy.WeakenAllowDirectMain,
// policy.WeakenGitGateOff), had a human approved it, would have switched off.
func gateApprovalNote(a PolicyApproval, items ...string) string {
	if note := policy.WeakeningNote(intersect(a.Unapproved, items), a.Root, a.Err); note != "" {
		return "\n" + note
	}
	return ""
}

func samePath(a, b string) bool {
	ca, errA := canonicalRepoKey(a)
	cb, errB := canonicalRepoKey(b)
	return errA == nil && errB == nil && ca == cb
}

func intersect(a, b []string) []string {
	in := make(map[string]bool, len(b))
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if in[x] {
			out = append(out, x)
		}
	}
	return out
}

func subtract(a, b []string) []string {
	in := make(map[string]bool, len(b))
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if !in[x] {
			out = append(out, x)
		}
	}
	return out
}
