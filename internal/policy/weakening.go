package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
)

// Weakening items: the settings of a repository's .opskit.yaml that switch part of the floor off. Each takes effect
// only after a human approved it at a terminal on this machine (opskit git-gate trust --policy); settings that
// tighten the floor need no approval.
const (
	// WeakenAllowDirectMain is policy.allow_direct_main: true (hook rule git-protected-push, git-gate's
	// protected-branch push and commit checks).
	WeakenAllowDirectMain = "allow_direct_main"
	// WeakenGitGateOff is policy.git_gate: false (git-gate's commit, commit-message and protected-push checks).
	WeakenGitGateOff = "git_gate:false"
	// weakenDisabledPrefix prefixes one disableable hook rule named in policy.disabled_rules.
	weakenDisabledPrefix = "disabled_rules:"
)

// weakensWhenDisabled reports whether naming id in policy.disabled_rules switches part of the floor off. Permanent
// and git-gate rules cannot be disabled (the entry has no effect), and rtk-compaction is a command rewrite, not a
// block.
func weakensWhenDisabled(id string) bool {
	m, ok := lookupRule(id)
	return ok && m.Disableable && m.ID != "rtk-compaction"
}

// Weakenings returns the sorted set of weakening items pol asks for. It is empty for a policy that only tightens.
func Weakenings(pol formats.PolicyConfig) []string {
	seen := map[string]bool{}
	for _, id := range pol.DisabledRules {
		if t := strings.TrimSpace(id); weakensWhenDisabled(t) {
			seen[weakenDisabledPrefix+t] = true
		}
	}
	if pol.AllowDirectMain {
		seen[WeakenAllowDirectMain] = true
	}
	if pol.GitGate != nil && !*pol.GitGate {
		seen[WeakenGitGateOff] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RestrictWeakenings returns pol without every weakening item that is not in approved. Tightening settings, and
// disabled_rules entries that weaken nothing (content-rule names used by sync, rtk-compaction), are kept.
func RestrictWeakenings(pol formats.PolicyConfig, approved []string) formats.PolicyConfig {
	ok := make(map[string]bool, len(approved))
	for _, a := range approved {
		ok[a] = true
	}
	out := pol
	if len(pol.DisabledRules) > 0 {
		out.DisabledRules = make([]string, 0, len(pol.DisabledRules))
		for _, id := range pol.DisabledRules {
			t := strings.TrimSpace(id)
			if weakensWhenDisabled(t) && !ok[weakenDisabledPrefix+t] {
				continue
			}
			out.DisabledRules = append(out.DisabledRules, id)
		}
	}
	if pol.AllowDirectMain && !ok[WeakenAllowDirectMain] {
		out.AllowDirectMain = false
	}
	if pol.GitGate != nil && !*pol.GitGate && !ok[WeakenGitGateOff] {
		out.GitGate = nil
	}
	return out
}

// weakeningDescriptions say in one sentence what each weakening item lets an agent do once approved.
var weakeningDescriptions = map[string]string{
	WeakenAllowDirectMain:                             "Agents and git-gate allow commits and pushes straight to protected branches such as main.",
	WeakenGitGateOff:                                  "git-gate stops checking commits and pushes: no staged-file scan for secrets and private data, no commit-message check, no protected-branch check.",
	weakenDisabledPrefix + "destructive-fs":           "Agents may delete or format large parts of the disk: recursive deletes of home, root or other protected paths, mkfs, raw disk writes.",
	weakenDisabledPrefix + "git-destructive-worktree": "Agents may throw away uncommitted work: git reset --hard, git checkout -- <path>, git restore, git clean.",
	weakenDisabledPrefix + "git-force-push":           "Agents may force-push and overwrite shared history: push --force, --force-with-lease, --mirror.",
	weakenDisabledPrefix + "git-no-verify":            "Agents may skip git hooks, git-gate included: --no-verify, core.hooksPath overrides, HUSKY=0, data directory variables on git.",
	weakenDisabledPrefix + "git-protected-push":       "Agents may push straight to protected branches such as main.",
	weakenDisabledPrefix + "indirect-shell-exec":      "Agents may run commands the guard cannot read in advance: eval, commands built from variables or command output.",
	weakenDisabledPrefix + "pipe-to-shell":            "Agents may pipe downloaded or decoded text straight into a shell or interpreter (curl ... | sh).",
	weakenDisabledPrefix + "unparsed-shell":           "Agents may run shell commands the guard cannot parse, which it otherwise refuses when they look hazardous.",
}

// WeakeningDescription says in one plain sentence what approving item switches off.
func WeakeningDescription(item string) string {
	if d, ok := weakeningDescriptions[item]; ok {
		return d
	}
	if id, ok := strings.CutPrefix(item, weakenDisabledPrefix); ok {
		return fmt.Sprintf("The hook stops enforcing its rule %q for agents in this repository.", id)
	}
	return "Switches part of the policy floor off in this repository."
}

// weakeningsFor returns the items of unapproved that would have switched off the hook rule ruleID.
func weakeningsFor(ruleID string, unapproved []string) []string {
	var out []string
	for _, w := range unapproved {
		if w == weakenDisabledPrefix+ruleID || (w == WeakenAllowDirectMain && ruleID == "git-protected-push") {
			out = append(out, w)
		}
	}
	return out
}

// ApprovalInstruction is the command a human runs at an interactive terminal to approve the weakenings a
// repository's .opskit.yaml asks for. The command refuses to run without a terminal or under an agent process. Every
// message that points at the approval (the hook, git-gate, doctor) prints it from here.
func ApprovalInstruction(repoRoot string) string {
	if hintSafe(repoRoot, true) {
		return fmt.Sprintf(`opskit git-gate trust --policy --repo "%s"`, repoRoot)
	}
	return "opskit git-gate trust --policy (run it in the repository root)"
}

// WeakeningNote says that the repository's .opskit.yaml asks for items, that they are not in effect on this
// machine so the checks they name still apply, and how a human approves them. ledgerErr, when set, is why the
// approvals could not be read: then the note says so, since a human may have approved them, and that the file must
// be fixed or removed before approving again works. It is empty when
// items is.
func WeakeningNote(items []string, approvalRoot string, ledgerErr error) string {
	if len(items) == 0 {
		return ""
	}
	if ledgerErr != nil {
		return fmt.Sprintf("This repository's .opskit.yaml asks for %s, but the approvals on this machine could not be read (%v), so nothing is approved and the check still applies. Fix or remove the file named there first (approving again fails while it cannot be read; removing the trust ledger drops every approval in it), then a human approves from an interactive terminal: %s",
			strings.Join(items, ", "), ledgerErr, ApprovalInstruction(approvalRoot))
	}
	return fmt.Sprintf("This repository's .opskit.yaml asks for %s, which is not approved on this machine, so the check still applies. A human approves it from an interactive terminal: %s",
		strings.Join(items, ", "), ApprovalInstruction(approvalRoot))
}
