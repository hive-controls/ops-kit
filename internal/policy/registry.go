package policy

import "strings"

// Rule IDs that are referenced by name rather than by string literal.
const (
	ruleSecretFileAccess = "secret-file-access"
	ruleOverrideTamper   = "override-tamper"
	// RuleGitGatePreCommit and RuleGitGatePrePush are enforced by internal/gitgate, not by Evaluate.
	RuleGitGatePreCommit = "git-gate-pre-commit"
	RuleGitGatePrePush   = "git-gate-pre-push"
)

// ruleMeta is the single source of truth for one guardrail rule's override and disable semantics.
type ruleMeta struct {
	ID string
	// Overridable reports whether a single-use override token may release a block raised by the rule.
	Overridable bool
	// Disableable reports whether a repository's policy.disabled_rules may switch the rule off.
	Disableable bool
}

// permanent rules are neither overridable nor disableable: no repo config, token, or flag releases them.
func (m ruleMeta) permanent() bool { return !m.Overridable && !m.Disableable }

// ruleTable lists every rule ID the guardrail layer can emit or honour.
//
// The permanent floor holds because the emission sites for secret-file-access and override-tamper never
// consult the disabled set at all; this table is the second layer, keeping other code (repo config via
// effectiveDisabledRules, override creation, the doctor audit) from filtering or releasing them.
var ruleTable = []ruleMeta{
	{ID: ruleSecretFileAccess},
	{ID: ruleOverrideTamper},
	// analysis-budget refuses a command too large to read in full (ADR-0009 Decision 6): never released.
	{ID: ruleAnalysisBudget},
	{ID: "destructive-fs", Overridable: true, Disableable: true},
	{ID: "git-destructive-worktree", Overridable: true, Disableable: true},
	{ID: "git-force-push", Overridable: true, Disableable: true},
	{ID: "git-no-verify", Overridable: true, Disableable: true},
	{ID: "git-protected-push", Overridable: true, Disableable: true},
	{ID: "indirect-shell-exec", Overridable: true, Disableable: true},
	{ID: "pipe-to-shell", Overridable: true, Disableable: true},
	{ID: "unparsed-shell", Overridable: true, Disableable: true},
	// rtk-compaction is a post-gate rewrite, not a block: nothing to override.
	{ID: "rtk-compaction", Disableable: true},
	// git-gate enforces its own policy.allow_direct_main / protected_branches decisions and never reads
	// disabled_rules, so these can be overridden once but not disabled.
	{ID: RuleGitGatePreCommit, Overridable: true},
	{ID: RuleGitGatePrePush, Overridable: true},
}

func lookupRule(id string) (ruleMeta, bool) {
	id = strings.TrimSpace(id)
	for _, m := range ruleTable {
		if m.ID == id {
			return m, true
		}
	}
	return ruleMeta{}, false
}

// isOverridable reports whether id is a registered rule that a single-use override may release.
// Unregistered IDs are not overridable (fail closed).
func isOverridable(id string) bool {
	m, ok := lookupRule(id)
	return ok && m.Overridable
}

// RuleOverridable reports whether id is a registered rule that a single-use override may release (unregistered:
// false).
func RuleOverridable(id string) bool { return isOverridable(id) }

// effectiveDisabledRules is the one place repo-supplied policy.disabled_rules becomes an active
// disabled set. Only registered, Disableable rule IDs survive: permanent rules, other non-disableable
// rules, and entries that name no policy rule (disabled_rules is shared with content-rule names) are dropped.
func effectiveDisabledRules(ids []string) map[string]bool {
	out := make(map[string]bool, len(ids))
	for _, id := range ids {
		t := strings.TrimSpace(id)
		if m, ok := lookupRule(t); ok && m.Disableable {
			out[t] = true
		}
	}
	return out
}

// DisabledRulesAudit classifies the entries of a repo's policy.disabled_rules that the policy engine ignores.
type DisabledRulesAudit struct {
	// Permanent entries name rules that can be neither disabled nor overridden (secret-file-access, override-tamper).
	Permanent []string
	// NotDisableable entries name registered rules that cannot be disabled by repo config but can still be
	// overridden once by a human (the git-gate rules).
	NotDisableable []string
	// Unrecognized entries name no policy rule. They may be content-rule names handled by sync, or typos.
	Unrecognized []string
}

// AuditDisabledRules reports which disabled_rules entries the policy engine ignores and why.
func AuditDisabledRules(ids []string) DisabledRulesAudit {
	var a DisabledRulesAudit
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		t := strings.TrimSpace(id)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		m, ok := lookupRule(t)
		switch {
		case !ok:
			a.Unrecognized = append(a.Unrecognized, t)
		case m.permanent():
			a.Permanent = append(a.Permanent, t)
		case !m.Disableable:
			a.NotDisableable = append(a.NotDisableable, t)
		}
	}
	return a
}
