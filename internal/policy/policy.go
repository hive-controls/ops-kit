// Package policy implements ops-kit's pure-Go shell AST guardrail engine,
// single-use override token validation, and post-gate RTK command compaction.
package policy

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/internal/formats"
)

// Decision strings emitted by Evaluate and consumed by hook runtime / CLI callers.
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
	DecisionAsk   = "ask"
)

// Request describes a tool invocation or shell command evaluated against guardrail policy.
type Request struct {
	ToolName string
	Command  string
	// Dialect is the shell that runs Command and Commands (DialectBash when not known).
	Dialect Dialect
	// Commands are further shell scripts of the same tool call (an MCP call can carry several). Each starts in
	// Cwd; all of them and Command form one decision.
	Commands     []string
	Paths        []string
	Cwd          string
	RepoRoot     string
	Harness      string
	Event        string
	Policy       formats.PolicyConfig
	RTKRewrite   bool
	OverridesDir string
	LookPath     func(string) (string, error)
	// DataDir is the machine data directory; the guard's own files there (trust ledgers, daemon token) are
	// protected like the override tokens.
	DataDir string
	// Unapproved lists the weakening items (see Weakenings) the repository's .opskit.yaml asks for that no human
	// approved; Policy no longer carries them. A block they would have released names them and ApprovalRoot.
	Unapproved   []string
	ApprovalRoot string
	// ApprovalErr is set when the approvals could not be read (an unreadable or corrupt trust ledger): Unapproved
	// then holds every weakening asked for, and a block says the ledger is the cause.
	ApprovalErr error
	// Remote, when set, lets a phone-approval token (override-remote.*, ADR-0008) cover a call that no terminal
	// override token covers. Nil means no such file is read: the decision is what it was without phone approval.
	Remote RemoteTokens
	// AnalysisTimeout is the analysis budget's time limit (ADR-0009 Decision 6): how long main's resolver for each
	// working folder, and the added phase, may take from when each starts. Past it the call is refused with
	// analysis-budget, never allowed. Each secret-file check has the same limit from when it starts; past it the
	// path counts as secret. Zero is the limit every caller in the opskit binary uses, paths.DefaultTimeout
	// (1 second). A test sets it so that its outcome does not depend on how fast the machine is: a limit no test run
	// reaches for a test about decisions, and one spent before the call is read for a test of the refusal itself.
	AnalysisTimeout time.Duration
}

// Result reports the deterministic outcome of Evaluate. When a call raises several findings, RuleID, Reason and
// the action fields describe the one that blocks it (a permanent finding first, else the first uncovered one).
type Result struct {
	Decision         string `json:"decision"`
	RuleID           string `json:"rule_id,omitempty"`
	Reason           string `json:"reason,omitempty"`
	Guidance         string `json:"guidance,omitempty"`
	Overridable      bool   `json:"overridable,omitempty"`
	ActionKey        string `json:"action_key,omitempty"`
	ActionDigest     string `json:"action_digest,omitempty"`
	RewrittenCommand string `json:"rewritten_command,omitempty"`
	// MatchedOverride lists the consumed override token IDs, comma-separated.
	MatchedOverride string `json:"matched_override,omitempty"`
}

type ruleFinding struct {
	RuleID    string
	Reason    string
	ActionKey string
	Guidance  string
}

// maxBlockReason caps the block message, which lands in the agent's context.
const maxBlockReason = 1536

// maxListedFindings is how many uncovered overridable findings a block message spells out.
const maxListedFindings = 3

// Decision is the outcome of Decide: either final (allow without overrides, or deny), or an allow that becomes
// final only once Commit consumes the overrides it found. Nothing is consumed before Commit.
type Decision struct {
	result   Result
	pending  Pending
	rules    []string // RuleIDs of the overridden findings, for messages
	findings []Finding
	remote   *remoteGrant // a phone approval that covers every finding, spent by Commit
}

// Denied returns the deny result when the decision is already a deny.
func (d Decision) Denied() (Result, bool) { return d.result, d.result.Decision == DecisionDeny }

// Finding is one finding of a decision, as an override token would name it.
type Finding struct {
	RuleID       string
	ActionKey    string
	ActionDigest string
	// ScopeRoot is the folder an override for this finding is bound to (the repository root, else the cwd).
	ScopeRoot string
}

// Findings returns every finding the decision collected, in the order they were found. It reads only; it changes
// nothing the decision allows or denies.
func (d Decision) Findings() []Finding { return append([]Finding(nil), d.findings...) }

// Commit consumes the overrides the decision relies on (all or none) and returns the final result. A failed
// consume denies the call and says whether the overrides were left intact or spent.
func (d Decision) Commit() Result {
	if d.result.Decision != DecisionDeny && d.remote != nil {
		return d.remote.commit(d.rules)
	}
	if d.result.Decision == DecisionDeny || d.pending.Empty() {
		return d.result
	}
	ids, err := d.pending.Commit()
	if err != nil {
		var spent *SpentOverridesError
		reason := fmt.Sprintf("[override] the override for %s could not be used: %v. Nothing was consumed; retry, or mint the override again if it expired.", strings.Join(d.rules, ", "), err)
		if errors.As(err, &spent) {
			reason = "[override] " + spent.Error() + ". This call was not allowed."
		}
		return Result{Decision: DecisionDeny, RuleID: d.rules[0], Reason: reason}
	}
	res := d.result
	res.MatchedOverride = strings.Join(ids, ",")
	return res
}

// Evaluate decides and, when the decision relies on overrides, consumes them. Callers that run further checks
// after the policy (lifecycle hooks, git-gate staged scans) use Decide, then Commit last.
func Evaluate(req Request) Result { return Decide(req).Commit() }

// Decide checks tool paths and every shell script of the call against the active rules and collects ALL
// findings. The call is allowed only when every finding is covered: a permanent finding never is, an
// overridable one only by its own unexpired override token. Decide consumes nothing.
func Decide(req Request) Decision {
	// Single boundary where repo-supplied disabled_rules becomes active: the permanent floor
	// (secret-file-access, override-tamper) can never be switched off by repo config.
	disabled := effectiveDisabledRules(req.Policy.DisabledRules)

	lookPath := req.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	baseDir := strings.TrimSpace(req.Cwd)
	if baseDir == "" {
		baseDir = strings.TrimSpace(req.RepoRoot)
	}
	scopeRoot := strings.TrimSpace(req.RepoRoot)
	if scopeRoot == "" {
		scopeRoot = baseDir
	}

	sc := newScan(req.Policy, disabled, scopeRoot)
	sc.dataDir = strings.TrimSpace(req.DataDir)
	sc.overrides = strings.TrimSpace(req.OverridesDir)
	if req.AnalysisTimeout != 0 {
		sc.timeout = req.AnalysisTimeout
	}
	sc.toolPaths(req.ToolName, req.Paths, baseDir)
	for _, cmd := range append([]string{req.Command}, req.Commands...) {
		if strings.TrimSpace(cmd) != "" {
			sc.evalText(req.Dialect, cmd, baseDir)
		}
	}
	sc.runAdded() // after main's whole reading of the call (added.go)

	if len(sc.findings) == 0 {
		res := Result{Decision: DecisionAllow}
		// rtk rewrites bash text only: PowerShell text is never touched.
		if req.RTKRewrite && req.Dialect == DialectBash && !disabled["rtk-compaction"] && strings.TrimSpace(req.Command) != "" && len(req.Commands) == 0 {
			if rewritten, ok := RewriteForRTK(req.Command, lookPath); ok {
				res.RewrittenCommand = rewritten
			}
		}
		return Decision{result: res}
	}

	found := make([]Finding, len(sc.findings))
	for i, f := range sc.findings {
		found[i] = Finding{RuleID: f.RuleID, ActionKey: f.ActionKey, ActionDigest: ActionDigest(f.RuleID, f.ActionKey, scopeRoot), ScopeRoot: scopeRoot}
	}
	// A permanent finding anywhere denies, alone, with no override hint: no override could ever be enough.
	for _, f := range sc.findings {
		if !isOverridable(f.RuleID) {
			return Decision{result: blockResult(f, false, scopeRoot, len(sc.findings)-1), findings: found}
		}
	}
	note := unapprovedNote(sc.findings, req.Unapproved, req.ApprovalRoot, req.ApprovalErr)
	needs := make([]OverrideNeed, len(sc.findings))
	for i, f := range sc.findings {
		needs[i] = OverrideNeed{RuleID: f.RuleID, ActionKey: f.ActionKey, ScopeRoot: scopeRoot}
	}
	var pending Pending
	missing := needs
	if strings.TrimSpace(req.OverridesDir) != "" {
		pending, missing = CheckOverrides(req.OverridesDir, needs)
	}
	if len(missing) > 0 && req.Remote != nil && strings.TrimSpace(req.OverridesDir) != "" {
		// A phone approval covers every finding of the call or none: terminal tokens found for some are left alone.
		if g := findRemote(req.OverridesDir, req.Remote, found, time.Now().UTC()); g != nil {
			rules := make([]string, 0, len(found))
			for _, f := range found {
				rules = append(rules, f.RuleID)
			}
			return Decision{result: Result{Decision: DecisionAllow, RuleID: found[0].RuleID}, rules: rules, findings: found, remote: g}
		}
	}
	if len(missing) > 0 {
		return Decision{result: withNote(uncoveredResult(sc.findings, missing, scopeRoot), note, req.ApprovalErr != nil), findings: found}
	}
	rules := make([]string, 0, len(pending.needs))
	for _, n := range pending.needs {
		rules = append(rules, n.RuleID)
	}
	return Decision{result: Result{Decision: DecisionAllow, RuleID: sc.findings[0].RuleID}, pending: pending, rules: rules, findings: found}
}

// unapprovedNote explains which findings a repository's unapproved weakening asked to release (see WeakeningNote).
func unapprovedNote(findings []ruleFinding, unapproved []string, approvalRoot string, ledgerErr error) string {
	if len(unapproved) == 0 {
		return ""
	}
	var items []string
	seen := map[string]bool{}
	for _, f := range findings {
		for _, w := range weakeningsFor(f.RuleID, unapproved) {
			if !seen[w] {
				seen[w] = true
				items = append(items, w)
			}
		}
	}
	return WeakeningNote(items, approvalRoot, ledgerErr)
}

// withNote appends note to a deny's reason when it fits, else a short pointer to opskit doctor. The override
// command already in the reason is never cut.
func withNote(res Result, note string, unreadable bool) Result {
	if note == "" {
		return res
	}
	full := res.Reason + " " + cleanText(note)
	if len(full) <= maxBlockReason {
		res.Reason = full
		return res
	}
	short := res.Reason + " (this repository's .opskit.yaml asks to switch this check off; that is not approved on this machine: see opskit doctor)"
	if unreadable {
		short = res.Reason + " (this repository's .opskit.yaml asks to switch this check off; the approvals on this machine could not be read: fix or remove the file opskit doctor names, then approve again)"
	}
	if len(short) <= maxBlockReason {
		res.Reason = short
	}
	return res
}

// OverrideInstruction tells a human how to allow one blocked action: the override command to paste from an
// interactive terminal, or, when any part of that command is not safe to paste into a shell, a note naming that
// part. Every override command ops-kit prints outside the hook's own block message goes through it.
func OverrideInstruction(ruleID, actionKey, scopeRoot string) string {
	if hint, ok := overrideHint(ruleID, actionKey, scopeRoot); ok {
		return "to allow it once, run from an interactive terminal: " + hint
	}
	return unsafeHintNote(ruleID, actionKey, scopeRoot)
}

// overrideHint returns the command a human pastes to allow f once, or ok=false when any part of it contains a
// character outside a small allowlist: the command is pasted into a shell (bash, zsh, PowerShell or cmd), so a
// rule id, action key or directory derived from the agent's command must never carry shell syntax into it.
func overrideHint(ruleID, actionKey, scopeRoot string) (string, bool) {
	if len(unsafeHintParts(ruleID, actionKey, scopeRoot)) > 0 {
		return "", false
	}
	return fmt.Sprintf(`opskit override --rule %s --action "%s" --cwd "%s" --reason "<why>"`, ruleID, actionKey, scopeRoot), true
}

// OverridePrintable reports whether a refusal prints a complete override command for this finding: the rule id,
// action key and repository path are all safe to paste into a shell. A finding the terminal cannot release this way
// must not be released by any other route (phone approval is never offered for it).
func OverridePrintable(ruleID, actionKey, scopeRoot string) bool {
	return len(unsafeHintParts(ruleID, actionKey, scopeRoot)) == 0
}

// unsafeHintParts names the parts of f's override command that fail hintSafe.
func unsafeHintParts(ruleID, actionKey, scopeRoot string) []string {
	var parts []string
	if !hintSafe(ruleID, false) {
		parts = append(parts, "rule id")
	}
	if !hintSafe(actionKey, true) {
		parts = append(parts, "action key")
	}
	if !hintSafe(scopeRoot, true) {
		parts = append(parts, "repository path")
	}
	return parts
}

// unsafeHintNote replaces the override command of a finding whose command would carry unsafe characters, and
// names the part that carries them.
func unsafeHintNote(ruleID, actionKey, scopeRoot string) string {
	parts := unsafeHintParts(ruleID, actionKey, scopeRoot)
	if len(parts) == 0 {
		parts = []string{"action key"}
	}
	verb := "contains"
	if len(parts) > 1 {
		verb = "contain"
	}
	return fmt.Sprintf("This finding cannot be allowed by a pasted override command because its %s %s characters that are not safe to paste into a shell.", strings.Join(parts, " and "), verb)
}

// hintSafe reports whether s may appear in a printed override command. The command is pasted by a human into
// bash, zsh, PowerShell (5.1 or 7) or cmd. The rule id is printed bare, so it is held to letters, digits and
// : . _ / \ = + , @ -. Every other value is printed inside double quotes, and it is printed only when each of those
// shells reads it, so quoted, as exactly its own text. Inside double quotes these characters stay live in at least
// one of them, so a value holding one is refused:
//
//	"  “ ” „        end the quoted value (PowerShell reads the three typographic double quotes as ")
//	$               bash, zsh and PowerShell expand $NAME and $(...) inside double quotes
//	`               command substitution in bash and zsh; PowerShell's escape character
//	%               cmd expands %NAME% inside double quotes, and nothing escapes it there at the prompt
//	!               history expansion at an interactive bash or zsh prompt; cmd's delayed expansion
//	\\ or a final \ bash reads \\ and \" inside double quotes as escapes, and Windows argument parsing reads a
//	                backslash before the closing quote as escaping it: the shells would disagree on the value
//	                (so a network path \\host\share is refused)
//	control and format characters (newline, tab, escape, bidi overrides, zero-width marks, line separators)
//	                end the line or hide from the human what they paste
//
// Every other character is inert inside double quotes in all four shells, among them space ~ ( ) & | ; < > ^ ' +
// , = @ # [ ] { } * ? and letters outside ASCII, so ordinary paths (C:\Program Files (x86), RUNNER~1, a name
// with an accent) print a working command. This assumes opskit runs as a native executable, as every install
// method provides (Scoop's shims are executables): a .cmd or .bat wrapper would hand its arguments to cmd again.
func hintSafe(s string, quoted bool) bool {
	if strings.TrimSpace(s) == "" || strings.HasSuffix(s, `\`) || strings.Contains(s, `\\`) {
		return false
	}
	if !quoted {
		for _, r := range s {
			switch {
			case r < utf8.RuneSelf && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'):
			case r >= utf8.RuneSelf && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			case strings.ContainsRune(`:._/\=+,@-`, r):
			default:
				return false
			}
		}
		return true
	}
	for _, r := range s {
		if strings.ContainsRune(hintRefused, r) || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

// hintRefused is the characters that stay live inside double quotes in bash, zsh, PowerShell or cmd (see hintSafe).
const hintRefused = "\"\u201c\u201d\u201e$`%!"

// blockResult renders one blocking finding. others counts further findings not shown.
func blockResult(f ruleFinding, overridable bool, scopeRoot string, others int) Result {
	guidance := cleanText(f.Guidance)
	desc := cleanText(f.Reason)
	hint, hintOK := "", false
	if overridable {
		hint, hintOK = overrideHint(f.RuleID, f.ActionKey, scopeRoot)
	}
	render := func(desc, hint string, hintOK bool) (string, string) {
		g := guidance
		tail := ""
		if overridable {
			tail = unsafeHintNote(f.RuleID, f.ActionKey, scopeRoot)
			if hintOK {
				tail = "To allow once from an interactive terminal: " + hint
			}
		}
		if tail != "" {
			if g != "" {
				g += " " + tail
			} else {
				g = tail
			}
		}
		reason := fmt.Sprintf("[%s] %s", f.RuleID, desc)
		if g != "" {
			reason = fmt.Sprintf("[%s] %s (%s)", f.RuleID, desc, g)
		}
		if others > 0 {
			reason += fmt.Sprintf(" (+%d more %s)", others, plural(others, "finding", "findings"))
		}
		return reason, g
	}
	reason, g := render(desc, hint, hintOK)
	if len(reason) > maxBlockReason {
		// Shorten the description, never the override command; a command that cannot fit is not printed.
		room := len(desc) - (len(reason) - maxBlockReason)
		if room >= 40 {
			reason, g = render(truncate(desc, room), hint, hintOK)
		} else {
			reason, g = render(truncate(desc, 160), "", false)
			if hintOK {
				note := unsafeHintNote(f.RuleID, f.ActionKey, scopeRoot)
				reason = strings.Replace(reason, note, "Its override command is too long to print; split the command into smaller ones.", 1)
				g = strings.Replace(g, note, "Its override command is too long to print; split the command into smaller ones.", 1)
			}
		}
	}
	res := Result{
		Decision:    DecisionDeny,
		RuleID:      f.RuleID,
		Reason:      boundReason(reason),
		Guidance:    g,
		Overridable: overridable,
		ActionKey:   f.ActionKey,
	}
	res.ActionDigest = ActionDigest(f.RuleID, f.ActionKey, scopeRoot)
	return res
}

// uncoveredResult renders a deny whose findings are all overridable but some lack a token: each uncovered
// finding up to maxListedFindings with its own override command, then a count of the rest. Override commands
// are printed whole or not at all.
func uncoveredResult(all []ruleFinding, missing []OverrideNeed, scopeRoot string) Result {
	byKey := map[string]ruleFinding{}
	for _, f := range all {
		byKey[f.RuleID+"\x00"+f.ActionKey] = f
	}
	uncovered := make([]ruleFinding, 0, len(missing))
	for _, n := range missing {
		uncovered = append(uncovered, byKey[n.RuleID+"\x00"+n.ActionKey])
	}
	covered := len(all) - len(uncovered)
	if len(uncovered) == 1 {
		res := blockResult(uncovered[0], true, scopeRoot, 0)
		if covered > 0 {
			note := fmt.Sprintf(" (%d other %s already covered by an override, not consumed)", covered, plural(covered, "finding", "findings"))
			if len(res.Reason)+len(note) <= maxBlockReason {
				res.Reason += note
			}
		}
		return res
	}
	listed := uncovered
	if len(listed) > maxListedFindings {
		listed = listed[:maxListedFindings]
	}
	build := func(descLen, cmds int) string {
		var b strings.Builder
		fmt.Fprintf(&b, "%d findings need a one-time override", len(uncovered))
		if covered > 0 {
			fmt.Fprintf(&b, " (%d more already covered, not consumed)", covered)
		}
		b.WriteString(":")
		for i, f := range listed {
			fmt.Fprintf(&b, " %d) [%s] %s", i+1, f.RuleID, truncate(cleanText(f.Reason), descLen))
		}
		if len(uncovered) > len(listed) {
			fmt.Fprintf(&b, " (+%d more uncovered; rerun after granting these to see them)", len(uncovered)-len(listed))
		}
		b.WriteString(". To allow once, a human runs each from an interactive terminal:")
		for i, f := range listed {
			if i == cmds {
				fmt.Fprintf(&b, " (+%d more override %s not shown; rerun after granting these)", len(listed)-cmds, plural(len(listed)-cmds, "command", "commands"))
				break
			}
			if hint, ok := overrideHint(f.RuleID, f.ActionKey, scopeRoot); ok {
				fmt.Fprintf(&b, " %d) %s", i+1, hint)
			} else {
				fmt.Fprintf(&b, " %d) %s", i+1, unsafeHintNote(f.RuleID, f.ActionKey, scopeRoot))
			}
		}
		return b.String()
	}
	reason := build(160, len(listed))
	for _, descLen := range []int{80, 40} {
		if len(reason) <= maxBlockReason {
			break
		}
		reason = build(descLen, len(listed))
	}
	for cmds := len(listed) - 1; len(reason) > maxBlockReason && cmds >= 0; cmds-- {
		reason = build(40, cmds)
	}
	first := uncovered[0]
	return Result{
		Decision:     DecisionDeny,
		RuleID:       first.RuleID,
		Reason:       boundReason(reason),
		Overridable:  true,
		ActionKey:    first.ActionKey,
		ActionDigest: ActionDigest(first.RuleID, first.ActionKey, scopeRoot),
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// truncate shortens s to at most n bytes, cutting on a character boundary.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - 3
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

func boundReason(s string) string { return truncate(cleanText(s), maxBlockReason) }

// cleanText removes terminal escape sequences and every other control or non-printable character from text
// derived from the agent's command before it reaches a block message.
func cleanText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x1b || r == 0x9b { // ESC / CSI: skip the whole sequence
			i += size
			if i < len(s) && (s[i] == '[' || r == 0x9b) {
				if s[i] == '[' {
					i++
				}
				for i < len(s) && !(s[i] >= 0x40 && s[i] <= 0x7e) {
					i++
				}
				i++
			} else if i < len(s) && (s[i] == ']' || s[i] == 'P' || s[i] == '_' || s[i] == '^') {
				for i < len(s) && s[i] != 0x07 && !(s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\') {
					i++
				}
				if i < len(s) && s[i] == 0x1b {
					i++
				}
				i++
			} else if i < len(s) {
				i++
			}
			continue
		}
		i += size
		if r == utf8.RuneError && size == 1 || r != ' ' && !unicode.IsPrint(r) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func resolveAbsForCompare(baseDir, p string) string {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if cleaned == "" || cleaned == "." {
		return cleaned
	}
	if !filepath.IsAbs(cleaned) && baseDir != "" {
		cleaned = filepath.Join(baseDir, cleaned)
	}
	if abs, err := filepath.Abs(cleaned); err == nil {
		return abs
	}
	return cleaned
}
