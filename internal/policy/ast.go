package policy

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"mvdan.cc/sh/v3/syntax"
)

const (
	maxASTDepth     = 32
	maxWrapperDepth = 8
)

var (
	wrapperCommands = map[string]bool{
		"env": true, "sudo": true, "command": true, "builtin": true,
		"exec": true, "nohup": true, "nice": true, "ionice": true,
		"time": true, "stdbuf": true, "timeout": true, "xargs": true, "watch": true,
		// zsh precommands and repeat (Antigravity on macOS runs zsh -c): they run the command that follows.
		"noglob": true, "nocorrect": true, "-": true, "repeat": true,
	}
	subshellCommands = map[string]bool{
		"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
		"ash": true, "pwsh": true, "powershell": true, "cmd": true, "eval": true,
		"script": true, // script -c "<command>" runs it under a new pty
	}
	networkFetchCommands = map[string]bool{
		"curl": true, "wget": true, "fetch": true, "http": true, "xh": true,
	}
	shellSinkCommands = map[string]bool{
		"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
		"pwsh": true, "powershell": true, "python": true, "python3": true, "node": true,
		"ruby": true, "perl": true, "iex": true, "invoke-expression": true,
	}
)

// scan is one evaluation: it walks every command of a call and records every finding, so the call can be
// allowed only when each finding is covered by an override.
type scan struct {
	pol       formats.PolicyConfig
	disabled  map[string]bool
	scopeRoot string
	dataDir   string // machine data directory, for guardFile
	dataDirC  string // its comparable form, once resolved
	canons    map[string]*paths.Canonicalizer
	psSpell   bool // the text being read is PowerShell's: "\" separates names on every system (canon)
	cwdMoved  bool // a cd or pushd ran earlier in the call: later relative paths have no known place by their text
	// tr follows the folders the current text may have moved to (cwd.go), nil before its first cd; at is the folder
	// a command is being judged in ("": the text's own reading). cdDirect is the call being judged when it is a cd
	// at the text's top level; cdFuzzy counts the enclosing parts that are not followed exactly (pipelines,
	// background and negated statements); cdNoExact: the text changed what a cd does; cdPending are folders it
	// named for a cd (CDPATH and the like) before the tracker was made. noCwdTracking switches the following off
	// (tests only: the text's own reading alone).
	tr            *cwdTrack
	at            string
	cdDirect      any
	cdFuzzy       int
	cdNoExact     bool
	cdPending     []string
	noCwdTracking bool
	// cwdInApprovals: a cd earlier in the call went into the approvals folder (or may have): every later write whose
	// place is not known is refused.
	cwdInApprovals bool
	// cwdInDataDir: a cd earlier in the call went into the data directory (or may have): a later relative path
	// into its approvals folder counts as that folder.
	cwdInDataDir bool

	// psNames: the call's text is PowerShell, so its cmdlet names join the rule tables (psSecretReaders and the
	// like); a bash call never sees them. work is what reading PowerShell has spent of psBudget.
	psNames bool
	work    int
	// psUnreadRefused: pwsh was started from bash, where text run that cannot be read in advance is refused.
	psUnreadRefused bool
	pipeStages      int // pipeline stages read for pipe-to-shell: once each, however long the pipeline
	overBudget      bool
	noBraces        bool      // the command being judged was run by PowerShell or cmd.exe, which do not expand braces
	psEach          *psListed // inside a ForEach-Object script block: what $_ stands for

	memo        *paths.Memo // file-system answers for this decision, shared by every path it resolves
	memoCharged int         // the memo's lookups already charged to work

	findings []ruleFinding
	seen     map[string]bool
}

func newScan(pol formats.PolicyConfig, disabled map[string]bool, scopeRoot string) *scan {
	return &scan{pol: pol, disabled: disabled, scopeRoot: scopeRoot, seen: map[string]bool{}}
}

// add records a finding once per (rule, action key): one override token covers exactly that pair.
func (s *scan) add(f *ruleFinding) {
	if f == nil {
		return
	}
	k := f.RuleID + "\x00" + f.ActionKey
	if s.seen[k] {
		return
	}
	s.seen[k] = true
	s.findings = append(s.findings, *f)
}

func (s *scan) addAll(fs []*ruleFinding) {
	for _, f := range fs {
		s.add(f)
	}
}

func (s *scan) evalShell(command string, env map[string]string, depth int, baseDir string) {
	prevSpell := s.psSpell
	s.psSpell = false
	defer func() { s.psSpell = prevSpell }()
	if depth > maxASTDepth {
		s.add(&ruleFinding{
			RuleID:    "indirect-shell-exec",
			Reason:    "shell evaluation exceeded maximum AST nesting depth",
			ActionKey: "ast:depth",
		})
		return
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	prog, err := parser.Parse(strings.NewReader(command), "")
	if err != nil {
		// Fallback attempt with POSIX mode before failing closed on high-risk unparseable lines.
		posixParser := syntax.NewParser(syntax.Variant(syntax.LangPOSIX))
		if p2, err2 := posixParser.Parse(strings.NewReader(command), ""); err2 == nil {
			prog = p2
			err = nil
		}
	}
	if err != nil {
		if !s.disabled["unparsed-shell"] && looksPotentiallyHazardous(command) {
			s.add(&ruleFinding{
				RuleID:    "unparsed-shell",
				Reason:    fmt.Sprintf("could not safely parse shell command (%v); failing closed", err),
				ActionKey: "unparsed-shell",
			})
		}
		return
	}

	for _, stmt := range prog.Stmts {
		s.walkStmt(stmt, env, depth+1, baseDir)
	}
}

func looksPotentiallyHazardous(cmd string) bool {
	lower := strings.ToLower(cmd)
	if strings.ContainsAny(cmd, "|;&$><`") {
		return true
	}
	for _, kw := range []string{"rm ", "git ", "curl ", "wget ", ".env", ".ssh", "override", "dd ", "mkfs"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func (s *scan) walkStmt(stmt *syntax.Stmt, env map[string]string, depth int, baseDir string) {
	if stmt == nil {
		return
	}
	if depth > maxASTDepth {
		s.add(&ruleFinding{
			RuleID:    "indirect-shell-exec",
			Reason:    "shell statement nesting depth exceeded limit",
			ActionKey: "ast:depth",
		})
		return
	}

	// A cd in a negated or background statement is not followed exactly; a background statement runs in a subshell,
	// so after it the shell is where it was (cwd.go).
	if stmt.Negated || stmt.Background {
		s.cdFuzzy++
		saved := s.cdSaved()
		defer func() {
			s.cdFuzzy--
			if stmt.Background {
				s.cdBack(saved)
			}
		}()
	}
	// Inspect all I/O redirections (< .env, > .git/hooks/pre-commit, 2> ~/.opskit/override, <<< / <<EOF).
	for _, redir := range stmt.Redirs {
		s.inspectWordSubstitutions(redir.Word, env, depth+1, baseDir)
		s.inspectWordSubstitutions(redir.Hdoc, env, depth+1, baseDir)
		if redir.Op == syntax.Hdoc || redir.Op == syntax.DashHdoc || redir.Op == syntax.WordHdoc {
			cmdNorm, okCmd := firstStmtCommandName(stmt, env)
			if okCmd && (subshellCommands[cmdNorm] || isScriptInterpreter(cmdNorm)) {
				var body string
				if redir.Op == syntax.WordHdoc && redir.Word != nil {
					if b, ok := resolveWord(redir.Word, env); ok {
						body = b
					}
				} else if redir.Hdoc != nil {
					if b, ok := resolveWord(redir.Hdoc, env); ok {
						body = b
					}
				}
				if strings.TrimSpace(body) != "" {
					if subshellCommands[cmdNorm] {
						s.evalShell(body, copyEnv(env), depth+1, baseDir)
					} else {
						s.interpreterSnippet(cmdNorm, body, baseDir)
					}
				}
			}
			continue
		}
		if redir.Word != nil {
			target, ok := resolveWord(redir.Word, env)
			s.checkRedirTarget(baseDir, target, ok, redirPosition(redir.Op))
		}
	}

	s.walkCmd(stmt.Cmd, env, depth+1, baseDir)
}

// checkRedirTarget judges the target of a redirection. A word that cannot be resolved is judged by its literal
// text for the guard's files, as an argument is; a secret file only when it resolved.
func (s *scan) checkRedirTarget(baseDir, target string, ok bool, pos guardPosition) {
	s.atPlaces(baseDir, 1, func(dir string, _ func(string) string) {
		if what, hit := s.guardFile(dir, target, pos); hit {
			s.add(&ruleFinding{
				RuleID:    ruleOverrideTamper,
				Reason:    fmt.Sprintf("shell redirection targets %s %q", what, target),
				ActionKey: "override-tamper:redir",
				Guidance:  guardGuidance,
			})
		}
	})
	if ok && isSecretTargetMemo(s.lookups(), baseDir, target, s.pol.ExtraSecretPaths) {
		s.add(&ruleFinding{
			RuleID:    ruleSecretFileAccess,
			Reason:    fmt.Sprintf("shell redirection references protected secret file %q", target),
			ActionKey: "secret:redir:" + target,
		})
	}
}

func (s *scan) walkCmd(cmd syntax.Command, env map[string]string, depth int, baseDir string) {
	if cmd == nil {
		return
	}
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		s.evalCallExpr(c, env, depth, baseDir)
	case *syntax.BinaryCmd:
		// The parts of a list or pipeline are statements of the same level: a long a && b && c chain is not
		// nesting (the parser builds it as one).
		stages := []*syntax.Stmt{c.X, c.Y}
		if c.Op == syntax.Pipe || c.Op == syntax.PipeAll {
			// A pipeline is read once, at its outermost |: its stages left to right. A download in one stage flows
			// on to every later stage, so a later shell runs it.
			stages = pipeStages(c)
			s.cdFuzzy++ // a cd in a pipeline stage is not followed exactly
			defer func() { s.cdFuzzy-- }()
			fetched := false
			for _, st := range stages {
				s.pipeStages++
				name, ok := firstStmtCommandName(st, env)
				if fetched && ok && shellSinkCommands[name] && !s.disabled["pipe-to-shell"] {
					s.add(&ruleFinding{
						RuleID:    "pipe-to-shell",
						Reason:    "piping network or encoded payload directly into a shell/interpreter is blocked",
						ActionKey: "pipe-to-shell",
					})
				}
				fetched = fetched || ok && networkFetchCommands[name]
			}
		}
		if c.Op == syntax.AndStmt {
			// y in "x && y" runs only when x succeeded: after a cd followed exactly, only where it led. What follows
			// the list may also run where x stopped.
			s.walkStmt(c.X, env, depth-1, baseDir)
			afterX := s.cdSaved()
			s.cdLed(lastCall(c.X))
			s.walkStmt(c.Y, env, depth-1, baseDir)
			s.cdJoin(afterX)
			return
		}
		for _, st := range stages {
			s.walkStmt(st, env, depth-1, baseDir)
		}
	case *syntax.Subshell:
		// A cd in a subshell does not move the shell that started it.
		saved := s.cdSaved()
		for _, st := range c.Stmts {
			s.walkStmt(st, copyEnv(env), depth+1, baseDir)
		}
		s.cdBack(saved)
	case *syntax.Block:
		for _, st := range c.Stmts {
			s.walkStmt(st, env, depth+1, baseDir)
		}
	case *syntax.IfClause:
		for cur := c; cur != nil; cur = cur.Else {
			for _, st := range cur.Cond {
				s.walkStmt(st, env, depth+1, baseDir)
			}
			for _, st := range cur.Then {
				s.walkStmt(st, env, depth+1, baseDir)
			}
		}
	case *syntax.WhileClause:
		for _, st := range c.Cond {
			s.walkStmt(st, env, depth+1, baseDir)
		}
		for _, st := range c.Do {
			s.walkStmt(st, env, depth+1, baseDir)
		}
	case *syntax.ForClause:
		if wi, ok := c.Loop.(*syntax.WordIter); ok && wi != nil && wi.Name != nil {
			loopEnv := copyEnv(env)
			bound := false
			if len(wi.Items) == 0 {
				s.cdVar(wi.Name.Value, "", false) // "for HOME; do": the positional parameters
			}
			for _, item := range wi.Items {
				s.inspectWordSubstitutions(item, env, depth+1, baseDir)
				val, okVal := resolveWord(item, env)
				s.cdVar(wi.Name.Value, val, okVal)
				if okVal {
					iterEnv := copyEnv(env)
					iterEnv[wi.Name.Value] = val
					bound = true
					for _, st := range c.Do {
						s.walkStmt(st, iterEnv, depth+1, baseDir)
					}
				}
			}
			if bound {
				return
			}
			for _, st := range c.Do {
				s.walkStmt(st, loopEnv, depth+1, baseDir)
			}
			return
		}
		for _, st := range c.Do {
			s.walkStmt(st, env, depth+1, baseDir)
		}
	case *syntax.CaseClause:
		for _, item := range c.Items {
			for _, st := range item.Stmts {
				s.walkStmt(st, env, depth+1, baseDir)
			}
		}
	case *syntax.FuncDecl:
		if c.Name != nil {
			s.cdShadow(c.Name.Value)
		}
		s.walkStmt(c.Body, copyEnv(env), depth+1, baseDir)
	case *syntax.TimeClause:
		s.walkStmt(c.Stmt, env, depth+1, baseDir)
	case *syntax.CoprocClause:
		s.walkStmt(c.Stmt, env, depth+1, baseDir)
	case *syntax.DeclClause:
		for _, a := range c.Args {
			if a.Name != nil {
				val, ok := "", false
				if a.Value != nil {
					val, ok = resolveWord(a.Value, env)
				}
				s.cdVar(a.Name.Value, val, ok) // export HOME=..., declare CDPATH, local OLDPWD
			} else if a.Value != nil {
				if w, ok := resolveWord(a.Value, env); ok {
					name, val, _ := strings.Cut(w, "=")
					s.cdVar(name, val, true) // declare "$x" spelled out: export "CDPATH=..."
				}
			}
			if a.Value != nil {
				s.inspectWordSubstitutions(a.Value, env, depth+1, baseDir)
				s.programVar(a, env, depth, baseDir)
				if val, ok := resolveWord(a.Value, env); ok && a.Name != nil {
					env[a.Name.Value] = val
					delete(env, spelledKey(a.Name.Value))
				} else if a.Name != nil {
					keepSpelling(env, a.Name.Value, val)
				}
			}
		}
	}
}

func (s *scan) evalCallExpr(call *syntax.CallExpr, env map[string]string, depth int, baseDir string) {
	localAssigns := map[string]string{}
	for _, a := range call.Assigns {
		if a.Value != nil {
			s.inspectWordSubstitutions(a.Value, env, depth+1, baseDir)
			s.programVar(a, env, depth, baseDir)
		}
		if a.Name != nil {
			val, ok := "", a.Value == nil
			if a.Value != nil {
				val, ok = resolveWord(a.Value, env)
			}
			s.cdVar(a.Name.Value, val, ok) // CDPATH=... cd x, HOME=..., PWD=...
		}
		if a.Name != nil && a.Value != nil {
			if val, ok := resolveWord(a.Value, env); ok {
				localAssigns[a.Name.Value] = val
				if len(call.Args) == 0 {
					env[a.Name.Value] = val
					delete(env, spelledKey(a.Name.Value))
				}
			} else if len(call.Args) == 0 {
				delete(env, a.Name.Value)
				keepSpelling(env, a.Name.Value, val)
			}
		}
	}
	if len(call.Args) == 0 {
		return
	}

	for _, w := range call.Args {
		s.inspectWordSubstitutions(w, env, depth+1, baseDir)
	}

	resolvedArgs := make([]string, len(call.Args))
	argOK := make([]bool, len(call.Args))
	for i, w := range call.Args {
		resolvedArgs[i], argOK[i] = resolveWord(w, env)
	}

	if !argOK[0] {
		if !s.disabled["indirect-shell-exec"] && looksDangerousArgs(resolvedArgs[1:]) {
			s.add(&ruleFinding{
				RuleID:    "indirect-shell-exec",
				Reason:    "dynamic/unresolvable command expansion paired with hazardous arguments is blocked",
				ActionKey: "indirect-shell-exec:dynamic",
			})
		}
		return
	}

	// A cd that is a statement of the text's own top level (depth 2: the text's list, or an && / || chain of it, read
	// at the same level) is followed exactly; any other is not (cwd.go).
	if depth == 2 && s.cdFuzzy == 0 && cwdCommands[normalizeCommandName(resolvedArgs[0])] {
		s.cdDirect = call
	}
	s.evalUnwrappedCommand(resolvedArgs[0], resolvedArgs[1:], argOK[1:], localAssigns, env, depth, baseDir)
	s.cdDirect = nil
}

// lastCall is the call whose success x's success means: x itself when it is a simple command, the right side of an
// "&&" chain, nil for anything else (a negated or background statement, ||, a pipeline, a compound command).
func lastCall(x *syntax.Stmt) any {
	if x == nil || x.Negated || x.Background {
		return nil
	}
	switch c := x.Cmd.(type) {
	case *syntax.CallExpr:
		return c
	case *syntax.BinaryCmd:
		if c.Op == syntax.AndStmt {
			return lastCall(c.Y)
		}
	}
	return nil
}

func (s *scan) evalUnwrappedCommand(cmdName string, args []string, argOK []bool, assigns, env map[string]string, depth int, baseDir string) {
	curCmd := cmdName
	curArgs := args
	curOK := argOK
	curAssigns := copyEnv(assigns)
	usedXargs := false

	for step := 0; step < maxWrapperDepth; step++ {
		norm := normalizeCommandName(curCmd)
		if norm == "env" {
			s.evalEnvSplitStrings(curArgs, curOK, env, depth, baseDir)
		}
		if wrapperCommands[norm] {
			if norm == "xargs" {
				usedXargs = true
			}
			nextCmd, nextArgs, nextOK, extraAssigns, handled := stripWrapper(norm, curArgs, curOK)
			for k, v := range extraAssigns {
				curAssigns[k] = v
			}
			if !handled || nextCmd == "" {
				return
			}
			curCmd = nextCmd
			curArgs = nextArgs
			curOK = nextOK
			continue
		}

		if norm == "pwsh" || norm == "powershell" {
			// PowerShell's command line is read as PowerShell reads it, with its cmdlet names, not as bash; text it
			// runs that cannot be read in advance is refused, as for bash -c.
			ps, unread := s.psNames, s.psUnreadRefused
			s.psNames, s.psUnreadRefused = true, true
			s.psCLI(norm, curArgs, curOK, curAssigns, depth, baseDir)
			s.psNames, s.psUnreadRefused = ps, unread
			s.commandRules(curCmd, curArgs, curOK, curAssigns, baseDir)
			return
		}

		// A launcher, or `cmd /c` / PowerShell -Command given several words, runs the rest as a command of its own.
		if argv, argvOK, found := innerCommand(norm, curArgs, curOK); found {
			if !argvOK[0] {
				if !s.disabled["indirect-shell-exec"] {
					s.add(&ruleFinding{
						RuleID:    "indirect-shell-exec",
						Reason:    fmt.Sprintf("%s runs a command whose name cannot be read in advance", norm),
						ActionKey: "indirect-shell-exec:" + norm,
					})
				}
				return
			}
			if len(argv) == 1 && strings.ContainsAny(argv[0], " \t") {
				s.evalShell(argv[0], copyEnv(env), depth+1, baseDir) // one word holding a command line: runas "..."
				return
			}
			curCmd, curArgs, curOK = argv[0], argv[1:], argvOK[1:]
			continue
		}

		if subshellCommands[norm] {
			if inline, isStatic, hasInline := extractSubshellInline(norm, curArgs, curOK); hasInline {
				if !isStatic && !s.disabled["indirect-shell-exec"] {
					s.add(&ruleFinding{
						RuleID:    "indirect-shell-exec",
						Reason:    fmt.Sprintf("dynamic %s execution cannot be statically verified", norm),
						ActionKey: "indirect-shell-exec:" + norm,
					})
				} else {
					s.evalShell(inline, copyEnv(env), depth+1, baseDir)
				}
			}
		}

		if usedXargs && !s.disabled["destructive-fs"] && isXargsRecursiveDeleteWithoutSafeTarget(norm, curArgs) {
			s.add(&ruleFinding{
				RuleID:    "destructive-fs",
				Reason:    fmt.Sprintf("xargs feeding stdin paths into recursive delete (%s) is blocked", norm),
				ActionKey: "xargs:" + norm,
			})
		}

		s.commandRules(curCmd, curArgs, curOK, curAssigns, baseDir)
		return
	}

	s.add(&ruleFinding{
		RuleID:    "indirect-shell-exec",
		Reason:    "command wrapper nesting exceeded safety depth",
		ActionKey: "indirect-shell-exec:depth",
	})
}

// programVars hold a command line that a program the text starts runs (git, ssh, less, man, the shell's prompt).
var programVars = map[string]bool{
	"GIT_SSH_COMMAND": true, "GIT_PAGER": true, "GIT_EDITOR": true, "GIT_SEQUENCE_EDITOR": true, "GIT_EXTERNAL_DIFF": true,
	"GIT_ASKPASS": true, "SSH_ASKPASS": true, "GIT_PROXY_COMMAND": true, "PAGER": true, "EDITOR": true, "VISUAL": true,
	"MANPAGER": true, "LESSOPEN": true, "LESSCLOSE": true, "BROWSER": true, "PROMPT_COMMAND": true,
}

// programVar judges the value of a program variable the text sets as the command line it will be (runsProgram).
// Set to itself with a literal default (EDITOR="${EDITOR:-vi}"), it keeps what it was or is that default.
func (s *scan) programVar(a *syntax.Assign, env map[string]string, depth int, baseDir string) {
	if a.Name == nil || !programVars[a.Name.Value] {
		return
	}
	v, ok := resolveWord(a.Value, env)
	parts := a.Value.Parts
	if len(parts) == 1 {
		if dq, isDQ := parts[0].(*syntax.DblQuoted); isDQ {
			parts = dq.Parts
		}
	}
	if len(parts) == 1 {
		if p, isPE := parts[0].(*syntax.ParamExp); isPE && p.Param != nil && p.Param.Value == a.Name.Value &&
			p.Exp != nil && (p.Exp.Op == syntax.DefaultUnset || p.Exp.Op == syntax.DefaultUnsetOrNull) {
			v, ok = resolveWord(p.Exp.Word, env)
		}
	}
	s.runsProgram(a.Name.Value, v, ok, env, depth, baseDir)
}

func (s *scan) evalEnvSplitStrings(args []string, ok []bool, env map[string]string, depth int, baseDir string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		var snippet string
		snippetOK := true
		hasSnippet := false
		switch {
		case a == "-S" || a == "--split-string":
			if i+1 < len(args) {
				snippet = args[i+1]
				snippetOK = i+1 < len(ok) && ok[i+1]
				hasSnippet = true
				i++
			}
		case strings.HasPrefix(a, "-S") && len(a) > 2:
			snippet = strings.TrimPrefix(a, "-S")
			snippetOK = i < len(ok) && ok[i]
			hasSnippet = true
		case strings.HasPrefix(a, "--split-string="):
			snippet = strings.TrimPrefix(a, "--split-string=")
			snippetOK = i < len(ok) && ok[i]
			hasSnippet = true
		}
		if hasSnippet {
			if !snippetOK && !s.disabled["indirect-shell-exec"] {
				s.add(&ruleFinding{
					RuleID:    "indirect-shell-exec",
					Reason:    "dynamic env -S split-string execution cannot be statically verified",
					ActionKey: "indirect-shell-exec:env-S",
				})
				continue
			}
			s.evalShell(snippet, copyEnv(env), depth+1, baseDir)
		}
	}
}

func isXargsRecursiveDeleteWithoutSafeTarget(norm string, args []string) bool {
	if norm != "rm" && norm != "del" && norm != "rmdir" && norm != "rd" && norm != "remove-item" && norm != "ri" {
		return false
	}
	recursive := norm == "rmdir" || norm == "rd"
	hasTarget := false
	endOfFlags := false
	for _, a := range args {
		if a == "--" {
			endOfFlags = true
			continue
		}
		if !endOfFlags && strings.HasPrefix(a, "-") {
			lower := strings.ToLower(a)
			if lower == "--recursive" || lower == "-recurse" || (!strings.HasPrefix(lower, "--") && strings.ContainsRune(lower[1:], 'r')) {
				recursive = true
			}
			continue
		}
		hasTarget = true
	}
	return recursive && !hasTarget
}

func stripWrapper(norm string, args []string, ok []bool) (string, []string, []bool, map[string]string, bool) {
	extraAssigns := map[string]string{}
	i := 0
	skipOneValFlags := map[string]bool{}
	switch norm {
	case "env":
		skipOneValFlags = map[string]bool{"-u": true, "--unset": true, "-C": true, "--chdir": true, "-S": true, "--split-string": true}
		for i < len(args) {
			a := args[i]
			if a == "--" {
				i++
				break
			}
			if skipOneValFlags[a] {
				i += 2
				continue
			}
			if strings.HasPrefix(a, "-") {
				i++
				continue
			}
			if k, v, hasEq := strings.Cut(a, "="); hasEq && k != "" {
				extraAssigns[k] = v
				i++
				continue
			}
			break
		}
	case "sudo":
		skipOneValFlags = map[string]bool{"-u": true, "-g": true, "-h": true, "-p": true, "-c": true, "-r": true, "-t": true}
		for i < len(args) {
			a := args[i]
			if a == "--" {
				i++
				break
			}
			if skipOneValFlags[a] {
				i += 2
				continue
			}
			if strings.HasPrefix(a, "-") {
				i++
				continue
			}
			break
		}
	case "timeout":
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			if (args[i] == "-s" || args[i] == "--signal" || args[i] == "-k" || args[i] == "--kill-after") && i+1 < len(args) {
				i += 2
				continue
			}
			i++
		}
		if i < len(args) {
			i++ // duration operand
		}
	case "nice", "stdbuf", "ionice", "xargs", "watch":
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			if (args[i] == "-n" || args[i] == "-c" || args[i] == "-i" || args[i] == "-o" || args[i] == "-e" ||
				args[i] == "-I" || args[i] == "-L" || args[i] == "-P" || args[i] == "-d" || args[i] == "-s") && i+1 < len(args) {
				i += 2
				continue
			}
			i++
		}
	case "repeat":
		i = 1 // the count
	default:
		// command, builtin, exec, nohup, time, noglob, nocorrect, -
		for i < len(args) && strings.HasPrefix(args[i], "-") {
			if args[i] == "--" {
				i++
				break
			}
			i++
		}
	}
	if i >= len(args) {
		return "", nil, nil, extraAssigns, false
	}
	return args[i], args[i+1:], ok[i+1:], extraAssigns, true
}

func extractSubshellInline(norm string, args []string, ok []bool) (string, bool, bool) {
	if norm == "eval" {
		if len(args) == 0 {
			return "", true, false
		}
		allOK := true
		for _, b := range ok {
			if !b {
				allOK = false
			}
		}
		return strings.Join(args, " "), allOK, true
	}
	for i := 0; i < len(args); i++ {
		lower := strings.ToLower(args[i])
		isShortClusterC := strings.HasPrefix(lower, "-") && !strings.HasPrefix(lower, "--") && len(lower) >= 2 && strings.ContainsRune(lower[1:], 'c') && lower != "-command"
		if (lower == "/c" || lower == "/k") && i+1 < len(args) {
			return args[i+1], ok[i+1], true // several words are a command: innerCommand
		}
		if lower == "-command" || isShortClusterC {
			if i+1 < len(args) {
				return args[i+1], ok[i+1], true
			}
		}
	}
	return "", false, false
}

// pipeStages lists a pipeline's stages left to right. The parser nests a | b | c as (a | b) | c; an inner
// pipeline is unfolded unless its statement carries something of its own (a redirection, !, &).
func pipeStages(c *syntax.BinaryCmd) []*syntax.Stmt {
	var rev []*syntax.Stmt
	for {
		rev = append(rev, c.Y)
		inner, ok := c.X.Cmd.(*syntax.BinaryCmd)
		if !ok || inner.Op != syntax.Pipe && inner.Op != syntax.PipeAll || len(c.X.Redirs) > 0 || c.X.Negated || c.X.Background {
			rev = append(rev, c.X)
			break
		}
		c = inner
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

func firstStmtCommandName(stmt *syntax.Stmt, env map[string]string) (string, bool) {
	if stmt == nil {
		return "", false
	}
	switch c := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		if len(c.Args) == 0 {
			return "", false
		}
		args := make([]string, len(c.Args))
		ok := make([]bool, len(c.Args))
		for i, w := range c.Args {
			args[i], ok[i] = resolveWord(w, env)
		}
		if !ok[0] {
			return "", false
		}
		cur := normalizeCommandName(args[0])
		curArgs, curOK := args[1:], ok[1:]
		for step := 0; step < maxWrapperDepth && wrapperCommands[cur]; step++ {
			next, nextArgs, nextOK, _, okStrip := stripWrapper(cur, curArgs, curOK)
			if !okStrip || next == "" {
				break
			}
			cur = normalizeCommandName(next)
			curArgs, curOK = nextArgs, nextOK
		}
		return cur, true
	case *syntax.BinaryCmd:
		return firstStmtCommandName(c.X, env)
	}
	return "", false
}

func (s *scan) inspectWordSubstitutions(word *syntax.Word, env map[string]string, depth int, baseDir string) {
	if word == nil {
		return
	}
	// A command substitution runs in a subshell: a cd in it does not move the command it is part of.
	sub := func(stmts []*syntax.Stmt) {
		saved := s.cdSaved()
		for _, st := range stmts {
			s.walkStmt(st, copyEnv(env), depth+1, baseDir)
		}
		s.cdBack(saved)
	}
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.CmdSubst:
			sub(p.Stmts)
		case *syntax.ProcSubst:
			sub(p.Stmts)
		case *syntax.DblQuoted:
			s.inspectWordSubstitutions(&syntax.Word{Parts: p.Parts}, env, depth, baseDir)
		case *syntax.ParamExp:
			// ${!x} reads the variable x names; bash evaluates a subscript in that name ("a[$(cmd)]"), running
			// what it holds.
			if p.Excl && p.Param != nil && p.Index == nil && p.Names == 0 {
				v := env[p.Param.Value]
				if i := strings.IndexByte(v, '['); i > 0 && strings.HasSuffix(v, "]") {
					s.evalShell(v[i+1:len(v)-1], copyEnv(env), depth+1, baseDir)
				}
			}
		}
	}
}

func resolveWord(w *syntax.Word, env map[string]string) (string, bool) {
	if w == nil {
		return "", true
	}
	var sb strings.Builder
	allResolved := true
	for _, part := range w.Parts {
		s, ok := resolveWordPart(part, env)
		if !ok {
			allResolved = false
		}
		sb.WriteString(s)
	}
	return sb.String(), allResolved
}

func resolveWordPart(part syntax.WordPart, env map[string]string) (string, bool) {
	switch p := part.(type) {
	case *syntax.Lit:
		return p.Value, true
	case *syntax.SglQuoted:
		if p.Dollar {
			if unq, err := strconv.Unquote(`"` + strings.ReplaceAll(p.Value, `"`, `\"`) + `"`); err == nil {
				return unq, true
			}
		}
		return p.Value, true
	case *syntax.DblQuoted:
		return resolveWord(&syntax.Word{Parts: p.Parts}, env)
	case *syntax.ParamExp:
		if p.Param != nil {
			name := p.Param.Value
			if val, ok := env[name]; ok && p.Slice == nil && p.Repl == nil && p.Exp == nil {
				return val, true
			}
			if val, ok := env[spelledKey(name)]; ok && p.Slice == nil && p.Repl == nil && p.Exp == nil {
				return val, false // still not known, but spelled as the ops-kit folder variable it holds
			}
			// Preserve $HOME / $USERPROFILE syntax when unset so destructive-fs detects $HOME targets.
			if name == "HOME" || name == "USERPROFILE" {
				return "$" + name, true
			}
			return "$" + name, false
		}
		return "", false
	case *syntax.CmdSubst:
		// "$(pwd)" and "`pwd`" are the working directory, spelled as "$PWD" for the delete rule.
		if len(p.Stmts) == 1 && len(p.Stmts[0].Redirs) == 0 {
			if call, ok := p.Stmts[0].Cmd.(*syntax.CallExpr); ok && len(call.Assigns) == 0 && len(call.Args) >= 1 && call.Args[0].Lit() == "pwd" {
				for _, a := range call.Args[1:] {
					if l := a.Lit(); l != "-L" && l != "-P" {
						return "", false
					}
				}
				return "$PWD", false
			}
		}
		return "", false
	case *syntax.ProcSubst, *syntax.ArithmExp:
		return "", false
	default:
		return "", false
	}
}

// spelledKey is where env keeps the spelling of a variable whose value is not known but starts with a variable that
// locates ops-kit's folders (D=$OPSKIT_DATA_DIR): "$D/approvals" is then judged as "$OPSKIT_DATA_DIR/approvals".
func spelledKey(name string) string { return "\x00spelled:" + name }

// keepSpelling records the spelling of name's value when it is not known and starts with such a variable, and
// forgets any earlier one.
func keepSpelling(env map[string]string, name, spelled string) {
	delete(env, spelledKey(name))
	if spellsDirVar(spelled) {
		env[spelledKey(name)] = spelled
	}
}

func normalizeCommandName(raw string) string {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/")))
	for _, suf := range []string{".exe", ".cmd", ".bat", ".ps1"} {
		base = strings.TrimSuffix(base, suf)
	}
	return base
}

func looksDangerousArgs(args []string) bool {
	joined := strings.ToLower(strings.Join(args, " "))
	return strings.Contains(joined, "-rf") || strings.Contains(joined, "--no-verify") ||
		strings.Contains(joined, ".env") || strings.Contains(joined, ".ssh") ||
		strings.Contains(joined, "override") || strings.Contains(joined, " / ") ||
		strings.HasSuffix(joined, " /") || strings.Contains(joined, " ~")
}

func copyEnv(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
