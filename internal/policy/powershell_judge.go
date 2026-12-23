package policy

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf16"
)

// Dialect names the shell that runs a command's text (ADR-0009 Decision 3). The hook runtime sets it from one
// table keyed by harness, tool and operating system.
type Dialect string

const (
	// DialectBash is read with the bash grammar, as every command was before dialects existed. It is the zero value.
	DialectBash Dialect = ""
	// DialectPowerShell is read with the PowerShell front-end (powershell.go): the full rules on the commands it
	// reads, the literal-name scan on the rest.
	DialectPowerShell Dialect = "powershell"
)

// evalText judges one command text of the call in its dialect: a front-end turns the text into command
// invocations, and the same rules judge every invocation.
func (s *scan) evalText(d Dialect, text, baseDir string) {
	if d == DialectPowerShell {
		s.psNames = true
		s.evalPowerShell(text, newPSEnv(), 0, baseDir)
		return
	}
	s.evalShell(text, map[string]string{}, 0, baseDir)
}

// psBudget is the work one PowerShell decision may do, shared by every nesting level (ADR-0009 Decision 6): one
// second. A unit is a tenth of a microsecond of work, as measured on the development PC for each kind: a character
// read (the text, and each nested text a command runs) costs about 1, a command judged psCostCommand and each of
// its words psCostWord, a file-system lookup psCostLookup, a token of the name scan psCostName, a character of
// bash text a command runs psCostBash. Past the budget the call is refused with analysis-budget, never allowed.
const (
	psBudget      = 10_000_000
	psCostCommand = 80
	psCostWord    = 100
	psCostLookup  = 70
	psCostName    = 5
	psCostBash    = 20
)

const ruleAnalysisBudget = "analysis-budget"

// analysisBudgetReason is the reason of every analysis-budget refusal.
const analysisBudgetReason = "the command is too large or nested too deeply for opskit to read in full; split it into smaller commands"

// spend charges units of work and reports whether the budget still holds. The first time it does not, the call
// gets the analysis-budget finding (permanent: no action key, no override, no disabling).
func (s *scan) spend(units int) bool {
	if s.overBudget {
		return false
	}
	s.work += units
	if s.work <= psBudget {
		return true
	}
	s.overBudget = true
	s.add(&ruleFinding{
		RuleID: ruleAnalysisBudget,
		Reason: analysisBudgetReason,
	})
	return false
}

// chargeLookups charges the file-system lookups made since the last charge.
func (s *scan) chargeLookups() {
	if s.memo == nil {
		return
	}
	n := s.memo.Lookups()
	d := n - s.memoCharged
	s.memoCharged = n
	if d > 0 {
		s.spend(psCostLookup * d)
	}
}

// psVal is a PowerShell variable's value as far as it is known; fetched marks a value that came from the network.
type psVal struct {
	text    string
	ok      bool
	fetched bool
}

// psEnv holds what earlier statements of the text set: variables, and process environment variables
// ($env:NAME = ...), which reach every later command, in every scope.
type psEnv struct {
	vars map[string]psVal
	env  map[string]string // upper-case name
}

func newPSEnv() *psEnv { return &psEnv{vars: map[string]psVal{}, env: map[string]string{}} }

// scope is a nested block's view: its own copy of the variables, the same process environment.
func (e *psEnv) scope() *psEnv {
	c := &psEnv{vars: make(map[string]psVal, len(e.vars)), env: e.env}
	for k, v := range e.vars {
		c.vars[k] = v
	}
	return c
}

// merge brings back what a nested block did to the variables: one it changed may or may not hold its new value
// afterwards (a block runs in this scope or its own), so it is no longer known; a downloaded value stays marked.
func (e *psEnv) merge(c *psEnv) {
	for k, v := range c.vars {
		if old, had := e.vars[k]; !had || old != v {
			e.vars[k] = psVal{text: "$" + k, fetched: v.fetched || old.fetched}
		}
	}
	for k, old := range e.vars {
		if _, kept := c.vars[k]; !kept {
			e.vars[k] = psVal{text: "$" + k, fetched: old.fetched}
		}
	}
}

// psChildEnv is a new process's environment: no variables, a copy of the process environment.
func psChildEnv(env map[string]string) *psEnv {
	return &psEnv{vars: map[string]psVal{}, env: copyEnv(env)}
}

// psKnownEnv are environment variables whose value the rules may assume: the Windows folders they name.
var psKnownEnv = map[string]string{"SYSTEMROOT": `C:\Windows`, "WINDIR": `C:\Windows`, "SYSTEMDRIVE": "C:"}

// resolveVar is a variable's value. $HOME and $env:USERPROFILE stay as "$HOME" and "$USERPROFILE", which the rules
// know (as the bash walk keeps them), $PWD is the current directory, and $env:SystemRoot, $env:windir and
// $env:SystemDrive are the usual Windows places; any other variable not set earlier in the text is not known and
// stays "$name", opaque to every reading.
func (e *psEnv) resolveVar(name string) (string, bool) {
	if env, isEnv := strings.CutPrefix(name, "env:"); isEnv {
		up := strings.ToUpper(env)
		if v, ok := e.env[up]; ok {
			return v, true
		}
		if v, ok := psKnownEnv[up]; ok {
			return v, true
		}
		return "$" + up, up == "HOME" || up == "USERPROFILE"
	}
	switch name {
	case "home":
		return "$HOME", true
	case "pwd":
		return ".", true
	}
	if v, ok := e.vars[name]; ok {
		return v.text, v.ok
	}
	return "$" + name, false
}

// resolve is a word's value and whether it is known exactly. A part that is not known is written as "$name" (a
// variable) or "$(...)", which every reading takes as a value it does not know, so the known parts around it are
// still read.
func (e *psEnv) resolve(w *psWord) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	ok := true
	for _, pt := range w.parts {
		switch {
		case pt.unknown && psCurrentLocation(pt.src):
			b.WriteString(".")
		case pt.unknown:
			b.WriteString("$(...)")
			ok = false
		case pt.varName != "":
			v, vok := e.resolveVar(pt.varName)
			b.WriteString(v)
			ok = ok && vok
		default:
			b.WriteString(pt.lit)
		}
	}
	return b.String(), ok
}

// psCurrentLocation reports a value that is the current directory: (Get-Location), $PWD.Path and the like.
func psCurrentLocation(src string) bool {
	switch strings.ToLower(strings.Join(strings.Fields(src), "")) {
	case "(get-location)", "$(get-location)", "(get-location).path", "(get-location).providerpath", "(gl)", "(pwd)",
		"(gl).path", "(pwd).path", "$pwd.path", "$pwd.providerpath", "(convert-path.)", "(resolve-path.)":
		return true
	}
	return false
}

// set records an assignment.
func (e *psEnv) set(name string, v psVal) {
	if envName, isEnv := strings.CutPrefix(name, "env:"); isEnv {
		if v.ok {
			e.env[strings.ToUpper(envName)] = v.text
		} else {
			delete(e.env, strings.ToUpper(envName))
		}
		return
	}
	if !v.ok {
		v.text = "$" + name
	}
	e.vars[name] = v
}

// fetchedWord reports a word whose value is downloaded: a variable assigned from a fetch, used as it is, through a
// member ("$r.Content") or in a short parenthesis, or a fetch inside the word or the value of its parameter.
func (e *psEnv) fetchedWord(w *psWord) bool {
	if w == nil {
		return false
	}
	for _, pt := range w.parts {
		if pt.varName != "" && e.vars[pt.varName].fetched || pt.unknown && len(pt.src) <= psFetchedSrcMax && e.fetchedSrc(pt.src) {
			return true
		}
	}
	return psTextFetches(psText{bare: w.src}) || psScriptsFetch(w.nested) || e.fetchedWord(w.value)
}

// psFetchedSrcMax bounds the text of a part fetchedSrc looks at, so that a word looked at once per nesting level
// costs no more than its length.
const psFetchedSrcMax = 256

// fetchedSrc reports a downloaded variable named in src.
func (e *psEnv) fetchedSrc(src string) bool {
	for _, v := range psSrcVars(src) {
		if e.vars[v].fetched {
			return true
		}
	}
	return false
}

// fetchedIn reports a downloaded value used in scripts, for a script block made from text.
func (e *psEnv) fetchedIn(scs []*psScript) bool {
	for _, sc := range scs {
		for _, st := range sc.stmts {
			if psStmtFetches(st) || e.fetchedWord(st.value) || e.fetchedIn(st.nested) {
				return true
			}
			for _, el := range st.elems {
				if e.fetchedWord(el.value) || e.fetchedWord(el.name) || e.fetchedIn(el.nested) {
					return true
				}
				for _, w := range el.args {
					if e.fetchedWord(w) {
						return true
					}
				}
			}
		}
	}
	return false
}

// evalPowerShell judges PowerShell text in env.
func (s *scan) evalPowerShell(text string, env *psEnv, depth int, baseDir string) {
	prevSpell := s.psSpell
	s.psSpell = true
	defer func() { s.psSpell = prevSpell }()
	if !s.spend(len(text)) {
		return
	}
	if depth > maxASTDepth {
		s.tooDeep()
		return
	}
	sc, tooDeep := parsePowerShell(text)
	if tooDeep {
		s.tooDeep()
		return
	}
	s.judgePSScript(sc, env, depth+1, baseDir)
}

// tooDeep refuses text nested past maxASTDepth, as the bash walk refuses it.
func (s *scan) tooDeep() {
	s.add(&ruleFinding{
		RuleID:    "indirect-shell-exec",
		Reason:    "PowerShell text exceeded maximum nesting depth",
		ActionKey: "ast:depth",
	})
}

func (s *scan) judgePSScript(sc *psScript, env *psEnv, depth int, baseDir string) {
	if sc == nil {
		return
	}
	for _, st := range sc.stmts {
		s.judgePSStmt(st, env, depth, baseDir)
	}
}

// judgePSNested judges nested scripts, each once.
func (s *scan) judgePSNested(scripts []*psScript, env *psEnv, depth int, baseDir string) {
	for _, n := range scripts {
		if !s.spend(1 + len(env.vars)) {
			return
		}
		c := env.scope()
		s.judgePSScript(n, c, depth+1, baseDir)
		env.merge(c)
	}
}

func (s *scan) judgePSStmt(st *psStmt, env *psEnv, depth int, baseDir string) {
	s.judgePSPipeline(st.elems, env, depth, baseDir)
	s.literalNames(st.residual, baseDir)
	s.judgePSNested(st.nested, env, depth, baseDir)
	if st.kind != psAssign {
		return
	}
	val := psVal{fetched: psTextFetches(st.residual) || psScriptsFetch(st.nested)}
	for _, e := range st.elems {
		val.fetched = val.fetched || psElemFetches(e)
	}
	if st.value != nil {
		s.judgePSNested(st.value.nested, env, depth, baseDir)
		val.fetched = val.fetched || env.fetchedWord(st.value)
		if !st.compound {
			val.text, val.ok = env.resolve(st.value)
		}
	}
	if st.variable != "" {
		env.set(st.variable, val)
	}
	for _, v := range st.also {
		env.set(v, val)
	}
}

// psFetchOnly are PowerShell's download commands, which bash text never names.
var psFetchOnly = map[string]bool{"invoke-webrequest": true, "invoke-restmethod": true, "start-bitstransfer": true}

func psFetchCommand(name string) bool { return networkFetchCommands[name] || psFetchOnly[name] }

func psSink(name string) bool {
	return shellSinkCommands[name] || name == "cmd" || name == "invoke-command"
}

// psFetches reports whether a script downloads: a fetch command, or a .NET download method, anywhere in it. Each
// script is looked at once.
func psFetches(sc *psScript) bool {
	if sc == nil {
		return false
	}
	if sc.fetch == 0 {
		sc.fetch = 1
		for _, st := range sc.stmts {
			if psStmtFetches(st) {
				sc.fetch = 2
				break
			}
		}
	}
	return sc.fetch == 2
}

func psStmtFetches(st *psStmt) bool {
	if psTextFetches(st.residual) || psScriptsFetch(st.nested) || st.value != nil && (psTextFetches(psText{bare: st.value.src}) || psScriptsFetch(st.value.nested)) {
		return true
	}
	for _, e := range st.elems {
		if psElemFetches(e) {
			return true
		}
	}
	return false
}

func psScriptsFetch(scs []*psScript) bool {
	for _, n := range scs {
		if psFetches(n) {
			return true
		}
	}
	return false
}

// psTextFetches reports a .NET download method named in text.
func psTextFetches(t psText) bool {
	has := func(v string) bool {
		l := strings.ToLower(v)
		return strings.Contains(l, "downloadstring") || strings.Contains(l, "downloaddata") || strings.Contains(l, "downloadfile")
	}
	if has(t.bare) {
		return true
	}
	for _, v := range t.strs {
		if has(v) {
			return true
		}
	}
	return false
}

func psElemFetches(e *psElem) bool {
	if e.fetch == 0 {
		e.fetch = 1
		if psElemFetchesOnce(e) {
			e.fetch = 2
		}
	}
	return e.fetch == 2
}

func psElemFetchesOnce(e *psElem) bool {
	if psTextFetches(e.residual) || psScriptsFetch(e.nested) {
		return true
	}
	if e.value != nil {
		return psTextFetches(psText{bare: e.value.src})
	}
	if e.name != nil && psFetchCommand(psCommandName(literalParts(e.name.parts))) {
		return true
	}
	for _, w := range append([]*psWord{e.name}, e.args...) {
		if w != nil && (psTextFetches(psText{bare: w.src}) || psScriptsFetch(w.nested) || w.value != nil && psScriptsFetch(w.value.nested)) {
			return true
		}
	}
	return false
}

// psListed is what a get-childitem or get-item lists, for the command it is piped to.
type psListed struct {
	paths    []string // its literal path operands
	names    []string // its -Filter and -Include values
	filtered bool
	contents bool // listed by Get-ChildItem: what is in the paths, not the paths
}

func (s *scan) judgePSPipeline(elems []*psElem, env *psEnv, depth int, baseDir string) {
	var prev psListed
	upFetch := false // an earlier element downloads
	for i, e := range elems {
		if upFetch && !s.disabled["pipe-to-shell"] && psSinkElem(e, env) {
			s.add(&ruleFinding{RuleID: "pipe-to-shell", Reason: "piping network or encoded payload directly into a shell/interpreter is blocked", ActionKey: "pipe-to-shell"})
		}
		switch {
		case e.value != nil:
			s.judgePSNested(e.nested, env, depth, baseDir)
			prev = psListed{}
			// A value alone is output. Piped on, it may bind to a parameter such as -Path, so its names are
			// checked; Invoke-Expression runs it, so it is read as PowerShell, its unknown parts opaque.
			if i+1 < len(elems) {
				s.literalNames(psText{strs: []string{literalParts(e.value.parts)}}, baseDir)
				if psRunsText(elems[i+1], env) {
					v, _ := env.resolve(e.value)
					s.evalPowerShell(v, env, depth+1, baseDir)
				}
			}
			upFetch = upFetch || env.fetchedWord(e.value)
		case !e.command:
			s.judgePSNested(e.nested, env, depth, baseDir)
			s.literalNames(e.residual, baseDir)
			prev = psListed{}
			if !s.disabled["pipe-to-shell"] && psMakesScriptBlock(e.residual.bare) && (psElemFetches(e) || env.fetchedIn(e.nested)) {
				s.add(&ruleFinding{RuleID: "pipe-to-shell", Reason: "making a script block from downloaded text is blocked", ActionKey: "pipe-to-shell"})
			}
		default:
			// "| ForEach-Object { Remove-Item $_ }" is "| Remove-Item": $_ in its script block is each listed item.
			outer := s.psEach
			if n, known := env.resolve(e.name); known && psCommandName(n) == "foreach-object" {
				s.psEach = &prev
			}
			for _, w := range append([]*psWord{e.name}, e.args...) {
				if w != nil {
					s.judgePSNested(w.nested, env, depth, baseDir)
					if w.value != nil {
						s.judgePSNested(w.value.nested, env, depth, baseDir)
					}
				}
			}
			for _, r := range e.redirs {
				if r.target == nil {
					continue
				}
				s.judgePSNested(r.target.nested, env, depth, baseDir)
				target, ok := env.resolve(r.target)
				pos := guardWrite
				if r.op == "<" {
					pos = guardRead
				}
				s.checkRedirTarget(baseDir, target, ok, pos)
			}
			s.psEach = outer
			prev = s.judgePSCommand(e, env, prev, depth, baseDir)
		}
		upFetch = upFetch || psElemFetches(e)
	}
}

// psEachItem reports a word that names the piped item, $_ or $PSItem, or its path ($_.FullName, $_.PSPath).
func psEachItem(words []*psWord) bool {
	for _, w := range words {
		l := strings.ToLower(w.src)
		for _, v := range []string{"$_", "$psitem"} {
			if rest, found := strings.CutPrefix(l, v); found && (rest == "" || rest == ".fullname" || rest == ".pspath") {
				return true
			}
		}
	}
	return false
}

// psSinkElem reports a pipeline element that runs the text it is given: Invoke-Expression, a shell or interpreter,
// or a script block made from text ([scriptblock]::Create).
func psSinkElem(e *psElem, env *psEnv) bool {
	if !e.command || e.name == nil {
		return false
	}
	name, ok := env.resolve(e.name)
	if !ok {
		return strings.Contains(strings.ToLower(strings.ReplaceAll(e.name.src, " ", "")), "scriptblock]::create")
	}
	return psSink(psCommandName(name))
}

// psMakesScriptBlock reports text that calls [scriptblock]::Create.
func psMakesScriptBlock(text string) bool {
	return strings.Contains(strings.ToLower(strings.Join(strings.Fields(text), "")), "scriptblock::create")
}

// psRunsText reports a pipeline element that is Invoke-Expression, which runs the text piped to it.
func psRunsText(e *psElem, env *psEnv) bool {
	if !e.command {
		return false
	}
	name, ok := env.resolve(e.name)
	return ok && psCommandName(name) == "invoke-expression"
}

// psWordText is the literal text of a word, for the name scan.
func psWordText(w *psWord) string {
	if w == nil {
		return ""
	}
	t := w.param + " " + literalParts(w.parts)
	if w.value != nil {
		t += " " + literalParts(w.value.parts)
	}
	return t
}

// psScriptsText is the literal text of the commands and values in nested scripts, for the name scan of a value
// computed from them ("(Join-Path $root '.env')").
func psScriptsText(scs []*psScript, t *psText) {
	var bare strings.Builder
	bare.WriteString(t.bare)
	psScriptsTextInto(scs, &bare, t)
	t.bare = bare.String()
}

func psScriptsTextInto(scs []*psScript, bare *strings.Builder, t *psText) {
	for _, sc := range scs {
		for _, st := range sc.stmts {
			bare.WriteString(" " + st.residual.bare)
			t.strs = append(t.strs, st.residual.strs...)
			if st.value != nil {
				t.strs = append(t.strs, literalParts(st.value.parts))
			}
			for _, e := range st.elems {
				bare.WriteString(" " + e.residual.bare)
				t.strs = append(t.strs, e.residual.strs...)
				if e.value != nil {
					t.strs = append(t.strs, literalParts(e.value.parts))
				}
				for _, w := range append([]*psWord{e.name}, e.args...) {
					if w != nil {
						t.strs = append(t.strs, psWordText(w))
						psScriptsTextInto(w.nested, bare, t)
					}
				}
				psScriptsTextInto(e.nested, bare, t)
			}
			psScriptsTextInto(st.nested, bare, t)
		}
	}
}

// psFetchedText reports a downloaded value among a shell's words after the flag that gives it text to run ("bash -c
// $code", "cmd /c $code", "pwsh -Command $code").
func psFetchedText(words []*psWord, env *psEnv) bool {
	text := false
	for _, w := range words {
		flag := strings.ToLower(w.param)
		if flag == "" && w.value == nil {
			flag = strings.ToLower(literalParts(w.parts))
		}
		if strings.HasPrefix(flag, "-c") || flag == "/c" || flag == "/k" || flag == "/r" {
			text = true
			if w.value == nil {
				continue
			}
		}
		if text && env.fetchedWord(w) {
			return true
		}
	}
	return false
}

// psPathCommand reports a command whose operands are files it reads or writes.
func psPathCommand(name string) bool {
	return psSecretReaders[name] || isSecretAccessCommand(name, "")
}

// psPureReaders only read the files they are given, and read every file a -Filter or -Include picks.
var psPureReaders = map[string]bool{"get-content": true, "select-string": true, "format-hex": true, "import-csv": true}

// judgePSCommand judges one command invocation and returns what it lists when it is get-childitem or get-item
// (what a following command is given).
func (s *scan) judgePSCommand(e *psElem, env *psEnv, prev psListed, depth int, baseDir string) psListed {
	rawName, nameOK := env.resolve(e.name)
	if !nameOK {
		// A command whose name is not known: its words are checked for protected names only (literal-only), and a
		// script block made from downloaded text is a pipe to a shell.
		if !s.disabled["pipe-to-shell"] && psSinkElem(e, env) && (psElemFetches(e) || env.fetchedWord(e.name)) {
			s.add(&ruleFinding{RuleID: "pipe-to-shell", Reason: "running downloaded text as a script block is blocked", ActionKey: "pipe-to-shell"})
		}
		var t psText
		for _, w := range e.args {
			t.strs = append(t.strs, psWordText(w))
		}
		s.literalNames(t, baseDir)
		return psListed{}
	}
	// Windows PowerShell 5.1 reads "`e" and "`u" in a name as the letters, PowerShell 7 as escapes
	// ("R`emove-Item" runs on 5.1): a name with a backtick is judged in both readings.
	if strings.ContainsRune(e.name.src, '`') {
		if w := (&psParser{r: []rune(e.name.src), v5: true}).word(); w != nil {
			if alt, altOK := env.resolve(w); altOK && alt != rawName {
				e5 := *e
				e5.name = w
				s.judgePSCommand(&e5, env, prev, depth, baseDir)
			}
		}
	}
	name := psCommandName(rawName)
	args, ok, info := psArgs(name, e.args, env)
	if !s.disabled["pipe-to-shell"] && psSink(name) && psFetchedText(e.args, env) {
		s.add(&ruleFinding{RuleID: "pipe-to-shell", Reason: "running downloaded text with a shell is blocked", ActionKey: "pipe-to-shell"})
	}

	switch name {
	case "invoke-expression":
		if !s.spend(psCostCommand) {
			return psListed{}
		}
		for _, w := range e.args {
			if !s.disabled["pipe-to-shell"] && env.fetchedWord(w) {
				s.add(&ruleFinding{RuleID: "pipe-to-shell", Reason: "running downloaded text with Invoke-Expression is blocked", ActionKey: "pipe-to-shell"})
			}
			text := w
			if w.param != "" {
				text = w.value
			}
			if text != nil {
				v, _ := env.resolve(text)
				s.evalPowerShell(v, env, depth+1, baseDir)
			}
		}
		return psListed{}
	case "start-process":
		fargs, fok := psStartProcessArgs(e.args, env)
		if argv, argvOK, found := startProcessCommand(fargs, fok, true); found {
			s.runCommand(argv[0], argv[1:], argvOK[1:], env.env, depth, baseDir)
			return psListed{}
		}
	case "remove-item":
		from := prev
		if s.psEach != nil && psEachItem(e.args) {
			from = *s.psEach
		}
		if len(info.operands) == 0 && !from.filtered {
			for _, p := range from.paths {
				// Deleting what Get-ChildItem lists deletes what is in the folder: "C:\Windows" lists C:\Windows\*.
				if from.contents {
					if isCatastrophicTarget(p, baseDir, s.scopeRoot) {
						args, ok = append(args, p), append(ok, true)
					}
					p = strings.TrimRight(p, `\/`) + "/*"
					args, ok = append(args, "-recurse"), append(ok, true)
				}
				args, ok = append(args, p), append(ok, true)
			}
		}
		for _, a := range info.operands {
			if l := strings.ToLower(a); strings.HasPrefix(l, "env:") {
				delete(env.env, strings.ToUpper(strings.TrimLeft(l[4:], `\/`)))
			}
		}
	case "set-item", "new-item", "set-content", "add-content":
		if n, v, isEnv := psEnvItem(e.args, env); isEnv {
			env.env[n] = v
		}
	}
	if psPureReaders[name] {
		// What is piped in is read, whatever else is given (a pattern, other paths).
		for _, p := range append(prev.paths, prev.names...) {
			args, ok = append(args, p), append(ok, true)
		}
		for _, n := range info.names {
			args, ok = append(args, n), append(ok, true)
		}
	}
	s.psLinkTargets = info.linkTargets
	s.runCommand(name, args, ok, env.env, depth, baseDir)
	s.psLinkTargets = nil
	// On Linux and macOS these names are not aliases: they run the system's own program. Both readings are judged.
	if raw := strings.ToLower(strings.TrimSpace(rawName)); psUnixNative[raw] {
		nargs, nok, _ := psArgs(raw, e.args, env)
		s.runCommand(raw, nargs, nok, env.env, depth, baseDir)
	}
	// An operand computed from values not known ("(Join-Path $root '.env')", "$dir\.env") is checked for the
	// names it is made of.
	if psPathCommand(name) && !s.overBudget {
		var t psText
		var bare strings.Builder
		for _, w := range e.args {
			if v := w.value; w.param == "" || v != nil {
				if v == nil {
					v = w
				}
				if _, known := env.resolve(v); !known {
					t.strs = append(t.strs, literalParts(v.parts))
					psScriptsTextInto(v.nested, &bare, &t)
				}
			}
		}
		t.bare = bare.String()
		s.literalNames(t, baseDir)
	}
	if name == "get-childitem" || name == "get-item" {
		return psListed{paths: info.operands, names: info.names, filtered: info.filtered, contents: name == "get-childitem"}
	}
	return psListed{}
}

// psEnvItem reads Set-Item, New-Item, Set-Content and Add-Content on the environment drive ("Env:NAME", or -Path
// Env: -Name NAME): the variable and the value it gets. isEnv is false for any other path.
func psEnvItem(words []*psWord, env *psEnv) (name, value string, isEnv bool) {
	var pos []string
	path, nameParam, val := "", "", ""
	takeNext := ""
	for _, w := range words {
		v, _ := env.resolve(w)
		if takeNext != "" {
			switch takeNext {
			case "path":
				path = v
			case "name":
				nameParam = v
			case "value":
				val = v
			}
			takeNext = ""
			continue
		}
		if w.param == "" {
			pos = append(pos, v)
			continue
		}
		p := strings.ToLower(strings.TrimPrefix(w.param, "-"))
		kind := ""
		switch {
		case p == "lp" || p == "pspath" || len(p) >= 2 && (strings.HasPrefix("path", p) || strings.HasPrefix("literalpath", p)):
			kind = "path"
		case len(p) >= 1 && strings.HasPrefix("name", p):
			kind = "name"
		case len(p) >= 1 && strings.HasPrefix("value", p):
			kind = "value"
		default:
			continue
		}
		if w.value != nil {
			wv, _ := env.resolve(w.value)
			switch kind {
			case "path":
				path = wv
			case "name":
				nameParam = wv
			default:
				val = wv
			}
			continue
		}
		takeNext = kind
	}
	if path == "" && len(pos) > 0 {
		path, pos = pos[0], pos[1:]
	}
	if val == "" && len(pos) > 0 {
		val = pos[0]
	}
	l := strings.ToLower(path)
	rest, ok := strings.CutPrefix(l, "env:")
	if !ok {
		return "", "", false
	}
	n := strings.TrimLeft(path[len(path)-len(rest):], `\/`)
	if n == "" {
		n = nameParam
	}
	if n == "" {
		return "", "", false
	}
	return strings.ToUpper(n), val, true
}

// psAliases are PowerShell's built-in aliases for the commands the rules know, as Windows PowerShell 5.1 and
// PowerShell 7 define them (Get-Alias). curl, wget and sc are left alone: they are aliases in 5.1 only.
var psAliases = map[string]string{
	"rm": "remove-item", "del": "remove-item", "erase": "remove-item", "rd": "remove-item", "rmdir": "remove-item", "ri": "remove-item",
	"cp": "copy-item", "copy": "copy-item", "cpi": "copy-item",
	"mv": "move-item", "move": "move-item", "mi": "move-item",
	"ren": "rename-item", "rni": "rename-item",
	"cat": "get-content", "gc": "get-content", "type": "get-content",
	"ac": "add-content", "clc": "clear-content", "ni": "new-item", "tee": "tee-object",
	"cd": "set-location", "chdir": "set-location", "sl": "set-location", "pushd": "push-location", "popd": "pop-location",
	"ls": "get-childitem", "dir": "get-childitem", "gci": "get-childitem", "gi": "get-item", "si": "set-item",
	"iwr": "invoke-webrequest", "irm": "invoke-restmethod", "iex": "invoke-expression", "icm": "invoke-command",
	"saps": "start-process", "start": "start-process",
	"echo": "write-output", "write": "write-output", "sls": "select-string", "fhx": "format-hex",
	"%": "foreach-object", "foreach": "foreach-object", "?": "where-object", "where": "where-object",
}

// psUnixNative are the aliases PowerShell on Linux and macOS does not define, so the name runs the system's
// program there (about_Aliases).
var psUnixNative = map[string]bool{
	"ac": true, "cat": true, "clear": true, "compare": true, "cp": true, "cpp": true, "diff": true, "kill": true,
	"ls": true, "man": true, "mount": true, "mv": true, "ps": true, "rm": true, "rmdir": true, "sleep": true,
	"sort": true, "start": true, "tee": true, "write": true,
}

// psSecretReaders are the PowerShell commands, besides the readers bash text shares (isSecretAccessCommand), that
// read or copy a file they are given: they join the secret-file rule for PowerShell text only.
var psSecretReaders = map[string]bool{
	"select-string": true, "copy-item": true, "move-item": true, "rename-item": true, "remove-item": true,
	"set-content": true, "add-content": true, "clear-content": true, "out-file": true, "new-item": true,
	"tee-object": true, "format-hex": true, "import-csv": true, "compress-archive": true,
	"invoke-webrequest": true, "invoke-restmethod": true,
}

// psFormatCommands format or wipe a volume.
var psFormatCommands = map[string]bool{"format-volume": true, "clear-disk": true}

// psCommandName is the name the rules know a PowerShell command by: lower case, an alias replaced by its command,
// a path and a program extension removed.
func psCommandName(raw string) string {
	l := strings.ToLower(strings.TrimSpace(raw))
	if c, ok := psAliases[l]; ok {
		return c
	}
	return normalizeCommandName(raw)
}

// isCmdlet reports a Verb-Noun command name, whose parameters bind by name.
func isCmdlet(name string) bool {
	verb, noun, ok := strings.Cut(name, "-")
	return ok && verb != "" && noun != "" && !strings.ContainsAny(name, `./\ `)
}

// psPathParams are cmdlet parameters whose value is a path, and psDroppedParams are parameters whose value is
// never one (text, patterns, counts, encodings): those values are not handed to the rules as operands. A
// parameter written as a prefix of a path parameter is always a path parameter here.
var psPathParams = []string{"path", "literalpath", "pspath", "lp", "destination", "filepath", "outfile", "infile", "name", "newname", "target", "fullname"}

var psDroppedParams = []string{
	"value", "encoding", "inputobject", "itemtype", "type", "filter", "include", "exclude", "credential", "delimiter",
	"pattern", "body", "headers", "method", "contenttype", "useragent", "message", "object", "first", "last",
	"skip", "tail", "totalcount", "head", "readcount", "property", "expandproperty", "context", "depth", "width",
	"erroraction", "warningaction", "informationaction", "errorvariable", "warningvariable", "informationvariable",
	"outvariable", "outbuffer", "pipelinevariable", "stream", "timeoutsec", "maximumredirection",
}

func psParamIs(prefix string, names []string) bool {
	for _, n := range names {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

// psArgInfo is what psArgs learned about a command's words.
type psArgInfo struct {
	operands []string // literal operands (not parameters or their dropped values)
	names    []string // the values of -Filter and -Include: names it picks
	filtered bool     // -Filter, -Include or -Exclude narrows what it lists
	// linkTargets: a New-Item link's targets (-Value), judged in the added phase only.
	linkTargets []string
}

// psProviderPrefixes name the file system provider before a path ("FileSystem::C:\").
var psProviderPrefixes = []string{"microsoft.powershell.core\\filesystem::", "filesystem::"}

func stripPSProvider(t string) string {
	l := strings.ToLower(t)
	for _, p := range psProviderPrefixes {
		if strings.HasPrefix(l, p) {
			t, l = t[len(p):], l[len(p):]
			break
		}
	}
	// A Win32 device path names the same file: \\?\C:\ is C:\.
	for _, p := range []string{`\\?\`, `\\.\`, `//?/`, `//./`} {
		if rest, found := strings.CutPrefix(t, p); found && len(rest) >= 2 && rest[1] == ':' {
			return rest
		}
	}
	return t
}

// psArgs turns a command's words into the argument list the rules read. A cmdlet's "-Name:value" becomes "-Name"
// "value"; "-Switch:$false" is dropped; values of parameters that never hold a path are dropped; Remove-Item's
// -Recurse (any prefix) is spelled "-recurse" and its other parameter names are dropped, so only a real -Recurse
// makes it recursive, and -WhatIf makes it a dry run. A native program gets its parameter tokens as PowerShell passes
// them, "-Name:value" in one word.
func psArgs(name string, words []*psWord, env *psEnv) ([]string, []bool, psArgInfo) {
	var args []string
	var ok []bool
	var info psArgInfo
	cmdlet := isCmdlet(name)
	whatIf := false
	skipNext, dropping, naming := false, false, false
	emit := func(t string, k bool) { args = append(args, t); ok = append(ok, k) }
	operand := func(w *psWord) {
		t, k := env.resolve(w)
		t = stripPSProvider(t)
		emit(t, k)
		if k {
			info.operands = append(info.operands, t)
		}
	}
	name1 := func(w *psWord) {
		if v, k := env.resolve(w); k {
			info.names = append(info.names, v)
		}
	}
	// New-Item -ItemType SymbolicLink, Junction or HardLink takes the link's target in -Value: a path, which the link
	// leads writes to. main drops -Value's word, so the target goes to the added phase only (info.linkTargets), not
	// to the arguments main's rules read.
	linkItem := name == "new-item" && psNewItemMakesLink(words, env)
	var linkTargets []*psWord
	targetNext := false
	for _, w := range words {
		if targetNext && w.param == "" {
			targetNext = false
			linkTargets = append(linkTargets, w)
		}
		if linkItem && w.param != "" {
			if p := strings.ToLower(strings.TrimPrefix(w.param, "-")); len(p) >= 2 && strings.HasPrefix("value", p) {
				if w.value != nil {
					linkTargets = append(linkTargets, w.value)
				} else {
					targetNext = true
				}
			}
		}
		if skipNext && w.param == "" {
			skipNext, dropping = false, true
			if naming {
				name1(w)
			}
			continue
		}
		skipNext = false
		if dropping && w.comma {
			if naming {
				name1(w)
			}
			continue
		}
		dropping, naming = false, false
		if w.param == "" {
			operand(w)
			continue
		}
		if !cmdlet {
			t, k := w.param, true
			if w.value != nil {
				v, vk := env.resolve(w.value)
				t, k = t+":"+v, vk
			}
			emit(t, k)
			continue
		}
		pname := strings.ToLower(strings.TrimPrefix(w.param, "-"))
		var switchVal string
		if w.value != nil && len(w.value.parts) == 1 && (w.value.parts[0].varName == "true" || w.value.parts[0].varName == "false") {
			switchVal = w.value.parts[0].varName
		}
		if len(pname) >= 3 && (strings.HasPrefix("filter", pname) || strings.HasPrefix("include", pname) || strings.HasPrefix("exclude", pname)) {
			info.filtered = true
			naming = !strings.HasPrefix("exclude", pname)
		}
		dropValue := len(pname) >= 2 && !psParamIs(pname, psPathParams) && psParamIs(pname, psDroppedParams)
		valueAfter := func() {
			switch {
			case w.value == nil && dropValue:
				skipNext = true
			case w.value != nil && naming:
				name1(w.value)
			case w.value != nil && switchVal == "" && !dropValue:
				operand(w.value)
			}
		}
		if name == "remove-item" {
			switch {
			case strings.HasPrefix("recurse", pname):
				if switchVal != "false" {
					emit("-recurse", true)
				}
			case len(pname) >= 2 && strings.HasPrefix("whatif", pname):
				whatIf = switchVal != "false"
			}
			valueAfter()
			continue
		}
		if switchVal == "false" {
			continue
		}
		if !dropValue {
			emit("-"+pname, true)
		}
		valueAfter()
	}
	for _, w := range linkTargets {
		t, _ := env.resolve(w)
		info.linkTargets = append(info.linkTargets, stripPSProvider(t))
	}
	if name == "remove-item" && whatIf {
		var kept []string
		var keptOK []bool
		for i, a := range args {
			if a != "-recurse" {
				kept = append(kept, a)
				keptOK = append(keptOK, ok[i])
			}
		}
		args, ok = kept, keptOK
	}
	return args, ok, info
}

// psNewItemMakesLink reports a New-Item whose -ItemType (or -Type) is SymbolicLink, Junction or HardLink, in any case.
func psNewItemMakesLink(words []*psWord, env *psEnv) bool {
	for i, w := range words {
		p := strings.ToLower(strings.TrimPrefix(w.param, "-"))
		if w.param == "" || len(p) < 2 || !strings.HasPrefix("itemtype", p) && !strings.HasPrefix("type", p) {
			continue
		}
		v := w.value
		if v == nil && i+1 < len(words) && words[i+1].param == "" {
			v = words[i+1]
		}
		if v == nil {
			continue
		}
		if t, ok := env.resolve(v); ok {
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "symboliclink", "junction", "hardlink":
				return true
			}
		}
	}
	return false
}

// psStartProcessArgs spells Start-Process's words for startProcessCommand: parameters as "-name" followed by their
// value, and an array ("a,b") as one argument whose elements are joined by blanks, as PowerShell joins
// -ArgumentList into one command line.
func psStartProcessArgs(words []*psWord, env *psEnv) ([]string, []bool) {
	var args []string
	var ok []bool
	for _, w := range words {
		if w.param != "" {
			args, ok = append(args, strings.ToLower(w.param)), append(ok, true)
			if w.value != nil {
				v, k := env.resolve(w.value)
				args, ok = append(args, v), append(ok, k)
			}
			continue
		}
		v, k := env.resolve(w)
		if w.comma && len(args) > 0 {
			args[len(args)-1] += " " + v
			ok[len(ok)-1] = ok[len(ok)-1] && k
			continue
		}
		args, ok = append(args, v), append(ok, k)
	}
	return args, ok
}

// runCommand judges a command that PowerShell or cmd.exe text runs, as Windows runs it: wrappers are taken off, a
// launcher's program is judged in its place, what pwsh -Command and cmd /c run is read in their own dialect, and
// what a POSIX shell's -c runs is read as bash. A value not known stays opaque inside the text it is part of: the
// rest of the text is read all the same. This is the one place the PowerShell front-end meets the rules
// (commandRules).
func (s *scan) runCommand(cmd string, args []string, ok []bool, assigns map[string]string, depth int, baseDir string) {
	assigns = copyEnv(assigns)
	usedXargs := false
	for step := 0; step < maxWrapperDepth; step++ {
		if !s.spend(psCostCommand + psCostWord*len(args)) {
			return
		}
		norm := normalizeCommandName(cmd)
		if wrapperCommands[norm] {
			if norm == "env" {
				s.evalEnvSplitStrings(args, ok, assigns, depth, baseDir)
			}
			usedXargs = usedXargs || norm == "xargs"
			next, nargs, nok, extra, handled := stripWrapper(norm, args, ok)
			for k, v := range extra {
				assigns[k] = v
			}
			if !handled || next == "" {
				return
			}
			cmd, args, ok = next, nargs, nok
			continue
		}
		switch norm {
		case "pwsh", "powershell":
			s.psCLI(norm, args, ok, assigns, depth, baseDir)
			return
		case "cmd":
			if line, found := cmdLine(args); found {
				s.evalCmdText(line, assigns, depth+1, baseDir)
			}
			return
		}
		if argv, argvOK, found := innerCommand(norm, args, ok); found {
			switch {
			case !argvOK[0]:
				s.literalNames(psText{strs: argv}, baseDir)
				return
			case len(argv) == 1 && strings.ContainsAny(argv[0], " \t"):
				s.evalCmdText(argv[0], assigns, depth+1, baseDir) // one word holding a command line: runas "..."
				return
			}
			cmd, args, ok = argv[0], argv[1:], argvOK[1:]
			continue
		}
		if subshellCommands[norm] {
			if inline, _, hasInline := extractSubshellInline(norm, args, ok); hasInline && s.spend(psCostBash*len(inline)) {
				s.evalShell(inline, copyEnv(assigns), depth+1, baseDir)
			}
		}
		if usedXargs && !s.disabled["destructive-fs"] && isXargsRecursiveDeleteWithoutSafeTarget(norm, args) {
			s.add(&ruleFinding{
				RuleID:    "destructive-fs",
				Reason:    fmt.Sprintf("xargs feeding stdin paths into recursive delete (%s) is blocked", norm),
				ActionKey: "xargs:" + norm,
			})
		}
		s.noBraces = true
		s.commandRules(cmd, args, ok, assigns, baseDir)
		s.noBraces = false
		s.chargeLookups()
		return
	}
	s.add(&ruleFinding{
		RuleID:    "indirect-shell-exec",
		Reason:    "command wrapper nesting exceeded safety depth",
		ActionKey: "indirect-shell-exec:depth",
	})
}

// psCLI judges what pwsh or powershell.exe runs: the text after -Command (several words are joined, as the
// program does), an -EncodedCommand (base64 of UTF-16LE text), or for powershell.exe the first positional word and
// what follows. -File runs a script, a program outside the analysis (ADR-0009 Decision 1). The text runs in a new
// process: no variables, the environment inherited.
func (s *scan) psCLI(norm string, args []string, ok []bool, assigns map[string]string, depth int, baseDir string) {
	// unread: started from bash, a word of the text it runs, words from..to, cannot be read in advance; pwsh joins
	// every word into code.
	unread := func(from, to int) bool {
		for j := from; s.psUnreadRefused && j < to && j < len(ok); j++ {
			if !ok[j] {
				if !s.disabled["indirect-shell-exec"] {
					s.add(&ruleFinding{RuleID: "indirect-shell-exec", Reason: "dynamic " + norm + " execution cannot be statically verified", ActionKey: "indirect-shell-exec:" + norm})
				}
				return true
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(args[i])
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "/") {
			if norm == "powershell" && !unread(i, len(args)) {
				s.evalPowerShell(strings.Join(args[i:], " "), psChildEnv(assigns), depth+1, baseDir)
			}
			return
		}
		p := strings.TrimLeft(a, "-/")
		switch {
		case p == "":
			return
		case p == "cwa" || len(p) >= 8 && strings.HasPrefix("commandwithargs", p):
			// The text is the next word; the words after it are its $args.
			if i+1 < len(args) && !unread(i+1, i+2) { // -cwa: the words after the text are data ($args)
				s.evalPowerShell(args[i+1], psChildEnv(assigns), depth+1, baseDir)
			}
			return
		case isPwshCommandParam("-" + p):
			if i+1 < len(args) && args[i+1] != "-" && !unread(i+1, len(args)) {
				s.evalPowerShell(strings.Join(args[i+1:], " "), psChildEnv(assigns), depth+1, baseDir)
			}
			return
		case p == "e" || p == "ec" || len(p) >= 2 && strings.HasPrefix("encodedcommand", p):
			if i+1 < len(args) && !unread(i+1, i+2) && ok[i+1] {
				if text, decoded := decodePSEncoded(args[i+1]); decoded {
					s.evalPowerShell(text, psChildEnv(assigns), depth+1, baseDir)
				}
			}
			return
		case strings.HasPrefix("file", p):
			return
		case p == "ex" || p == "ep" || len(p) >= 2 && strings.HasPrefix("executionpolicy", p),
			p == "wd" || len(p) >= 2 && strings.HasPrefix("workingdirectory", p),
			p == "w" || len(p) >= 2 && strings.HasPrefix("windowstyle", p),
			len(p) >= 4 && (strings.HasPrefix("configurationname", p) || strings.HasPrefix("configurationfile", p)),
			p == "o" || p == "of" || len(p) >= 2 && strings.HasPrefix("outputformat", p),
			p == "if" || len(p) >= 2 && strings.HasPrefix("inputformat", p),
			p == "v" || len(p) >= 2 && strings.HasPrefix("version", p),
			len(p) >= 3 && (strings.HasPrefix("psconsolefile", p) || strings.HasPrefix("settingsfile", p) || strings.HasPrefix("custompipename", p)),
			p == "ea" || len(p) >= 9 && strings.HasPrefix("encodedarguments", p):
			i++
		}
	}
}

// decodePSEncoded decodes an -EncodedCommand value.
func decodePSEncoded(v string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v))
	if err != nil || len(raw)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(u)), true
}

// cmdLine is the command line cmd.exe runs for "cmd /c ...": the words after /c (or /k, /r) joined as PowerShell
// passes them (a word holding a blank is quoted), and cmd's own rule applied: a line that starts with a quote loses
// that quote and the last one.
func cmdLine(args []string) (string, bool) {
	for i, a := range args {
		if l := strings.ToLower(a); l != "/c" && l != "/k" && l != "/r" {
			continue
		}
		words := make([]string, 0, len(args)-i-1)
		for _, w := range args[i+1:] {
			if strings.ContainsAny(w, " \t") && !strings.HasPrefix(w, `"`) {
				w = `"` + w + `"`
			}
			words = append(words, w)
		}
		line := strings.Join(words, " ")
		if strings.HasPrefix(line, `"`) {
			if j := strings.LastIndex(line, `"`); j > 0 {
				line = line[1:j] + line[j+1:]
			}
		}
		return line, true
	}
	return "", false
}

// evalCmdText judges cmd.exe text met inside PowerShell (cmd /c "..."): statements split on unquoted &, &&, ||, |
// and newlines, words on blanks with double quotes grouping and ^ escaping, SET NAME=value kept for later git
// commands, redirection targets checked. A statement that starts a block or a keyword (if, for, call, a
// parenthesis) is checked for protected names only.
func (s *scan) evalCmdText(text string, assigns map[string]string, depth int, baseDir string) {
	if !s.spend(len(text)) {
		return
	}
	if depth > maxASTDepth {
		s.tooDeep()
		return
	}
	assigns = copyEnv(assigns)
	for _, stmt := range splitCmdStatements(text) {
		stmt = cmdUnparen(stmt)
		words, redirs := cmdWords(stmt)
		for _, r := range redirs {
			pos := guardWrite
			if r.read {
				pos = guardRead
			}
			s.checkRedirTarget(baseDir, r.target, !cmdUnknown(r.target), pos)
		}
		if len(words) == 0 {
			continue
		}
		first := strings.ToLower(strings.TrimPrefix(words[0], "@"))
		if first == "call" && len(words) > 1 {
			words = words[1:]
			first = strings.ToLower(strings.TrimPrefix(words[0], "@"))
		}
		switch {
		case first == "set" && len(words) >= 2:
			if k, v, found := strings.Cut(strings.Join(words[1:], " "), "="); found && !strings.HasPrefix(k, "/") {
				assigns[strings.ToUpper(strings.TrimSpace(k))] = v
			}
			continue
		case first == "if" || first == "for" || first == "call" || strings.HasPrefix(first, "("):
			s.literalNames(psText{strs: []string{stmt}}, baseDir)
			continue
		}
		oks := make([]bool, len(words)-1)
		for i, w := range words[1:] {
			oks[i] = !cmdUnknown(w)
		}
		s.runCommand(strings.TrimPrefix(words[0], "@"), words[1:], oks, assigns, depth+1, baseDir)
	}
}

// cmdUnparen removes the parentheses of a block around a statement ("(a & b)" is split into "(a" and "b)"): what is
// inside runs.
func cmdUnparen(stmt string) string {
	t := strings.TrimSpace(stmt)
	for strings.HasPrefix(t, "(") {
		t = strings.TrimSpace(t[1:])
	}
	for strings.HasSuffix(t, ")") && strings.Count(t, ")") > strings.Count(t, "(") {
		t = strings.TrimSpace(t[:len(t)-1])
	}
	return t
}

// cmdUnknown reports a cmd word whose value is not known: a %variable%, a !delayed! one, or a PowerShell value
// that was not known when the line was made ("$name", "$(...)").
func cmdUnknown(w string) bool {
	if strings.ContainsAny(w, "%!") {
		return true
	}
	for i := 0; i+1 < len(w); i++ {
		if c := rune(w[i+1]); w[i] == '$' && (unicode.IsLetter(c) || c == '(' || c == '{') {
			return true
		}
	}
	return false
}

func splitCmdStatements(text string) []string {
	var out []string
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '"':
			inQuote = !inQuote
			b.WriteByte(c)
		case c == '^' && !inQuote && i+1 < len(text):
			b.WriteByte(c)
			b.WriteByte(text[i+1])
			i++
		case !inQuote && (c == '&' || c == '|' || c == '\n' || c == '\r'):
			out = append(out, b.String())
			b.Reset()
			if i+1 < len(text) && text[i+1] == c {
				i++
			}
		default:
			b.WriteByte(c)
		}
	}
	return append(out, b.String())
}

type cmdRedir struct {
	target string
	read   bool
}

// cmdWords splits one cmd statement into words and redirections.
func cmdWords(stmt string) ([]string, []cmdRedir) {
	var words []string
	var redirs []cmdRedir
	var b strings.Builder
	inQuote, have := false, false
	pending := 0 // 1: the next word is a write target, 2: a read target
	flush := func() {
		if !have {
			return
		}
		switch pending {
		case 1, 2:
			redirs = append(redirs, cmdRedir{target: b.String(), read: pending == 2})
		default:
			words = append(words, b.String())
		}
		pending = 0
		b.Reset()
		have = false
	}
	for i := 0; i < len(stmt); i++ {
		c := stmt[i]
		switch {
		case c == '"':
			inQuote = !inQuote
			have = true
		case c == '^' && !inQuote && i+1 < len(stmt):
			b.WriteByte(stmt[i+1])
			have = true
			i++
		case !inQuote && (c == ' ' || c == '\t'):
			flush()
		case !inQuote && (c == '>' || c == '<'):
			// "2>" or "1>": the stream number belongs to the operator
			if have && b.Len() == 1 && b.String()[0] >= '0' && b.String()[0] <= '9' {
				b.Reset()
				have = false
			}
			flush()
			if c == '>' && i+1 < len(stmt) && stmt[i+1] == '>' {
				i++
			}
			if i+1 < len(stmt) && stmt[i+1] == '&' {
				i += 2 // 2>&1
				continue
			}
			pending = 1
			if c == '<' {
				pending = 2
			}
		default:
			b.WriteByte(c)
			have = true
		}
	}
	flush()
	return words, redirs
}

// literalNames is the literal-name scan (ADR-0009 Decision 3): text the front-end does not read is denied when one
// of its literal words names a secret file (secret-file-access) or one of the guard's own files or the override
// tokens (override-tamper), and otherwise allowed. Only names count: a link or a variable that leads there is not
// seen (SECURITY.md). A string's value is one token: its quotes are never written back and read again.
func (s *scan) literalNames(t psText, baseDir string) {
	if t.empty() {
		return
	}
	toks := scanInlineSnippetTokens("powershell", t.bare)
	n := len(t.bare)
	for _, v := range t.strs {
		toks = append(toks, inlineToken{text: v, quoted: true})
		n += len(v)
	}
	if !s.spend(n + psCostName*len(toks)) {
		return
	}
	isSecret := func(c string) bool { return isNamedSecret(baseDir, c, s.pol.ExtraSecretPaths, s.timeout) }
	for _, tok := range toks {
		if hit, ok := inlineSecretToken(tok, isSecret, s.pol.ExtraSecretPaths); ok {
			s.add(&ruleFinding{
				RuleID:    ruleSecretFileAccess,
				Reason:    fmt.Sprintf("PowerShell text opskit does not parse names secret material (%s)", hit),
				ActionKey: "secret:powershell:" + hit,
				Guidance:  "use 'opskit exec-env' or safe template files (.env.example) instead of reading plaintext secrets",
			})
			break
		}
	}
	for _, tok := range toks {
		cands := []string{strings.TrimSpace(tok.text)}
		if tok.quoted {
			cands = append(cands, splitInlineSubTokens(tok.text)...)
		}
		for _, c := range cands {
			if c == "" {
				continue
			}
			// Names only: a glob here is text (a wildcard, a multiplication), not a word a shell expands.
			what := ""
			base := guardBase(c)
			if isOverrideTokenPath("", c) {
				what = "override token path"
			} else if g, ok := guardFileNames[base]; ok {
				what = "protected " + g
			} else if guardShortName.MatchString(base) {
				what = "protected trust ledger or daemon token"
			} else if s.namesDataDir(c) {
				what = "data directory"
			} else if s.namesApprovals(c) {
				what = "approvals folder"
			}
			if what != "" {
				s.add(&ruleFinding{
					RuleID:    ruleOverrideTamper,
					Reason:    fmt.Sprintf("PowerShell text opskit does not parse names the %s %q", what, c),
					ActionKey: "override-tamper:powershell",
					Guidance:  guardGuidance,
				})
				return
			}
		}
	}
}
