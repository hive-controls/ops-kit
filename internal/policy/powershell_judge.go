package policy

import (
	"encoding/base64"
	"fmt"
	"strings"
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
	// dialectCmd is cmd.exe text met inside PowerShell (cmd /c), read by splitCmd.
	dialectCmd Dialect = "cmd"
)

// evalText judges one command text of the call in its dialect: a front-end turns the text into command
// invocations, and the same rules judge every invocation.
func (s *scan) evalText(d Dialect, text, baseDir string) {
	switch d {
	case DialectPowerShell:
		s.evalPowerShell(text, 0, baseDir)
	default:
		s.evalShell(text, map[string]string{}, 0, baseDir)
	}
}

// byRunner reports whether text a command runs (pwsh -Command, cmd /c, bash -c) is read in the runner's own
// dialect, and whether a value the front-end cannot know is left unjudged rather than refused. The bash walk keeps
// its own handling (every nested text read as bash; an unknown one refused) until ADR-0009 step 4 replaces it.
func (d Dialect) byRunner() bool { return d == DialectPowerShell || d == dialectCmd }

// psVal is a PowerShell variable's value as far as it is known.
type psVal struct {
	text string
	ok   bool
}

// psEnv holds what earlier statements of the text set: variables, and process environment variables
// ($env:NAME = ...), which reach every later command.
type psEnv struct {
	vars map[string]psVal
	env  map[string]string // upper-case name
}

func newPSEnv() *psEnv { return &psEnv{vars: map[string]psVal{}, env: map[string]string{}} }

func (e *psEnv) copy() *psEnv {
	c := newPSEnv()
	for k, v := range e.vars {
		c.vars[k] = v
	}
	for k, v := range e.env {
		c.env[k] = v
	}
	return c
}

// resolveVar is a variable's value. $HOME and $env:USERPROFILE stay as "$HOME" and "$USERPROFILE", which the rules
// know (as the bash walk keeps them); any other variable not set earlier in the text is not known.
func (e *psEnv) resolveVar(name string) (string, bool) {
	if env, isEnv := strings.CutPrefix(name, "env:"); isEnv {
		up := strings.ToUpper(env)
		if v, ok := e.env[up]; ok {
			return v, true
		}
		if up == "HOME" || up == "USERPROFILE" {
			return "$" + up, true
		}
		return "$" + up, false
	}
	if name == "home" {
		return "$HOME", true
	}
	if v, ok := e.vars[name]; ok {
		return v.text, v.ok
	}
	return "$" + name, false
}

// resolve is a word's value and whether it is known exactly.
func (e *psEnv) resolve(w *psWord) (string, bool) {
	if w == nil {
		return "", false
	}
	var b strings.Builder
	ok := true
	for _, pt := range w.parts {
		switch {
		case pt.unknown:
			b.WriteString(pt.src)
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

// evalPowerShell judges PowerShell text.
func (s *scan) evalPowerShell(text string, depth int, baseDir string) {
	if depth > maxASTDepth {
		s.literalNames(text, baseDir)
		return
	}
	s.judgePSScript(parsePowerShell(text), newPSEnv(), depth+1, baseDir)
}

func (s *scan) judgePSScript(sc *psScript, env *psEnv, depth int, baseDir string) {
	if sc == nil {
		return
	}
	for _, st := range sc.stmts {
		s.judgePSStmt(st, env, depth, baseDir)
	}
}

func (s *scan) judgePSNested(scripts []*psScript, env *psEnv, depth int, baseDir string) {
	for _, n := range scripts {
		s.judgePSScript(n, env.copy(), depth+1, baseDir)
	}
}

func (s *scan) judgePSStmt(st *psStmt, env *psEnv, depth int, baseDir string) {
	switch st.kind {
	case psAssign:
		var val psVal
		known := false
		if st.value != nil {
			s.judgePSNested(st.value.nested, env, depth, baseDir)
			val.text, val.ok = env.resolve(st.value)
			known = !st.compound
		}
		if len(st.elems) > 0 {
			s.judgePSPipeline(st.elems, env, depth, baseDir)
		}
		if st.residual != "" {
			s.literalNames(st.residual, baseDir)
		}
		s.judgePSNested(st.nested, env, depth, baseDir)
		if envName, isEnv := strings.CutPrefix(st.variable, "env:"); isEnv {
			if known && val.ok {
				env.env[strings.ToUpper(envName)] = val.text
			} else {
				delete(env.env, strings.ToUpper(envName))
			}
			return
		}
		if known {
			env.vars[st.variable] = val
		} else {
			delete(env.vars, st.variable)
		}
	case psPipeline:
		s.judgePSPipeline(st.elems, env, depth, baseDir)
	default:
		s.literalNames(st.residual, baseDir)
		s.judgePSNested(st.nested, env, depth, baseDir)
	}
}

// psFetchCommands download content; psSinkCommands run text they are given.
var psFetchCommands = map[string]bool{
	"invoke-webrequest": true, "invoke-restmethod": true, "curl": true, "wget": true, "start-bitstransfer": true,
	"http": true, "xh": true, "fetch": true,
}

func psSink(name string) bool {
	return shellSinkCommands[name] || name == "cmd" || name == "invoke-command"
}

// psFetches reports whether a script downloads: a fetch command, or a .NET download method, anywhere in it.
func psFetches(sc *psScript) bool {
	if sc == nil {
		return false
	}
	for _, st := range sc.stmts {
		if psTextFetches(st.residual) || psScriptsFetch(st.nested) {
			return true
		}
		for _, e := range st.elems {
			if psElemFetches(e) {
				return true
			}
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

func psTextFetches(t string) bool {
	l := strings.ToLower(t)
	return strings.Contains(l, "downloadstring") || strings.Contains(l, "downloaddata") || strings.Contains(l, "downloadfile")
}

func psElemFetches(e *psElem) bool {
	if !e.command {
		return psTextFetches(e.residual) || psScriptsFetch(e.nested)
	}
	if e.name != nil && psFetchCommands[psCommandName(literalParts(e.name.parts))] {
		return true
	}
	for _, w := range append([]*psWord{e.name}, e.args...) {
		if w != nil && (psTextFetches(w.src) || psScriptsFetch(w.nested)) {
			return true
		}
	}
	return false
}

func (s *scan) judgePSPipeline(elems []*psElem, env *psEnv, depth int, baseDir string) {
	var prev []string // the paths the previous element lists (get-childitem, get-item), for remove-item
	for i, e := range elems {
		if !s.disabled["pipe-to-shell"] && i > 0 && psSinkElem(e, env) {
			for _, up := range elems[:i] {
				if psElemFetches(up) {
					s.add(&ruleFinding{RuleID: "pipe-to-shell", Reason: "piping network or encoded payload directly into a shell/interpreter is blocked", ActionKey: "pipe-to-shell"})
					break
				}
			}
		}
		if !e.command {
			s.judgePSNested(e.nested, env, depth, baseDir)
			prev = nil
			if e.value == nil {
				s.literalNames(e.residual, baseDir)
				continue
			}
			// A string alone is output. Piped on, it may bind to a parameter such as -Path, so its names are
			// checked; Invoke-Expression runs it, so it is read as PowerShell.
			if i+1 < len(elems) {
				s.literalNames(" '"+literalParts(e.value.parts)+"' ", baseDir)
				if v, ok := env.resolve(e.value); ok && psRunsText(elems[i+1], env) {
					s.evalPowerShell(v, depth+1, baseDir)
				}
			}
			continue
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
		prev = s.judgePSCommand(e, env, prev, depth, baseDir)
	}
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

// psRunsText reports a pipeline element that is Invoke-Expression, which runs the text piped to it.
func psRunsText(e *psElem, env *psEnv) bool {
	if !e.command {
		return false
	}
	name, ok := env.resolve(e.name)
	return ok && psCommandName(name) == "invoke-expression"
}

// judgePSCommand judges one command invocation and returns the paths it lists when it is get-childitem or
// get-item (what a following remove-item deletes).
func (s *scan) judgePSCommand(e *psElem, env *psEnv, prev []string, depth int, baseDir string) []string {
	rawName, nameOK := env.resolve(e.name)
	if !nameOK {
		// A command whose name is not known: its words are checked for protected names only (literal-only), and a
		// script block made from downloaded text is a pipe to a shell.
		if !s.disabled["pipe-to-shell"] && psSinkElem(e, env) && psElemFetches(e) {
			s.add(&ruleFinding{RuleID: "pipe-to-shell", Reason: "running downloaded text as a script block is blocked", ActionKey: "pipe-to-shell"})
		}
		for _, w := range e.args {
			if v, ok := env.resolve(w); ok {
				s.literalNames(psQuote(v), baseDir)
			}
		}
		return nil
	}
	name := psCommandName(rawName)
	args, ok, info := psArgs(name, e.args, env)

	switch name {
	case "invoke-expression":
		if !s.disabled["pipe-to-shell"] {
			for _, w := range e.args {
				if psTextFetches(w.src) || psScriptsFetch(w.nested) {
					s.add(&ruleFinding{RuleID: "pipe-to-shell", Reason: "running downloaded text with Invoke-Expression is blocked", ActionKey: "pipe-to-shell"})
					break
				}
			}
		}
		for i, a := range args {
			if ok[i] && !strings.HasPrefix(a, "-") {
				s.evalPowerShell(a, depth+1, baseDir)
			}
		}
	case "start-process":
		if argv, argvOK, found := psStartProcess(e.args, env); found {
			s.evalUnwrappedCommand(argv[0], argv[1:], argvOK[1:], copyEnvUpper(env.env), map[string]string{}, depth, baseDir, DialectPowerShell)
			return nil
		}
	case "remove-item":
		if len(info.operands) == 0 && len(prev) > 0 {
			args = append(args, prev...)
			for range prev {
				ok = append(ok, true)
			}
		}
		for _, a := range info.operands {
			if l := strings.ToLower(a); strings.HasPrefix(l, "env:") {
				delete(env.env, strings.ToUpper(strings.TrimLeft(l[4:], `\/`)))
			}
		}
	}
	s.evalUnwrappedCommand(name, args, ok, copyEnvUpper(env.env), map[string]string{}, depth, baseDir, DialectPowerShell)
	// On Linux and macOS these names are not aliases: they run the system's own program. Both readings are judged.
	if raw := strings.ToLower(strings.TrimSpace(rawName)); psUnixNative[raw] {
		nargs, nok, _ := psArgs(raw, e.args, env)
		s.evalUnwrappedCommand(raw, nargs, nok, copyEnvUpper(env.env), map[string]string{}, depth, baseDir, DialectPowerShell)
	}
	if (name == "get-childitem" || name == "get-item") && !info.filtered {
		return info.operands
	}
	return nil
}

func copyEnvUpper(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// psQuote wraps a value so the literal-name scan reads it as one quoted token.
func psQuote(v string) string { return "'" + strings.ReplaceAll(v, "'", " ") + "'" }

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
	"ls": "get-childitem", "dir": "get-childitem", "gci": "get-childitem", "gi": "get-item",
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
	filtered bool     // -Filter, -Include or -Exclude narrows what it lists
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
	skipNext, dropping := false, false
	emit := func(t string, k bool) { args = append(args, t); ok = append(ok, k) }
	operand := func(w *psWord) {
		t, k := env.resolve(w)
		emit(t, k)
		if k {
			info.operands = append(info.operands, t)
		}
	}
	for _, w := range words {
		if skipNext && w.param == "" {
			skipNext, dropping = false, true
			continue
		}
		skipNext = false
		if dropping && w.comma {
			continue
		}
		dropping = false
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
		}
		dropValue := len(pname) >= 2 && !psParamIs(pname, psPathParams) && psParamIs(pname, psDroppedParams)
		valueAfter := func() {
			switch {
			case w.value == nil && dropValue:
				skipNext = true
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

// psStartProcess reads Start-Process: the program is -FilePath or the first positional word, its arguments
// -ArgumentList or the second. PowerShell joins the elements of -ArgumentList with blanks into one command line,
// which the program splits again (windowsArgv).
func psStartProcess(words []*psWord, env *psEnv) ([]string, []bool, bool) {
	file, fileOK := "", true
	var list []string
	listOK := true
	positional := 0
	takeList := func(i int) int {
		for j := i; j < len(words); j++ {
			if j > i && !words[j].comma {
				return j - 1
			}
			v, k := env.resolve(words[j])
			list = append(list, v)
			listOK = listOK && k
		}
		return len(words) - 1
	}
	for i := 0; i < len(words); i++ {
		w := words[i]
		if w.param == "" {
			if w.comma {
				continue
			}
			switch positional {
			case 0:
				file, fileOK = env.resolve(w)
			case 1:
				i = takeList(i)
			}
			positional++
			continue
		}
		p := strings.ToLower(strings.TrimPrefix(w.param, "-"))
		switch {
		case p == "path" || p == "pspath" || len(p) >= 1 && strings.HasPrefix("filepath", p):
			if w.value != nil {
				file, fileOK = env.resolve(w.value)
			} else if i+1 < len(words) {
				i++
				file, fileOK = env.resolve(words[i])
			}
		case p == "args" || len(p) >= 1 && strings.HasPrefix("argumentlist", p):
			if w.value != nil {
				v, k := env.resolve(w.value)
				list = append(list, v)
				listOK = listOK && k
			} else if i+1 < len(words) {
				i = takeList(i + 1)
			}
		case w.value != nil:
		case strings.HasPrefix("wait", p), strings.HasPrefix("nonewwindow", p), p == "nnw", strings.HasPrefix("passthru", p),
			strings.HasPrefix("usenewenvironment", p), strings.HasPrefix("loaduserprofile", p), p == "lup",
			strings.HasPrefix("whatif", p), strings.HasPrefix("confirm", p):
		default:
			i++ // -WorkingDirectory, -WindowStyle, -Verb, -Redirect*, -Credential, -Environment: a value follows
		}
	}
	if file == "" {
		return nil, nil, false
	}
	argv := []string{file}
	oks := []bool{fileOK}
	for _, a := range windowsArgv(strings.Join(list, " ")) {
		argv = append(argv, a)
		oks = append(oks, listOK)
	}
	return argv, oks, true
}

// psCLI judges what pwsh or powershell.exe runs: the text after -Command (several words are joined, as the
// program does), an -EncodedCommand (base64 of UTF-16LE text), or for powershell.exe the first positional word and
// what follows. -File runs a script, a program outside the analysis (ADR-0009 Decision 1).
func (s *scan) psCLI(norm string, args []string, ok []bool, depth int, baseDir string) {
	allOK := func(from int) bool {
		for _, k := range ok[from:] {
			if !k {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(args[i])
		if !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "/") {
			if norm == "powershell" && allOK(i) {
				s.evalPowerShell(strings.Join(args[i:], " "), depth+1, baseDir)
			}
			return
		}
		p := strings.TrimLeft(a, "-/")
		switch {
		case p == "":
			return
		case strings.HasPrefix("command", p):
			if i+1 < len(args) && args[i+1] != "-" && allOK(i+1) {
				s.evalPowerShell(strings.Join(args[i+1:], " "), depth+1, baseDir)
			}
			return
		case p == "e" || p == "ec" || len(p) >= 2 && strings.HasPrefix("encodedcommand", p):
			if i+1 < len(args) && ok[i+1] {
				if text, decoded := decodePSEncoded(args[i+1]); decoded {
					s.evalPowerShell(text, depth+1, baseDir)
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

// evalCmdText judges cmd.exe text met inside PowerShell (cmd /c "..."): statements split on unquoted &, &&, ||, |
// and newlines, words on blanks with double quotes grouping and ^ escaping, SET NAME=value kept for later git
// commands, redirection targets checked. A statement that starts a block or a keyword (if, for, call, a
// parenthesis) is checked for protected names only.
func (s *scan) evalCmdText(text string, depth int, baseDir string) {
	if depth > maxASTDepth {
		s.literalNames(text, baseDir)
		return
	}
	assigns := map[string]string{}
	for _, stmt := range splitCmdStatements(text) {
		words, redirs := cmdWords(stmt)
		for _, r := range redirs {
			pos := guardWrite
			if r.read {
				pos = guardRead
			}
			s.checkRedirTarget(baseDir, r.target, !strings.Contains(r.target, "%"), pos)
		}
		if len(words) == 0 {
			continue
		}
		first := strings.ToLower(strings.TrimPrefix(words[0], "@"))
		switch {
		case first == "set" && len(words) >= 2:
			if k, v, found := strings.Cut(strings.Join(words[1:], " "), "="); found && !strings.HasPrefix(k, "/") {
				assigns[strings.ToUpper(strings.TrimSpace(k))] = v
			}
			continue
		case first == "if" || first == "for" || first == "call" || strings.HasPrefix(first, "("):
			s.literalNames(psQuote(stmt), baseDir)
			continue
		}
		oks := make([]bool, len(words)-1)
		for i, w := range words[1:] {
			oks[i] = !strings.Contains(w, "%") && !strings.Contains(w, "!")
		}
		s.evalUnwrappedCommand(strings.TrimPrefix(words[0], "@"), words[1:], oks, copyEnvUpper(assigns), map[string]string{}, depth+1, baseDir, dialectCmd)
	}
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
// seen (SECURITY.md).
func (s *scan) literalNames(text, baseDir string) {
	if strings.TrimSpace(text) == "" {
		return
	}
	if hit, ok := findInlineSecretReference("powershell", text, baseDir, s.pol.ExtraSecretPaths); ok {
		s.add(&ruleFinding{
			RuleID:    ruleSecretFileAccess,
			Reason:    fmt.Sprintf("PowerShell text opskit does not parse names secret material (%s)", hit),
			ActionKey: "secret:powershell:" + hit,
			Guidance:  "use 'opskit exec-env' or safe template files (.env.example) instead of reading plaintext secrets",
		})
	}
	for _, tok := range scanInlineSnippetTokens("powershell", text) {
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
