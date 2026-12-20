package policy

import (
	"errors"
	"fmt"
	"reflect"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/hive-controls/ops-kit/internal/redact"
)

// The plain-text gate (ADR-0008 amendment, A4) decides whether a refused command is simple enough to be shown to a
// person on a phone and approved there. It is a positive test: a text passes only when every part of it is of a
// kind listed below as allowed, so "the checker did not refuse it" never stands in for "the checker read it all".
// A text that fails gets today's terminal override instruction and nothing else.

// MaxPlainTextBytes is the longest command text the gate passes. Contract 1.9 will carry the same limit
// (ApprovalMaxCommandBytes); until it lands this is the one copy.
const MaxPlainTextBytes = 1024

// PlainCommand is one simple command of a text that passed the gate: the operator that joins it to the command
// before it ("" for the first, then ";", "&&" or "||") and its words, quotes removed.
type PlainCommand struct {
	Sep   string
	Words []string
}

// ErrNotPlain is wrapped by every refusal of the gate.
var ErrNotPlain = errors.New("not plain text")

func notPlain(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrNotPlain, fmt.Sprintf(format, a...))
}

// IsPrintableASCII reports whether s holds only the bytes 0x20 to 0x7E: no tab, line break, control, format,
// bidirectional or look-alike character.
func IsPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// PlainTextGate is the plain-text gate. It returns the text's commands when all of these hold, else an error that
// wraps ErrNotPlain and says which part failed:
//
//   - printable ASCII only (IsPrintableASCII), at most MaxPlainTextBytes, and unchanged by redact.DLP;
//   - bash: parsed by the bash grammar alone (no fallback), every node of a kind plainBashNodes allows, and made
//     only of simple commands joined by ";", "&&" or "||" whose words are literals or quoted literals: no "$", no
//     backtick, no redirection, no assignment, no glob, brace or tilde, no subshell, block or comment;
//   - PowerShell: the same shape, read the same way by the PowerShell front-end and by a second, stricter reading
//     of a smaller character set, with no part the front-end reads by name only;
//   - no command that runs other text it is given (a shell, an interpreter, a wrapper such as sudo or xargs).
//
// Any other dialect is refused.
func PlainTextGate(d Dialect, text string) ([]PlainCommand, error) {
	if strings.TrimSpace(text) == "" {
		return nil, notPlain("the command is empty")
	}
	if len(text) > MaxPlainTextBytes {
		return nil, notPlain("the command is longer than %d bytes", MaxPlainTextBytes)
	}
	if !IsPrintableASCII(text) {
		return nil, notPlain("the command holds a character outside printable ASCII")
	}
	if redact.DLP(text) != text {
		return nil, notPlain("the command holds text shaped like a credential")
	}
	var cmds []PlainCommand
	var err error
	switch d {
	case DialectBash:
		cmds, err = plainBash(text)
	case DialectPowerShell:
		cmds, err = plainPowerShell(text)
	default:
		return nil, notPlain("the shell %q is not one the gate reads", string(d))
	}
	if err != nil {
		return nil, err
	}
	for _, c := range cmds {
		if name, runs := runsOtherText(d, c.Words); runs {
			return nil, notPlain("%q runs other text it is given", name)
		}
	}
	return cmds, nil
}

// plainBashNodes lists every node kind of the bash parser (mvdan.cc/sh/v3/syntax) as allowed (true) or refused
// (false). A kind that is not listed is refused, and a test fails when the parser has a kind this table does not
// list, so a parser upgrade that adds one needs a decision here.
var plainBashNodes = map[string]bool{
	"File": true, "Stmt": true, "CallExpr": true, "BinaryCmd": true, "Word": true, "Lit": true,
	"SglQuoted": true, "DblQuoted": true,

	"ArithmCmd": false, "ArithmExp": false, "ArrayElem": false, "ArrayExpr": false, "Assign": false,
	"BinaryArithm": false, "BinaryTest": false, "Block": false, "BraceExp": false, "CStyleLoop": false,
	"CallArithm": false, "CaseClause": false, "CaseItem": false, "CmdSubst": false, "Comment": false,
	"CoprocClause": false, "DeclClause": false, "ExtGlob": false, "FlagsArithm": false, "ForClause": false,
	"FuncDecl": false, "IfClause": false, "LetClause": false, "ParamExp": false, "ParenArithm": false,
	"ParenTest": false, "ProcSubst": false, "Redirect": false, "RepeatClause": false, "Subshell": false,
	"TestClause": false, "TestDecl": false, "TimeClause": false, "TryClause": false, "UnaryArithm": false,
	"UnaryTest": false, "WhileClause": false, "WordIter": false,
}

// bashNodeKind is the name plainBashNodes knows a node by.
func bashNodeKind(n syntax.Node) string {
	t := reflect.TypeOf(n)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.Name()
}

// plainBashUnquoted is what an unquoted literal may hold in bash and zsh without any expansion: letters, digits and
// _ . / : = + , @ -. A word may not start with "=" (zsh expands "=name" to a path).
func plainBashUnquoted(s string) bool {
	if strings.HasPrefix(s, "=") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_./:=+,@-", c) >= 0) {
			return false
		}
	}
	return true
}

func plainBash(text string) ([]PlainCommand, error) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash), syntax.KeepComments(true)).Parse(strings.NewReader(text), "")
	if err != nil {
		return nil, notPlain("the bash reader cannot parse it")
	}
	var kindErr error
	syntax.Walk(file, func(n syntax.Node) bool {
		if n == nil || kindErr != nil {
			return false
		}
		kind := bashNodeKind(n)
		if allowed, known := plainBashNodes[kind]; !known || !allowed {
			kindErr = notPlain("it holds a bash %s", kind)
			return false
		}
		return true
	})
	if kindErr != nil {
		return nil, kindErr
	}
	if len(file.Stmts) == 0 || len(file.Last) > 0 {
		return nil, notPlain("it holds no command, or a comment")
	}
	var out []PlainCommand
	for i, st := range file.Stmts {
		sep := ""
		if i > 0 {
			sep = ";"
		}
		if err := plainBashStmt(st, sep, &out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func plainBashStmt(st *syntax.Stmt, sep string, out *[]PlainCommand) error {
	if st == nil || st.Negated || st.Background || st.Coprocess || st.Disown || len(st.Redirs) > 0 || len(st.Comments) > 0 {
		return notPlain("a command is negated, run in the background, redirected or commented")
	}
	switch c := st.Cmd.(type) {
	case *syntax.BinaryCmd:
		var op string
		switch c.Op {
		case syntax.AndStmt:
			op = "&&"
		case syntax.OrStmt:
			op = "||"
		default:
			return notPlain("commands are joined by %q", c.Op.String())
		}
		if err := plainBashStmt(c.X, sep, out); err != nil {
			return err
		}
		return plainBashStmt(c.Y, op, out)
	case *syntax.CallExpr:
		if len(c.Assigns) > 0 || len(c.Args) == 0 {
			return notPlain("a command sets a variable")
		}
		words := make([]string, 0, len(c.Args))
		for _, w := range c.Args {
			v, err := plainBashWord(w)
			if err != nil {
				return err
			}
			words = append(words, v)
		}
		*out = append(*out, PlainCommand{Sep: sep, Words: words})
		return nil
	default:
		return notPlain("it holds a compound command")
	}
}

func plainBashWord(w *syntax.Word) (string, error) {
	if w == nil || len(w.Parts) == 0 {
		return "", notPlain("a word is empty")
	}
	var b strings.Builder
	for _, part := range w.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if !plainBashUnquoted(p.Value) {
				return "", notPlain("the word %q holds a character the shell may expand", p.Value)
			}
			b.WriteString(p.Value)
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", notPlain("a word is quoted with $'...'")
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return "", notPlain("a word is quoted with $\"...\"")
			}
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok || strings.ContainsAny(lit.Value, "\\$`\"!") {
					return "", notPlain("a double-quoted word holds an escape or an expansion")
				}
				b.WriteString(lit.Value)
			}
		default:
			return "", notPlain("a word holds a %s", bashNodeKind(part))
		}
	}
	return b.String(), nil
}

// plainPSKinds lists every node kind of the PowerShell front-end (powershell.go: each statement kind, and each
// field of its node types) as allowed (true) or refused (false); psPlainStmt and psPlainWord apply it. Bookkeeping
// fields that carry no command text (positions, source text, caches) are allowed. A test fails when the front-end
// has a kind or a field this table does not list.
var plainPSKinds = map[string]bool{
	"psStmtKind.psPipeline": true, "psStmtKind.psAssign": false, "psStmtKind.psOther": false,

	"psScript.stmts": true, "psScript.fetch": true,

	"psStmt.kind": true, "psStmt.elems": true, "psStmt.variable": false, "psStmt.also": false,
	"psStmt.value": false, "psStmt.compound": false, "psStmt.residual": false, "psStmt.nested": false,

	"psElem.pos": true, "psElem.command": true, "psElem.name": true, "psElem.args": true, "psElem.fetch": true,
	"psElem.redirs": false, "psElem.value": false, "psElem.residual": false, "psElem.nested": false,

	"psWord.parts": true, "psWord.param": true, "psWord.value": true, "psWord.src": true,
	"psWord.comma": false, "psWord.nested": false,

	"psPart.lit": true, "psPart.src": true, "psPart.varName": false, "psPart.unknown": false,

	"psRedir.op": false, "psRedir.target": false,

	"psText.bare": false, "psText.strs": false,
}

// psPlainBare is what a PowerShell word outside quotes may hold: letters, digits and _ . / : = \ -.
func psPlainBare(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(`_./:=\-`, c) >= 0
}

// plainPowerShell reads text twice: once by its own strict reading of a small character set (statements split on
// ";", "&&" and "||"; words split on spaces; a word is bare, or one single-quoted string standing alone), once by
// the PowerShell front-end. It passes only when the front-end read every character (no span it reads by name only,
// nothing too deep) and both readings agree on every statement and word.
func plainPowerShell(text string) ([]PlainCommand, error) {
	mine, err := psStrictRead(text)
	if err != nil {
		return nil, err
	}
	p := &psParser{r: []rune(text), spans: true}
	sc := p.script(0)
	if p.tooDeep || len(p.unread) > 0 {
		return nil, notPlain("the PowerShell reader reads part of it by name only")
	}
	if len(sc.stmts) != len(mine) {
		return nil, notPlain("the PowerShell reader sees %d statements, not %d", len(sc.stmts), len(mine))
	}
	for i, st := range sc.stmts {
		words, err := psPlainStmt(st)
		if err != nil {
			return nil, err
		}
		if !equalWords(words, mine[i].Words) {
			return nil, notPlain("the PowerShell reader reads statement %d differently", i+1)
		}
	}
	return mine, nil
}

// psPlainStmt is the words of a statement the front-end read as exactly one command whose every part is literal.
func psPlainStmt(st *psStmt) ([]string, error) {
	if st == nil || st.kind != psPipeline || len(st.elems) != 1 || len(st.nested) > 0 || !st.residual.empty() {
		return nil, notPlain("a PowerShell statement is not one plain command")
	}
	e := st.elems[0]
	if !e.command || e.name == nil || e.value != nil || len(e.redirs) > 0 || len(e.nested) > 0 || !e.residual.empty() {
		return nil, notPlain("a PowerShell statement is not one plain command")
	}
	name, ok := psPlainWord(e.name)
	if !ok || e.name.param != "" {
		return nil, notPlain("a PowerShell command name is not literal")
	}
	words := []string{name}
	for _, a := range e.args {
		v, ok := psPlainWord(a)
		if !ok {
			return nil, notPlain("a PowerShell argument is not literal")
		}
		words = append(words, v)
	}
	return words, nil
}

// psPlainWord is the text of a word made only of literal parts, a parameter keeping its attached value
// ("-Name:value").
func psPlainWord(w *psWord) (string, bool) {
	if w == nil || w.comma || len(w.nested) > 0 {
		return "", false
	}
	for _, p := range w.parts {
		if p.varName != "" || p.unknown {
			return "", false
		}
	}
	if w.param == "" {
		return literalParts(w.parts), w.value == nil
	}
	if len(w.parts) > 0 {
		return "", false
	}
	if w.value == nil {
		return w.param, true
	}
	v, ok := psPlainWord(w.value)
	if !ok || w.value.param != "" {
		return "", false
	}
	return w.param + ":" + v, true
}

// psStrictRead is the gate's own reading of PowerShell text. The first word of a statement starts with a letter and
// is not a keyword; a quoted word is one single-quoted string standing alone, with no doubled quote inside it.
func psStrictRead(text string) ([]PlainCommand, error) {
	var out []PlainCommand
	cur := PlainCommand{}
	var word strings.Builder
	inWord := false
	endWord := func() {
		if inWord {
			cur.Words = append(cur.Words, word.String())
			word.Reset()
			inWord = false
		}
	}
	endStmt := func(nextSep string) error {
		endWord()
		if len(cur.Words) == 0 {
			return notPlain("a PowerShell statement is empty")
		}
		out = append(out, cur)
		cur = PlainCommand{Sep: nextSep}
		return nil
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == ' ':
			endWord()
		case c == ';':
			if err := endStmt(";"); err != nil {
				return nil, err
			}
		case (c == '&' || c == '|') && i+1 < len(text) && text[i+1] == c:
			if err := endStmt(string([]byte{c, c})); err != nil {
				return nil, err
			}
			i++
		case c == '\'':
			if inWord {
				return nil, notPlain("a PowerShell word mixes quoted and bare text")
			}
			j := strings.IndexByte(text[i+1:], '\'')
			if j < 0 {
				return nil, notPlain("a PowerShell quote is not closed")
			}
			end := i + 1 + j
			if end+1 < len(text) && text[end+1] != ' ' && text[end+1] != ';' && text[end+1] != '&' && text[end+1] != '|' {
				return nil, notPlain("a PowerShell quoted word is joined to other text")
			}
			if len(cur.Words) == 0 {
				return nil, notPlain("a PowerShell statement starts with a quoted string")
			}
			cur.Words = append(cur.Words, text[i+1:end])
			i = end
		case psPlainBare(c):
			word.WriteByte(c)
			inWord = true
		default:
			return nil, notPlain("the character %q has a meaning in PowerShell", string(c))
		}
	}
	if err := endStmt(""); err != nil {
		return nil, err
	}
	for _, c := range out {
		first := c.Words[0]
		if !(first[0] >= 'a' && first[0] <= 'z' || first[0] >= 'A' && first[0] <= 'Z') {
			return nil, notPlain("a PowerShell command name does not start with a letter")
		}
		if lower := strings.ToLower(first); psKeywords[lower] || psValueKeywords[lower] {
			return nil, notPlain("a PowerShell statement starts with the keyword %q", first)
		}
	}
	return out, nil
}

func equalWords(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// plainRefusedRunners are the commands, besides the shells, interpreters and wrappers the floor already knows, that
// run text or another command they are given, or change how the rest of the text runs. A plain text never holds
// one: the person approving would judge text the floor reads less fully than a command at top level. The commands
// that change the working directory (cwdCommands) are refused too: after one, the floor no longer knows where a
// relative path lands.
var plainRefusedRunners = map[string]bool{
	"source": true, ".": true, "trap": true, "alias": true, "unalias": true, "function": true, "foreach": true,
	"end": true, "busybox": true, "wsl": true, "cmd": true, "start": true, "invoke-command": true,
	"start-process": true, "foreach-object": true, "where-object": true, "invoke-item": true, "start-job": true,
	"start-threadjob": true, "invoke-expression": true, "find": true, "parallel": true, "flock": true,
	"chroot": true, "su": true, "doas": true, "runas": true, "osascript": true,
	// Builtins that change what the rest of the text does: leave it early, or change the shell's settings.
	"return": true, "exit": true, "break": true, "continue": true, "set": true, "shopt": true, "enable": true,
	"hash": true, "export": true, "unset": true, "readonly": true, "local": true, "declare": true, "typeset": true,
}

// runsOtherText reports whether a command, by its name, runs other text it is given: a shell, an interpreter, a
// wrapper, a command that changes the working directory, or one in plainRefusedRunners. For git, a global -c, --config-env or --exec-path option counts:
// git may run its value.
func runsOtherText(d Dialect, words []string) (string, bool) {
	if len(words) == 0 {
		return "", false
	}
	norm := normalizeCommandName(words[0])
	names := []string{norm}
	if d == DialectPowerShell {
		names = append(names, psCommandName(norm))
	}
	for _, n := range names {
		if subshellCommands[n] || wrapperCommands[n] || shellSinkCommands[n] || isScriptInterpreter(n) || plainRefusedRunners[n] || cwdCommands[n] {
			return words[0], true
		}
	}
	if norm == "git" {
		for _, a := range words[1:] {
			if !strings.HasPrefix(a, "-") {
				break
			}
			if a == "-c" || strings.HasPrefix(a, "-c") || strings.HasPrefix(a, "--config-env") || strings.HasPrefix(a, "--exec-path") {
				return words[0] + " " + a, true
			}
		}
	}
	return "", false
}
