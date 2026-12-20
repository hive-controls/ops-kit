package policy

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"mvdan.cc/sh/v3/syntax"

	"github.com/hive-controls/ops-kit/internal/redact"
)

// The plain-text gate (ADR-0008 amendment, A4) decides whether a refused command is simple enough to be shown to a
// person on a phone and approved there. It is a positive test in two parts: the text's shape (characters, words and
// how commands are joined) and its commands (plainGrammar, one table of every command, option and operand shape a
// phone may be shown). A text passes only when every part of it is placed by one of the two, so "the checker did not
// refuse it" never stands in for "the checker read it all". A text that fails gets today's terminal override
// instruction and nothing else.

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

// plainQuotedText reports whether s, the content of one quoted part of a word, holds only letters, digits, the
// characters ". _ - / : @ + = , ( ) #", a space between two other characters, and a backslash between two other
// characters (a Windows path in quotes needs one; never two in a row, never first or last). Everything else is
// refused, the quote characters above all: Windows PowerShell 5.1 passes a '"' inside an argument to a native
// program unescaped, so one quoted word would reach git as several.
func plainQuotedText(s string) bool {
	other := func(i int) bool {
		if i < 0 || i >= len(s) {
			return false
		}
		c := s[i]
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._-/:@+=,()#", c) >= 0
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\\':
			if !other(i-1) || !other(i+1) {
				return false
			}
		default:
			if !other(i) {
				return false
			}
		}
	}
	return true
}

// NotPhoneCommandError is the gate's refusal of a command name that no row of plainGrammar has. It wraps ErrNotPlain, and names the command so a caller can say which one a phone may not approve.
type NotPhoneCommandError struct{ Name string }

func (e *NotPhoneCommandError) Error() string {
	return fmt.Sprintf("%s: %q is not a command phone approval allows", ErrNotPlain, e.Name)
}

func (e *NotPhoneCommandError) Unwrap() error { return ErrNotPlain }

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

// MaxPlainWordBytes is the longest single word, quotes removed, the gate passes: a long word can hide the part of a
// command a person on a small screen needs to see.
const MaxPlainWordBytes = 128

// MaxPlainCommands is the most simple commands one plain text may join: more can hide the one that matters.
const MaxPlainCommands = 3

// PlainTextGate is the plain-text gate. It returns the text's commands when all of these hold, else an error that
// wraps ErrNotPlain and says which part failed:
//
//   - printable ASCII only (IsPrintableASCII, so no tab), at most MaxPlainTextBytes, and unchanged by redact.DLP;
//   - no space at either end and never two spaces in a row, so padding cannot push part of the text off screen;
//   - bash: parsed by the bash grammar alone (no fallback), every node of a kind plainBashNodes allows, and made
//     only of simple commands joined by ";", "&&" or "||" whose words are literals or quoted literals: no "$", no
//     backtick, no redirection, no assignment, no glob, brace or tilde, no subshell, block or comment;
//   - PowerShell: the same shape, read the same way by the PowerShell front-end and by a second, stricter reading
//     of a smaller character set, with no part the front-end reads by name only;
//   - every word, quotes removed, is non-empty, at most MaxPlainWordBytes, and does not start or end with a space;
//   - what a quote holds is only letters, digits, a single space between other characters, ". _ - / : @ + = , ( ) #",
//     and a backslash between two of those (plainQuotedText): never a quote, a backtick, "$", "!" or a wildcard, so
//     no shell can split a quoted word into words the person did not see;
//   - at most MaxPlainCommands commands;
//   - every command is a row of plainGrammar, and every word after its name is placed by that row: an option the
//     row lists, spelled exactly, the value that option takes, or an operand of the shape the row gives
//     (plainShapes: a path, a ref name, a remote name, a refspec, a message). No shape holds a wildcard, a brace, a
//     tilde, a variable or git pathspec magic.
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
	if strings.TrimSpace(text) != text {
		return nil, notPlain("the command starts or ends with a space")
	}
	if strings.Contains(text, "  ") {
		return nil, notPlain("the command holds two spaces in a row")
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
	if len(cmds) > MaxPlainCommands {
		return nil, notPlain("the text joins more than %d commands", MaxPlainCommands)
	}
	for _, c := range cmds {
		for _, w := range c.Words {
			switch {
			case w == "":
				return nil, notPlain("a word is empty")
			case len(w) > MaxPlainWordBytes:
				return nil, notPlain("a word is longer than %d bytes", MaxPlainWordBytes)
			case strings.TrimSpace(w) != w:
				return nil, notPlain("a quoted word starts or ends with a space")
			}
		}
		if err := plainCommand(d, c.Words); err != nil {
			return nil, err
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
			if !plainQuotedText(p.Value) {
				return "", notPlain("a quoted word holds a character phone approval does not allow in quotes")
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
				if !plainQuotedText(lit.Value) {
					return "", notPlain("a quoted word holds a character phone approval does not allow in quotes")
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

	"psWord.parts": true, "psWord.param": true, "psWord.src": true,
	"psWord.value": false, "psWord.comma": false, "psWord.nested": false,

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

// psPlainWord is the text of a word made only of literal parts, or of a parameter name with no value attached to it
// ("-Name:value" is refused: the grammar takes a value as the next word only).
func psPlainWord(w *psWord) (string, bool) {
	if w == nil || w.comma || len(w.nested) > 0 || w.value != nil {
		return "", false
	}
	for _, p := range w.parts {
		if p.varName != "" || p.unknown {
			return "", false
		}
	}
	if w.param == "" {
		return literalParts(w.parts), true
	}
	return w.param, len(w.parts) == 0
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
			if !plainQuotedText(text[i+1 : end]) {
				return nil, notPlain("a quoted word holds a character phone approval does not allow in quotes")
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

// The grammar. plainGrammar is the whole of what a phone may be shown: for each allowed command, every option it may
// carry, how that option takes a value, and the shape of each operand. A word the table does not place is refused,
// so nothing is allowed because nobody thought to refuse it. SECURITY.md lists the same table, and a test fails if
// the two differ. An option is matched exactly as written: no prefix of a long option (git and PowerShell accept
// one), no "--no-" form, no "=value" unless the table says "=". An option is used at most once unless the table
// says it may repeat. A word that starts with "-" is an option, never a value or an operand; no operand shape
// starts with "-", so "--" (git checkout only) just marks the words after it as paths, not a branch.

// plainShape names the shape of an operand or an option's value; plainShapes holds the one definition of each.
type plainShape string

const (
	shapePath    plainShape = "path"
	shapeRef     plainShape = "ref"
	shapeRemote  plainShape = "remote"
	shapeRefspec plainShape = "refspec"
	shapeMessage plainShape = "message"
)

var plainShapes = map[plainShape]struct {
	name string // for a refusal: "a path"
	doc  string // for SECURITY.md
	ok   func(string) bool
}{
	shapePath: {"a path", "a file or folder name: letters, digits, `. _ - @ + ( )` and single spaces inside a name, " +
		"parts joined by `/` or `\\`, optionally after a drive letter, a colon and a separator (`C:\\work`). The working " +
		"folder alone, `.`, is allowed, and so is an absolute path that is not a root. Refused: a root alone however it " +
		"is spelled (`/`, `\\`, `C:/`, `C:\\`, `C:`, `//`, a UNC root, a `\\\\?\\` or `\\\\.\\` path), a `.` or `..` " +
		"part, a first character `-`, a wildcard, brace, tilde or variable, a `:` other than the drive's, two separators " +
		"in a row, a name ending in `.` or a space, and a `\\` at the end.", plainPath},
	shapeRef: {"a ref name", "a branch, tag or commit name: a letter or digit first, then letters, digits and " +
		"`. _ - /`; no `..`, no empty part, no part that starts or ends with `.`, not ending in `.lock`. No `~`, `^`, " +
		"`@{` or `:`.", plainRef},
	shapeRemote: {"a remote name", "a configured remote's name: a letter or digit first, then letters, digits, `_` " +
		"and `-`. No `.` or `/`, so it never looks like a file or a path; never a URL or a transport.", plainRemote},
	shapeRefspec: {"a refspec", "a ref name, or `src:dst` with a ref name on both sides. No leading `+` (force) or " +
		"`:` (delete).", plainRefspec},
	shapeMessage: {"a message", "a letter or digit first, then letters, digits, single spaces and " +
		"`. _ - / : @ + = , ( ) #`, with `\\` only between two of those.", plainMessage},
}

// plainArity is how an option takes its value.
type plainArity int

const (
	takesNothing plainArity = iota // the option stands alone: -f, --force
	takesJoined                    // the value follows "=" in the same word: --force-with-lease=main
	takesNext                      // the value is the next word: -m "a message"
)

// plainOption is one option a command may carry, under each of its spellings.
type plainOption struct {
	names   []string   // the spellings, each matched exactly; a one-letter "-x" may be grouped on a row that allows it
	takes   plainArity // how it takes a value
	value   plainShape // the shape of the value, when it takes one
	repeat  bool       // it may be used more than once
	operand bool       // its value is the command's operand (Remove-Item -Path build is Remove-Item build)
	does    string     // what it does
}

// plainOperands is a run of operands of one shape, at least min and at most max of them (max < 0: no limit).
type plainOperands struct {
	shape    plainShape
	min, max int
}

// plainRow is one allowed command.
type plainRow struct {
	command  string    // the command and subcommand words: "git push", "rm", "Remove-Item"
	shells   []Dialect // the shells it may be offered in
	aliases  []string  // other names of the command (PowerShell's aliases for Remove-Item)
	does     string
	options  []plainOption
	operands []plainOperands // in order
	dashDash bool            // "--" ends the options: the words after it are paths, not a branch
	group    bool            // one-letter options may share one word ("-rf"); a value option only last ("-am msg")
	anyCase  bool            // option names match in any case (PowerShell)
	posix    bool            // options come before the first operand (BSD rm reads a later "-rf" as a file name)
	require  string          // a spelling of an option the text must carry
}

var (
	plainBoth = []Dialect{DialectBash, DialectPowerShell}
	plainSh   = []Dialect{DialectBash}
	plainPS   = []Dialect{DialectPowerShell}
)

// plainGrammar is the table. It holds what the phone rules (PhoneRules in internal/approvals: git-force-push,
// git-protected-push, git-no-verify, git-destructive-worktree and destructive-fs) judge, and the few companions an
// ordinary command of that kind carries. A command, option or shape is added here one at a time, with a reason;
// when in doubt it stays out, and a text that is not offered keeps its terminal override.
var plainGrammar = []plainRow{
	{command: "git push", shells: plainBoth, does: "send commits to a remote",
		options: []plainOption{
			{names: []string{"-f", "--force"}, does: "replace the remote branch with the local one, even when that drops commits on the remote"},
			{names: []string{"--force-with-lease"}, does: "the same, but only while each remote branch is where this repository last saw it"},
			{names: []string{"--force-if-includes"}, does: "with `--force-with-lease`, also only when the remote's commits were fetched here first"},
			{names: []string{"--no-verify"}, does: "skip the repository's pre-push hook"},
			{names: []string{"-u", "--set-upstream"}, does: "remember the remote branch as the local branch's upstream (a local setting)"},
		},
		operands: []plainOperands{{shapeRemote, 1, 1}, {shapeRefspec, 1, -1}}, group: true},
	{command: "git commit", shells: plainBoth, does: "record staged changes as a commit",
		options: []plainOption{
			{names: []string{"-m", "--message"}, takes: takesNext, value: shapeMessage, repeat: true, does: "the commit message; without it git opens an editor, so it is required"},
			{names: []string{"-n", "--no-verify"}, does: "skip the pre-commit and commit-msg hooks"},
			{names: []string{"-a", "--all"}, does: "stage every changed tracked file first"},
			{names: []string{"--amend"}, does: "replace the last commit instead of adding one"},
		},
		group: true, require: "-m"},
	{command: "git add", shells: plainBoth, does: "stage changes (the companion of a commit)",
		options: []plainOption{
			{names: []string{"-A", "--all"}, does: "stage every change, new and deleted files included"},
			{names: []string{"-u", "--update"}, does: "stage changes to tracked files only"},
		},
		operands: []plainOperands{{shapePath, 0, -1}}, group: true},
	{command: "git reset", shells: plainBoth, does: "move the current branch to the named commit (the current one when none is named)",
		options: []plainOption{
			{names: []string{"--hard"}, does: "also discard every uncommitted change, staged or not"},
		},
		operands: []plainOperands{{shapeRef, 0, 1}}},
	{command: "git clean", shells: plainBoth, does: "delete untracked files",
		options: []plainOption{
			{names: []string{"-f", "--force"}, does: "really delete (git refuses without it)"},
			{names: []string{"-d"}, does: "delete untracked folders too"},
			{names: []string{"-x"}, does: "delete ignored files too, such as build output and local settings"},
		},
		operands: []plainOperands{{shapePath, 0, -1}}, group: true},
	{command: "git checkout", shells: plainBoth, does: "switch to a branch or commit, or overwrite files from the index",
		options: []plainOption{
			{names: []string{"-f", "--force"}, does: "discard local changes on the way"},
		},
		operands: []plainOperands{{shapePath, 0, -1}}, dashDash: true, group: true},
	{command: "git restore", shells: plainBoth, does: "overwrite the named files with a saved copy",
		options: []plainOption{
			{names: []string{"--staged"}, does: "restore the staged copy"},
			{names: []string{"--worktree"}, does: "restore the working copy (the default without `--staged`)"},
			{names: []string{"--source"}, takes: takesJoined, value: shapeRef, does: "take the content from the named commit"},
		},
		operands: []plainOperands{{shapePath, 1, -1}}},
	{command: "git stash drop", shells: plainBoth, does: "delete the newest stash"},
	{command: "git stash clear", shells: plainBoth, does: "delete every stash"},
	{command: "git branch", shells: plainBoth, does: "change local branches",
		options: []plainOption{
			{names: []string{"-d", "--delete"}, does: "delete the named branches, if they are merged"},
			{names: []string{"-D"}, does: "delete the named branches, merged or not"},
			{names: []string{"-f", "--force"}, does: "with `-d`, the same as `-D`; alone, move the first named branch to the second, or to the current commit"},
		},
		operands: []plainOperands{{shapeRef, 1, -1}}, group: true},
	{command: "rm", shells: plainSh, does: "delete the named files",
		options: []plainOption{
			{names: []string{"-r", "-R", "--recursive"}, does: "delete folders and everything in them"},
			{names: []string{"-f", "--force"}, does: "never ask, and pass over names that do not exist"},
			{names: []string{"-d", "--dir"}, does: "delete empty folders too"},
			{names: []string{"-v", "--verbose"}, does: "print each name as it is deleted"},
		},
		operands: []plainOperands{{shapePath, 1, -1}}, group: true, posix: true},
	{command: "rmdir", shells: plainSh, does: "delete empty folders",
		options: []plainOption{
			{names: []string{"-v", "--verbose"}, does: "print each name as it is deleted"},
		},
		operands: []plainOperands{{shapePath, 1, -1}}, group: true, posix: true},
	{command: "Remove-Item", shells: plainPS, aliases: []string{"del", "erase", "rd", "ri", "rm", "rmdir"},
		does: "delete one item, named alone or by `-Path` or `-LiteralPath` (a second word on its own would be read as a `-Filter` pattern)",
		options: []plainOption{
			{names: []string{"-Recurse"}, does: "delete folders and everything in them"},
			{names: []string{"-Force"}, does: "delete hidden and read-only items too"},
			{names: []string{"-Path"}, takes: takesNext, value: shapePath, operand: true, does: "the item to delete"},
			{names: []string{"-LiteralPath"}, takes: takesNext, value: shapePath, operand: true, does: "the item to delete, never read as a pattern"},
		},
		operands: []plainOperands{{shapePath, 1, 1}}, anyCase: true},
}

func plainLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func plainAlnum(c byte) bool { return plainLetter(c) || c >= '0' && c <= '9' }

// plainPath is the path shape (plainShapes).
func plainPath(w string) bool {
	p := w
	if len(p) >= 2 && p[1] == ':' && plainLetter(p[0]) {
		if p = p[2:]; p != "" && p[0] != '/' && p[0] != '\\' {
			return false // a drive is followed by a separator; "C:" alone (refused below) is the current folder on C
		}
	}
	switch {
	case strings.Trim(p, `/\`) == "":
		return false // a root alone, however spelled ("/", "\", "C:/", "C:\", "C:", "//"), or nothing
	case p == ".":
		return true // the working folder, which the phone screen shows
	case w[0] == '-' || p[len(p)-1] == '\\':
		return false // reads as an option; a "\" at the end would escape a closing quote
	}
	parts := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
	for i, part := range parts {
		if part == "" {
			if i == 0 || i == len(parts)-1 {
				continue // one separator at the start (from the root) or at the end (a folder)
			}
			return false // two separators in a row (also every UNC, "\\?\" and "\\.\" path)
		}
		if part[0] == ' ' || part[len(part)-1] == ' ' || part[len(part)-1] == '.' || strings.Contains(part, "  ") {
			return false // a name ending in "." (which also refuses "." and ".." parts) or padded with spaces
		}
		for j := 0; j < len(part); j++ {
			if c := part[j]; !plainAlnum(c) && strings.IndexByte("._-@+() ", c) < 0 {
				return false
			}
		}
	}
	return true
}

// plainRef is the ref name shape (plainShapes).
func plainRef(w string) bool {
	if w == "" || !plainAlnum(w[0]) || strings.Contains(w, "..") || strings.HasSuffix(w, ".lock") {
		return false
	}
	for _, part := range strings.Split(w, "/") {
		if part == "" || part[0] == '.' || part[len(part)-1] == '.' {
			return false
		}
		for i := 0; i < len(part); i++ {
			if c := part[i]; !plainAlnum(c) && strings.IndexByte("._-", c) < 0 {
				return false
			}
		}
	}
	return true
}

// plainRemote is the remote name shape (plainShapes).
func plainRemote(w string) bool {
	if w == "" || !plainAlnum(w[0]) {
		return false
	}
	for i := 0; i < len(w); i++ {
		if c := w[i]; !plainAlnum(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// plainRefspec is the refspec shape (plainShapes).
func plainRefspec(w string) bool {
	if src, dst, ok := strings.Cut(w, ":"); ok {
		return plainRef(src) && plainRef(dst)
	}
	return plainRef(w)
}

// plainMessage is the message shape (plainShapes).
func plainMessage(w string) bool { return w != "" && plainAlnum(w[0]) && plainQuotedText(w) }

// plainLookup finds the row a command's words name, and returns the words after the command. In bash a name matches
// exactly; in PowerShell the first word matches in any case, and an alias of Remove-Item names it.
func plainLookup(d Dialect, words []string) (*plainRow, []string, error) {
	var best *plainRow
	bestLen, firstKnown := 0, false
	for i := range plainGrammar {
		r := &plainGrammar[i]
		if !slices.Contains(r.shells, d) {
			continue
		}
		cw := strings.Fields(r.command)
		names := append([]string{cw[0]}, r.aliases...)
		if !slices.ContainsFunc(names, func(n string) bool { return n == words[0] || d == DialectPowerShell && strings.EqualFold(n, words[0]) }) {
			continue
		}
		firstKnown = true
		if len(words) >= len(cw) && slices.Equal(words[1:len(cw)], cw[1:]) && len(cw) > bestLen {
			best, bestLen = r, len(cw)
		}
	}
	switch {
	case best != nil:
		return best, words[bestLen:], nil
	case !firstKnown:
		return nil, nil, &NotPhoneCommandError{Name: words[0]}
	case len(words) < 2:
		return nil, nil, notPlain("%s needs a subcommand", words[0])
	case strings.HasPrefix(words[1], "-"):
		return nil, nil, notPlain("%s takes no option before its subcommand here", words[0])
	default:
		return nil, nil, notPlain("%s is not a subcommand phone approval allows", strings.Join(words[:min(len(words), 3)], " "))
	}
}

// plainCommand refuses a command whose words plainGrammar does not place.
func plainCommand(d Dialect, words []string) error {
	r, args, err := plainLookup(d, words)
	if err != nil {
		return err
	}
	return r.match(args)
}

// find is the option spelled s that takes its value joined to it ("=") or not.
func (r *plainRow) find(s string, joined bool) *plainOption {
	for i := range r.options {
		o := &r.options[i]
		if (o.takes == takesJoined) != joined {
			continue
		}
		for _, n := range o.names {
			if n == s || r.anyCase && strings.EqualFold(n, s) {
				return o
			}
		}
	}
	return nil
}

// match places every word after the command: each option, each value and each operand.
func (r *plainRow) match(args []string) error {
	used := map[*plainOption]bool{}
	var operands []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" && r.dashDash {
			operands = append(operands, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") {
			operands = append(operands, a)
			continue
		}
		if r.posix && len(operands) > 0 {
			return notPlain("%s takes its options before the names (%q comes after one)", r.command, a)
		}
		// One option ("-f", "--force", "--source=main"), or on a row that allows it one-letter options in a group.
		spells := []string{a}
		if r.find(a, false) == nil && r.group && len(a) > 2 && a[1] != '-' && !strings.Contains(a, "=") {
			spells = nil
			for _, c := range a[1:] {
				spells = append(spells, "-"+string(c))
			}
		}
		for k, s := range spells {
			name, v, joined := strings.Cut(s, "=")
			o := r.find(name, joined)
			switch {
			case o == nil:
				return notPlain("%s does not take %q", r.command, s)
			case used[o] && !o.repeat:
				return notPlain("%s takes %s once only", r.command, name)
			}
			used[o] = true
			if o.takes == takesNothing {
				continue
			}
			sh := plainShapes[o.value]
			if o.takes == takesNext {
				if k != len(spells)-1 || i+1 >= len(args) {
					return notPlain("%s %s takes %s as the next word", r.command, name, sh.name)
				}
				i++
				v = args[i]
			}
			if strings.HasPrefix(v, "-") || !sh.ok(v) {
				return notPlain("%s %s takes %s, not %q", r.command, name, sh.name, v)
			}
			if o.operand {
				operands = append(operands, v)
			}
		}
	}
	at := 0
	for _, run := range r.operands {
		n := 0
		for ; at < len(operands) && (run.max < 0 || n < run.max); at, n = at+1, n+1 {
			if sh := plainShapes[run.shape]; !sh.ok(operands[at]) {
				return notPlain("%s takes %s here, not %q", r.command, sh.name, operands[at])
			}
		}
		if n < run.min {
			return notPlain("%s needs %s here", r.command, plainShapes[run.shape].name)
		}
	}
	if at < len(operands) {
		return notPlain("%s takes no further word here, not %q", r.command, operands[at])
	}
	if r.require != "" && !used[r.find(r.require, false)] {
		return notPlain("%s needs %s in the text", r.command, r.require)
	}
	return nil
}
