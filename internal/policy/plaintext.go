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

// NotPhoneCommandError is the gate's refusal of a command name outside its allowlist (plainBashCommands,
// plainPSCommands). It wraps ErrNotPlain, and names the command so a caller can say which one a phone may not approve.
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
//   - no word holds a wildcard or brace ("* ? [ ] { }", which PowerShell paths and git pathspecs expand even when
//     quoted), and no word starts with "~", ":" (git pathspec magic, a deleting refspec) or "+" (a forced refspec);
//   - at most MaxPlainCommands commands;
//   - every command is on a short allowlist (plainCommand): git, and the file and folder removal commands, whose
//     whole effect a person can judge from one line on a phone. git takes no global option, only a subcommand from
//     a fixed list, none of the options of that subcommand that run a program or open an editor or a prompt, and
//     none of plainGitRefusedEverywhere; git commit needs a message in the text, and git push a remote name.
//
// Any other dialect is refused. The gate is not final: a stricter grammar per allowed command is planned before
// phone approval can be armed.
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
			case strings.ContainsAny(w, "*?[]{}"):
				return nil, notPlain("the word %q holds a wildcard or a brace", w)
			case w[0] == '~' || w[0] == ':' || w[0] == '+':
				return nil, notPlain("the word %q starts with %q", w, string(w[0]))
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

// plainBashCommands and plainPSCommands are the only command names a plain text may use: the short list of commands
// whose whole effect a person can judge from one line on a phone. git serves the four git rules a phone may approve
// (PhoneRules in internal/approvals); for destructive-fs only the removal commands are here: bash rm and rmdir, and
// PowerShell Remove-Item with the aliases PowerShell defines for it (psAliasCanon). destructive-fs also judges
// commands left out on purpose: dd, chmod, chown, mkfs, format, Format-Volume and Clear-Disk (rare, the widest damage,
// and arguments such as of=, a drive letter or a mode that are easy to misread on a small screen), bash del and rd
// (cmd.exe names, not bash's), and find (-exec and -ok run a program). A refusal of one of those is not offered; its
// terminal override is unchanged. A name is added here one at a time, with a reason. Nothing else is allowed, so a
// command that runs other text, changes folder or changes how later commands run is refused by construction. A bash
// name matches exactly (no path, no other case); a PowerShell name matches in any case.
var plainBashCommands = map[string]bool{"git": true, "rm": true, "rmdir": true}

var plainPSCommands = map[string]bool{
	"git": true, "remove-item": true, "rm": true, "del": true, "erase": true, "rd": true, "rmdir": true, "ri": true,
}

// plainGitOptions lists, for each git subcommand a plain text may use, the options it may not carry: those that run
// a program or a text, or that open an editor or an interactive prompt. long holds long-option names (git also
// accepts any unambiguous prefix of one, so a prefix is refused too); short holds short-option letters, and value
// the letters whose value may follow in the same word (after one, the rest of the word is the value).
var plainGitOptions = map[string]struct{ long, short, value string }{
	"add":      {long: "interactive patch edit", short: "ipe"},
	"commit":   {long: "edit interactive patch reedit-message", short: "epc", value: "mFCtuS"},
	"push":     {long: "receive-pack exec upload-pack", value: "o"},
	"reset":    {long: "patch", short: "p"},
	"clean":    {long: "interactive", short: "i", value: "e"},
	"checkout": {long: "patch", short: "p", value: "bB"},
	"restore":  {long: "patch", short: "p", value: "s"},
	"switch":   {value: "cC"},
	"branch":   {long: "edit-description", value: "u"},
	"stash":    {long: "patch", short: "p", value: "m"},
	"worktree": {value: "bB"},
}

// plainGitRefusedEverywhere are long options refused on every listed subcommand (also by any prefix git accepts, with
// "=" or a separate value): paths read from a file the screen does not show, another repository, a commit that opens
// an editor (fixup, squash), a signature that runs gpg.program from config, and submodules, which reach into other
// repositories. Short -S (sign) is refused too.
const plainGitRefusedEverywhere = "pathspec-from-file pathspec-file-nul repo fixup squash gpg-sign signed recurse-submodules"

// plainGitRemote is the shape of a git push remote word: a remote's name (a letter or digit, then letters, digits
// and ". _ -"), never a URL, a path or a transport.
func plainGitRemote(w string) bool {
	for i := 0; i < len(w); i++ {
		c := w[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || strings.IndexByte("._-", c) < 0) {
			return false
		}
	}
	return w != ""
}

// plainCommand refuses a command that is not on the allowlist, or a git command outside its fixed shape.
func plainCommand(d Dialect, words []string) error {
	name := words[0]
	if d == DialectPowerShell {
		if !plainPSCommands[strings.ToLower(name)] {
			return &NotPhoneCommandError{Name: name}
		}
		name = strings.ToLower(name)
	} else if !plainBashCommands[name] {
		return &NotPhoneCommandError{Name: name}
	}
	if name == "git" {
		return plainGit(words[1:])
	}
	return nil
}

// plainGit refuses any global option (they change which repository, config, hooks or git programs apply), a
// subcommand outside plainGitOptions, the options plainGitOptions lists for it and plainGitRefusedEverywhere, a
// commit without -m or --message, and a push whose remote word is missing or not a remote name. Words after "--" are
// paths (for push, the first is the remote).
func plainGit(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return notPlain("git takes no option before its subcommand here")
	}
	sub := args[0]
	opts, ok := plainGitOptions[sub]
	if !ok {
		return notPlain("git %s is not a subcommand phone approval allows", sub)
	}
	hasMessage, remote, skipNext := false, "", false
	for i := 1; i < len(args); i++ {
		a := args[i]
		if skipNext {
			skipNext = false
			continue
		}
		if a == "--" {
			if sub == "push" && remote == "" && i+1 < len(args) {
				remote = args[i+1]
			}
			break
		}
		if long, ok := strings.CutPrefix(a, "--"); ok {
			long, _, hasValue := strings.Cut(long, "=")
			for _, refused := range strings.Fields(opts.long) {
				if long != "" && strings.HasPrefix(refused, long) {
					return notPlain("git %s --%s runs a program or opens an editor or a prompt", sub, refused)
				}
			}
			for _, refused := range strings.Fields(plainGitRefusedEverywhere) {
				if long != "" && strings.HasPrefix(refused, long) {
					return notPlain("git --%s is not allowed by phone approval", refused)
				}
			}
			if sub == "commit" && long == "message" {
				hasMessage = hasValue || i+1 < len(args)
				skipNext = !hasValue
			}
			if sub == "push" && !hasValue && len(long) >= 3 && strings.HasPrefix("push-option", long) {
				skipNext = true
			}
			continue
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			if sub == "push" && remote == "" {
				remote = a
			}
			continue
		}
		for _, letter := range []byte("S" + opts.short) {
			if shortFlagClusterHas(a, letter, opts.value) {
				return notPlain("git %s -%c runs a program or opens an editor or a prompt", sub, letter)
			}
		}
		// A value letter takes the rest of the word, or the next word when it ends the cluster.
		if at := strings.IndexAny(a[1:], opts.value); at >= 0 {
			if sub == "commit" && a[1+at] == 'm' {
				hasMessage = at+2 < len(a) || i+1 < len(args)
			}
			skipNext = at+2 == len(a)
		}
	}
	if sub == "commit" && !hasMessage {
		return notPlain("git commit without -m opens an editor")
	}
	if sub == "push" && !plainGitRemote(remote) {
		if remote == "" {
			return notPlain("git push names no remote, so the screen does not show where it goes")
		}
		return notPlain("git push %q is not a remote name (a URL, a path or a transport is not allowed)", remote)
	}
	return nil
}
