package policy

import (
	"strconv"
	"strings"
	"unicode"
)

// The PowerShell front-end (ADR-0009 Decision 3) reads PowerShell text into statements whose pipelines hold command
// invocations, for the same rules bash commands meet (powershell_judge.go). It is a tokenizer, not a parser of the
// whole language: it reads statements (split on ";", newlines, "&&", "||"), pipelines ("|"), comments ("#",
// "<# #>"), bare, single- and double-quoted words, backtick escapes and line continuations, here-strings, the "&"
// and "." call operators, parameters ("-Name", "-Name:value"), array arguments ("a,b"), redirections and "--%".
// Everything else (keyword statements such as if and foreach, expressions, method calls, hashtables) is not read:
// such a statement keeps its text with the nested scripts it contains (script blocks, "(...)", "$(...)", "@(...)")
// cut out, for the literal-name scan, and each nested script is read the same way. A value it cannot know
// ($variable, $(...), member access, a splat) is marked not literal and never guessed. No PowerShell process is
// started.

// psPart is one piece of a word: literal text, a variable, or a value no reading gives.
type psPart struct {
	lit     string
	varName string // lower case, scope prefixes kept ("home", "env:userprofile"); "" for a literal part
	unknown bool   // $(...), member access, a splat, a script block or parenthesised pipeline
	src     string // source text of a non-literal part
}

// psWord is one word of a command as the front-end read it.
type psWord struct {
	parts  []psPart
	param  string  // a parameter token, "-Name" (any dash spelling read as "-"); "" for an argument
	value  *psWord // the value attached to a parameter with ':' ("-Path:C:\x")
	comma  bool    // continues the previous word as one array argument ("a,b")
	nested []*psScript
	src    string
}

// psRedir is one redirection; target is nil for a stream merge such as 2>&1.
type psRedir struct {
	op     string
	target *psWord
}

// psText is text the front-end does not read, with every nested script cut out: its bare words, and the values of
// the strings in it, kept apart so the name scan takes each string as one token and never re-reads its quotes.
type psText struct {
	bare string
	strs []string
}

func (t psText) empty() bool { return strings.TrimSpace(t.bare) == "" && len(t.strs) == 0 }

// psElem is one pipeline element: a command invocation, one value (a quoted string or a variable), or an
// expression the front-end does not read.
type psElem struct {
	pos      int // where it starts in the text, in characters
	command  bool
	name     *psWord
	args     []*psWord
	redirs   []psRedir
	value    *psWord // a pipeline element that is one quoted string or one variable and nothing more
	residual psText  // an expression
	nested   []*psScript
	fetch    int8 // psElemFetches, worked out once: 0 not yet, 1 no, 2 yes
}

type psStmtKind int

const (
	psPipeline psStmtKind = iota
	psAssign
	psOther // a keyword statement or anything else not read
)

// psStmt is one statement.
type psStmt struct {
	kind     psStmtKind
	elems    []*psElem
	variable string   // psAssign: the variable, lower case ("x", "env:husky"); "" when the target is not one
	also     []string // psAssign: other variables the statement sets to the same value
	value    *psWord  // psAssign: the right side when it is one word; else elems holds it, or nothing is known
	compound bool     // psAssign: "+=" and the like: the value is not known
	residual psText   // psOther: what it does not read
	nested   []*psScript
}

// psScript is a list of statements: the whole text, a script block, or the inside of "(...)", "$(...)", "@(...)",
// "[...]".
type psScript struct {
	stmts []*psStmt
	fetch int8 // psFetches, worked out once: 0 not yet, 1 no, 2 yes
}

// parsePowerShell reads text with the PowerShell front-end. It never fails: what it does not read is kept as
// residual text. It reads every character once (no step goes back over a nested script), so its work grows with
// the length of the text. tooDeep reports nesting past maxASTDepth: what lies deeper is skipped, not read, and
// the caller refuses the text as bash refuses it.
func parsePowerShell(text string) (sc *psScript, tooDeep bool) {
	p := &psParser{r: []rune(text)}
	sc = p.script(0)
	return sc, p.tooDeep
}

// parsePowerShellSpans also returns the character ranges read as residual text, the places where a command
// PowerShell sees is only name-scanned. Only the differential test asks for them.
func parsePowerShellSpans(text string) (*psScript, [][2]int) {
	p := &psParser{r: []rune(text), spans: true}
	sc := p.script(0)
	return sc, p.unread
}

type psParser struct {
	r       []rune
	i       int
	depth   int
	tooDeep bool
	spans   bool // record unread
	unread  [][2]int
	v5      bool // read escapes as Windows PowerShell 5.1 does
}

// skipped records [from, p.i) as read as residual text, when spans are asked for.
func (p *psParser) skipped(from int) {
	if p.spans && from < p.i {
		p.unread = append(p.unread, [2]int{from, p.i})
	}
}

// deep skips a nesting level past maxASTDepth up to closer and records that the text is too deep to read.
func (p *psParser) deep(start int, closer rune) psText {
	p.tooDeep = true
	p.skipBalanced(closer)
	p.skipped(start)
	return psText{bare: string(p.r[start:min(p.i, len(p.r))])}
}

// psKeywords start statements the front-end does not read as commands.
var psKeywords = map[string]bool{
	"if": true, "elseif": true, "else": true, "switch": true, "foreach": true, "for": true, "while": true,
	"do": true, "until": true, "try": true, "catch": true, "finally": true, "trap": true, "function": true,
	"filter": true, "workflow": true, "param": true, "begin": true, "process": true, "end": true,
	"dynamicparam": true, "clean": true, "break": true, "continue": true, "exit": true, "data": true,
	"class": true, "enum": true, "using": true, "configuration": true, "parallel": true, "sequence": true,
	"inlinescript": true, "hidden": true, "static": true,
}

func isPSSingleQuote(c rune) bool {
	return c == '\'' || c == '\u2018' || c == '\u2019' || c == '\u201a' || c == '\u201b'
}

func isPSDoubleQuote(c rune) bool { return c == '"' || c == '\u201c' || c == '\u201d' || c == '\u201e' }

// isPSDash is a character PowerShell reads as "-" at the start of a parameter or operator.
func isPSDash(c rune) bool { return c == '-' || c == '\u2013' || c == '\u2014' || c == '\u2015' }

func isPSNewline(c rune) bool { return c == '\n' || c == '\r' }

func isPSSpace(c rune) bool {
	return c == ' ' || c == '\t' || c == '\f' || c == '\v' || c != '\n' && c != '\r' && unicode.Is(unicode.Zs, c)
}

func isPSNameChar(c rune) bool {
	return c == '_' || c == '?' || unicode.IsLetter(c) || unicode.IsDigit(c)
}

func (p *psParser) eof() bool { return p.i >= len(p.r) }

func (p *psParser) peek(k int) rune {
	if p.i+k < len(p.r) && p.i+k >= 0 {
		return p.r[p.i+k]
	}
	return 0
}

func (p *psParser) src(from int) string {
	if from > len(p.r) {
		from = len(p.r)
	}
	to := p.i
	if to > len(p.r) {
		to = len(p.r)
	}
	return string(p.r[from:to])
}

// skipSpace skips blanks, line continuations and comments, never a newline.
func (p *psParser) skipSpace() {
	for !p.eof() {
		c := p.peek(0)
		switch {
		case isPSSpace(c):
			p.i++
		case c == '`' && isPSNewline(p.peek(1)):
			p.i += 2
			if p.peek(-1) == '\r' && p.peek(0) == '\n' {
				p.i++
			}
		case c == '<' && p.peek(1) == '#':
			p.i += 2
			for !p.eof() && !(p.peek(0) == '#' && p.peek(1) == '>') {
				p.i++
			}
			p.i += 2
		case c == '#':
			for !p.eof() && !isPSNewline(p.peek(0)) {
				p.i++
			}
		default:
			return
		}
	}
}

// skipSpaceNL also skips newlines (after "|" and "=", where PowerShell continues the statement).
func (p *psParser) skipSpaceNL() {
	for {
		p.skipSpace()
		if p.eof() || !isPSNewline(p.peek(0)) {
			return
		}
		p.i++
	}
}

// script reads statements up to closer (consumed) or the end of the text.
func (p *psParser) script(closer rune) *psScript {
	sc := &psScript{}
	chained := false // the statement follows "&&" or "||"
	if p.depth >= maxASTDepth {
		return &psScript{stmts: []*psStmt{{kind: psOther, residual: p.deep(p.i, closer)}}}
	}
	p.depth++
	defer func() { p.depth-- }()
	for {
		p.skipSpace()
		if p.eof() {
			return sc
		}
		c := p.peek(0)
		switch {
		case closer != 0 && c == closer:
			p.i++
			return sc
		case isPSNewline(c) || c == ';':
			p.i++
			chained = false
			continue
		case c == '&' && p.peek(1) == '&', c == '|' && p.peek(1) == '|':
			p.i += 2
			chained = true
			continue
		case c == ')' || c == '}' || c == '|' || c == ',':
			p.i++ // stray: nothing starts here
			continue
		}
		before := p.i
		st := p.statement(closer, chained)
		chained = false
		if st != nil {
			sc.stmts = append(sc.stmts, st)
		}
		if p.i == before {
			p.i++
		}
	}
}

// skipBalanced moves past closer, skipping nested brackets and quotes, without reading anything.
func (p *psParser) skipBalanced(closer rune) {
	var stack []rune
	if closer != 0 {
		stack = append(stack, closer)
	}
	for !p.eof() {
		c := p.peek(0)
		p.i++
		switch {
		case isPSSingleQuote(c):
			for !p.eof() && !isPSSingleQuote(p.peek(0)) {
				p.i++
			}
			p.i++
		case isPSDoubleQuote(c):
			for !p.eof() && !isPSDoubleQuote(p.peek(0)) {
				if p.peek(0) == '`' {
					p.i++
				}
				p.i++
			}
			p.i++
		case c == '`':
			p.i++
		case c == '(':
			stack = append(stack, ')')
		case c == '{':
			stack = append(stack, '}')
		case c == '[':
			stack = append(stack, ']')
		case len(stack) > 0 && c == stack[len(stack)-1]:
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return
			}
		}
	}
}

// atStmtEnd reports a statement terminator at the current position.
func (p *psParser) atStmtEnd(closer rune) bool {
	if p.eof() {
		return true
	}
	c := p.peek(0)
	return isPSNewline(c) || c == ';' || closer != 0 && c == closer ||
		c == '&' && p.peek(1) == '&' || c == '|' && p.peek(1) == '|'
}

// bareKeyword returns the bare word at the current position when it is a keyword.
func (p *psParser) bareKeyword() (string, bool) {
	j := p.i
	for j < len(p.r) && (unicode.IsLetter(p.r[j]) || p.r[j] == '_') {
		j++
	}
	if j == p.i {
		return "", false
	}
	// A keyword is a word of its own: anything else after it ("break$x", "if'a'") makes it part of a command name.
	if j < len(p.r) && !isPSSpace(p.r[j]) && !isPSNewline(p.r[j]) && !strings.ContainsRune(";(){}|&,", p.r[j]) &&
		!(p.r[j] == '`' && j+1 < len(p.r) && isPSNewline(p.r[j+1])) && !(p.r[j] == '<' && j+1 < len(p.r) && p.r[j+1] == '#') {
		return "", false
	}
	w := strings.ToLower(string(p.r[p.i:j]))
	if psKeywords[w] || w == "return" || w == "throw" {
		return w, true
	}
	return "", false
}

// breakLabel reads break or continue and its label, one token: a name, or a variable, string, number or
// parenthesis, which PowerShell works out (running what it holds). What follows on the line is a statement of its
// own, read as one.
func (p *psParser) breakLabel(n int) *psStmt {
	p.i += n
	p.skipSpace()
	st := &psStmt{kind: psOther}
	switch c := p.peek(0); {
	case p.atStmtEnd(0) || c == ')' || c == '}':
	case isPSNameChar(c) && c != '$':
		for !p.eof() && isPSNameChar(p.peek(0)) {
			p.i++
		}
	case c == '$' || c == '(' || c == '@' || isPSSingleQuote(c) || isPSDoubleQuote(c):
		w := p.word()
		st.nested = w.nested
		st.residual.strs = []string{literalParts(w.parts)}
	}
	return st
}

// psLoops are the statements a label (":outer") may name.
var psLoops = map[string]bool{"foreach": true, "for": true, "while": true, "do": true, "switch": true}

// psValueKeywords are followed by a pipeline, the value they return, throw or exit with.
var psValueKeywords = map[string]bool{"return": true, "throw": true, "exit": true}

// statement reads one statement. After "&&" or "||" only a pipeline may follow, so a keyword there is the name of
// a command (PowerShell's own reading). A label before a loop or switch is passed over. An assignment to anything
// other than a variable ("$x.y = ...", "$a, $b = ...") is the expression it starts with, then its right side.
func (p *psParser) statement(closer rune, chained bool) *psStmt {
	if chained {
		return p.pipeline(closer)
	}
	if p.peek(0) == ':' && isPSNameChar(p.peek(1)) {
		save := p.i
		p.i++
		for !p.eof() && isPSNameChar(p.peek(0)) {
			p.i++
		}
		p.skipSpaceNL()
		if kw, ok := p.bareKeyword(); ok && psLoops[kw] {
			return p.keywordStatement(kw, closer)
		}
		p.i = save
	}
	if kw, ok := p.bareKeyword(); ok {
		if kw == "break" || kw == "continue" {
			return p.breakLabel(len(kw))
		}
		if psValueKeywords[kw] {
			p.i += len(kw)
			p.skipSpace()
			if p.atStmtEnd(closer) {
				return nil
			}
			return p.pipeline(closer)
		}
		return p.keywordStatement(kw, closer)
	}
	if st := p.assignment(closer); st != nil {
		return st
	}
	st := p.pipeline(closer)
	if n := p.assignOp(); n > 0 && len(st.elems) == 1 && !st.elems[0].command {
		lhs := st.elems[0]
		a := &psStmt{kind: psAssign, compound: true, also: psSrcVars(p.src(lhs.pos)), residual: lhs.residual, nested: lhs.nested}
		p.i += n
		return p.assignValue(a, lhs.pos, closer)
	}
	return st
}

// assignOp is the length of the assignment operator at the current position ("=", "+=", "??=" and the like), 0
// when there is none.
func (p *psParser) assignOp() int {
	switch c := p.peek(0); {
	case c == '=':
		return 1
	case (strings.ContainsRune("+*/%", c) || isPSDash(c)) && p.peek(1) == '=':
		return 2
	case c == '?' && p.peek(1) == '?' && p.peek(2) == '=':
		return 3
	}
	return 0
}

// psSrcVars are the variables named in text, lower case: what the left side of an assignment to something other
// than a variable may change.
func psSrcVars(src string) []string {
	var out []string
	r := []rune(src)
	for i := 0; i < len(r); i++ {
		if r[i] != '$' {
			continue
		}
		j := i + 1
		for j < len(r) && (isPSNameChar(r[j]) || r[j] == ':') {
			j++
		}
		if j > i+1 {
			out = append(out, psVarName(string(r[i+1:j])))
		}
		i = j - 1
	}
	return out
}

// psBlockKeywords are the keywords whose statement ends with a block ("if (...) {...}"); the others run to the end
// of the statement (break, exit, using), or end at a parenthesis (param).
var psBlockKeywords = map[string]bool{
	"if": true, "elseif": true, "else": true, "switch": true, "foreach": true, "for": true, "while": true,
	"do": true, "until": true, "try": true, "catch": true, "finally": true, "trap": true, "function": true,
	"filter": true, "workflow": true, "begin": true, "process": true, "end": true, "dynamicparam": true,
	"clean": true, "data": true, "class": true, "enum": true, "configuration": true, "parallel": true,
	"sequence": true, "inlinescript": true,
}

// psContinuations are the keywords that continue a statement after its block: "if {} else {}", "try {} catch {}",
// "do {} while (...)".
var psContinuations = map[string]map[string]bool{
	"if": {"elseif": true, "else": true}, "elseif": {"elseif": true, "else": true},
	"try": {"catch": true, "finally": true}, "catch": {"catch": true, "finally": true},
	"do": {"while": true, "until": true},
}

// keywordStatement reads a statement that starts with a keyword, as far as its grammar goes: its parentheses and
// blocks are nested scripts, read and judged; its other words (a function's name, switch options, catch types) are
// residual text. It ends after its last block (or a continuation's), after "param(...)" and after the condition of
// "do {} while (...)", so a command after it on the same line is a statement of its own. A keyword without a block
// (break, exit, using, return values) runs to the end of the statement.
func (p *psParser) keywordStatement(kw string, closer rune) *psStmt {
	start := p.i
	p.i += len(kw)
	st := &psStmt{kind: psOther}
	var bare strings.Builder
	defer func() {
		st.residual.bare = bare.String()
		p.skipped(start)
	}()
	if !psBlockKeywords[kw] && kw != "param" {
		res, nested := p.residual(closer, false, false)
		st.residual, st.nested = res, nested
		bare.WriteString(res.bare)
		return st
	}
	afterCondition := false // "do {} while (...)": the statement ends after the parenthesis
	for !p.eof() {
		p.skipSpace()
		if p.atStmtEnd(closer) {
			// A block may start on the next line ("if ($x)" NEWLINE "{"); anything else ends the statement.
			save := p.i
			p.skipSpaceNL()
			if p.peek(0) != '{' || kw == "param" || afterCondition {
				p.i = save
				return st
			}
		}
		switch c := p.peek(0); {
		case c == '(':
			p.i++
			if kw == "foreach" {
				p.foreachVariable()
			}
			st.nested = append(st.nested, p.script(')'))
			if kw == "param" || afterCondition {
				return st
			}
		case c == '{':
			p.i++
			st.nested = append(st.nested, p.script('}'))
			save := p.i
			p.skipSpaceNL()
			next, isKw := p.bareKeyword()
			if !isKw || !psContinuations[kw][next] {
				p.i = save
				return st
			}
			p.i += len(next)
			afterCondition = kw == "do"
			kw = next
		case c == ')' || c == '}':
			return st
		case c == ',' || c == ':' || c == '=':
			bare.WriteRune(c)
			p.i++
		default:
			w := p.argWord()
			if w == nil || w.src == "" {
				p.i++
				continue
			}
			st.nested = append(st.nested, w.nested...)
			bare.WriteString(" " + literalParts(w.parts) + " ")
		}
	}
	return st
}

// foreachVariable passes over "$v in" at the start of a foreach's parenthesis, so that what follows is read as the
// pipeline it is.
func (p *psParser) foreachVariable() {
	save := p.i
	p.skipSpaceNL()
	if p.peek(0) == '$' {
		p.variable(false)
		p.skipSpaceNL()
		if (p.peek(0) == 'i' || p.peek(0) == 'I') && (p.peek(1) == 'n' || p.peek(1) == 'N') && !isPSNameChar(p.peek(2)) {
			p.i += 2
			return
		}
	}
	p.i = save
}

// hashBody reads a hashtable's entries after "@{" up to "}" (consumed): each key, "=", and the value, a statement
// read and judged as any other. The keys, and the strings that are whole values, are also kept as text for the name
// scan (a splatted hashtable binds them to parameters).
func (p *psParser) hashBody() (psText, []*psScript) {
	start := p.i
	if p.depth >= maxASTDepth {
		return p.deep(start, '}'), nil
	}
	p.depth++
	defer func() { p.depth-- }()
	var t psText
	var b strings.Builder
	var nested []*psScript
	for !p.eof() {
		p.skipSpaceNL()
		if p.eof() {
			break
		}
		c := p.peek(0)
		switch {
		case c == '}':
			p.i++
			t.bare = b.String()
			return t, nested
		case c == ';':
			p.i++
			continue
		case isPSSingleQuote(c):
			t.strs = append(t.strs, p.singleQuoted())
		case isPSDoubleQuote(c):
			w := p.doubleQuoted()
			nested = append(nested, w.nested...)
			t.strs = append(t.strs, literalParts(w.parts))
		case c == '(':
			p.i++
			nested = append(nested, p.script(')'))
		case c == '$':
			_, inner := p.variable(false)
			nested = append(nested, inner...)
		case c != '=':
			k := p.i
			for !p.eof() && !isPSSpace(p.peek(0)) && !isPSNewline(p.peek(0)) && !strings.ContainsRune("=;}", p.peek(0)) {
				p.i++
			}
			if p.i == k {
				p.i++
			}
			b.WriteString(" " + string(p.r[k:p.i]) + " ")
		}
		p.skipSpace()
		if p.peek(0) != '=' {
			continue
		}
		p.i++
		p.skipSpaceNL()
		if st := p.statement('}', false); st != nil {
			if st.kind == psPipeline && len(st.elems) == 1 && st.elems[0].value != nil {
				t.strs = append(t.strs, literalParts(st.elems[0].value.parts))
			}
			nested = append(nested, &psScript{stmts: []*psStmt{st}})
		}
	}
	t.bare = b.String()
	return t, nested
}

// assignTarget reads, without reading any nested script, the variable an assignment sets ("$name", "$scope:name",
// "${name}") and its operator. ok is false, with nothing consumed, when the statement is not an assignment to a
// variable.
func (p *psParser) assignTarget() (name string, compound, ok bool) {
	if p.peek(0) != '$' {
		return "", false, false
	}
	j := p.i + 1
	switch {
	case j < len(p.r) && p.r[j] == '{':
		k := j + 1
		for k < len(p.r) && p.r[k] != '}' {
			if p.r[k] == '`' {
				k++
			}
			k++
		}
		if k >= len(p.r) {
			return "", false, false
		}
		name = string(p.r[j+1 : k])
		j = k + 1
	default:
		k := j
		for k < len(p.r) && isPSNameChar(p.r[k]) {
			k++
		}
		if k+1 < len(p.r) && p.r[k] == ':' && isPSNameChar(p.r[k+1]) {
			k++
			for k < len(p.r) && isPSNameChar(p.r[k]) {
				k++
			}
		}
		if k == j {
			return "", false, false
		}
		name = string(p.r[j:k])
		j = k
	}
	for j < len(p.r) && isPSSpace(p.r[j]) {
		j++
	}
	at := func(k int) rune {
		if k < len(p.r) {
			return p.r[k]
		}
		return 0
	}
	switch {
	case at(j) == '=' && at(j+1) != '=':
		j++
	case strings.ContainsRune("+-*/%", at(j)) && at(j+1) == '=':
		j += 2
		compound = true
	case at(j) == '?' && at(j+1) == '?' && at(j+2) == '=':
		j += 3
		compound = true
	default:
		return "", false, false
	}
	p.i = j
	return psVarName(name), compound, true
}

// assignment reads "$name = value" (and "$env:NAME = value"); nil, with nothing read, when the statement is not one.
func (p *psParser) assignment(closer rune) *psStmt {
	start := p.i
	name, compound, ok := p.assignTarget()
	if !ok {
		return nil
	}
	return p.assignValue(&psStmt{kind: psAssign, variable: name, compound: compound}, start, closer)
}

// assignValue reads the right side of an assignment, a statement: a value, a pipeline, a keyword statement, or
// another assignment ("$x = $y = value"), whose variables get the same value.
func (p *psParser) assignValue(st *psStmt, start int, closer rune) *psStmt {
	p.skipSpaceNL()
	if p.atStmtEnd(closer) {
		return st
	}
	if unicode.IsDigit(p.peek(0)) {
		save := p.i
		if n, isNum := p.number(); isNum {
			p.skipSpace()
			if p.atStmtEnd(closer) {
				st.value = &psWord{parts: []psPart{{lit: n}}, src: n}
				return st
			}
		}
		p.i = save // a number token, read again as the start of an expression
	}
	sub := p.statement(closer, false)
	switch {
	case sub == nil:
	case sub.kind == psAssign:
		return st.chain(sub)
	case len(sub.elems) == 1 && sub.elems[0].value != nil:
		st.value = sub.elems[0].value
		return st
	}
	if sub != nil {
		st.elems = sub.elems
		st.residual.bare += sub.residual.bare
		st.residual.strs = append(st.residual.strs, sub.residual.strs...)
		st.nested = append(st.nested, sub.nested...)
	}
	if len(st.elems) == 0 {
		p.skipped(start)
	}
	return st
}

// chain makes st an assignment of what inner assigns: inner's variables get the same value.
func (st *psStmt) chain(inner *psStmt) *psStmt {
	if inner.variable != "" {
		st.also = append(st.also, inner.variable)
	}
	st.also = append(st.also, inner.also...)
	st.compound = st.compound || inner.compound
	st.elems, st.value = inner.elems, inner.value
	st.residual.bare += inner.residual.bare
	st.residual.strs = append(st.residual.strs, inner.residual.strs...)
	st.nested = append(st.nested, inner.nested...)
	return st
}

// number reads a numeric literal at the current position; false (nothing consumed) when the token is not one.
func (p *psParser) number() (string, bool) {
	j := p.i
	for j < len(p.r) && !isPSSpace(p.r[j]) && !isPSNewline(p.r[j]) && !strings.ContainsRune(";|&(){}[],", p.r[j]) {
		j++
	}
	tok := strings.ToLower(string(p.r[p.i:j]))
	t := tok
	for _, suf := range []string{"kb", "mb", "gb", "tb", "pb"} {
		t = strings.TrimSuffix(t, suf)
	}
	t = strings.TrimRight(t, "lduny")
	if t == "" {
		return "", false
	}
	if _, err := strconv.ParseFloat(t, 64); err != nil {
		if _, err := strconv.ParseInt(t, 0, 64); err != nil {
			return "", false
		}
	}
	p.i = j
	return tok, true
}

// expressionStart reports whether the first pipeline element starting here is an expression, not a command.
func (p *psParser) expressionStart() bool {
	c := p.peek(0)
	switch {
	case c == '$' || c == '(' || c == '[' || c == '@' || c == '{' || c == '!' || c == '+' || c == ',':
		return true
	case isPSSingleQuote(c) || isPSDoubleQuote(c):
		return true
	case isPSDash(c):
		return true
	case unicode.IsDigit(c):
		save := p.i
		_, isNum := p.number()
		p.i = save
		return isNum
	}
	return false
}

func (p *psParser) pipeline(closer rune) *psStmt {
	st := &psStmt{kind: psPipeline}
	for first := true; ; first = false {
		p.skipSpace()
		if p.atStmtEnd(closer) {
			break
		}
		if c := p.peek(0); c == ')' || c == '}' {
			break
		}
		var e *psElem
		if first && p.expressionStart() {
			e = p.expression(closer)
		} else {
			e = p.command(closer)
		}
		st.elems = append(st.elems, e)
		p.skipSpace()
		if p.peek(0) == '|' && p.peek(1) != '|' {
			p.i++
			p.skipSpaceNL()
			continue
		}
		if p.peek(0) == '&' && p.peek(1) != '&' {
			p.i++ // runs it as a background job
			break
		}
		// A line that starts with "|" continues the pipeline (PowerShell 7.4 and later).
		if isPSNewline(p.peek(0)) {
			save := p.i
			p.skipSpaceNL()
			if p.peek(0) == '|' && p.peek(1) != '|' {
				p.i++
				p.skipSpaceNL()
				continue
			}
			p.i = save
		}
		break
	}
	return st
}

// atElemEnd reports the end of a pipeline element.
func (p *psParser) atElemEnd(closer rune) bool {
	c := p.peek(0)
	return p.atStmtEnd(closer) || c == '|' && p.peek(1) != '|' || c == ')' || c == '}' || c == '&' && p.peek(1) != '&'
}

// expression reads a pipeline element that is an expression. One quoted string, here-string or variable and nothing
// more is a value the front-end knows, outside "(...)", "$(...)" and "@(...)" (there it is passed on to what
// encloses it: a method's arguments, an operator). Anything more is residual text; what was read stays part of it.
func (p *psParser) expression(closer rune) *psElem {
	pos := p.i
	e := &psElem{pos: pos}
	var w *psWord
	switch c := p.peek(0); {
	case isPSSingleQuote(c) || isPSDoubleQuote(c) || c == '@' && (isPSSingleQuote(p.peek(1)) || isPSDoubleQuote(p.peek(1))) && p.hereStringStart():
		w = p.word()
	case c == '$' && p.peek(1) != '(':
		part, inner := p.variable(false)
		if part.varName != "" || part.unknown {
			w = &psWord{parts: []psPart{part}, nested: inner, src: p.src(pos)}
		} else {
			w = &psWord{parts: []psPart{part}, src: p.src(pos)}
		}
	}
	if w != nil {
		p.skipSpace()
		if closer != ')' && p.atElemEnd(closer) && (w.parts[0].varName != "" || w.parts[0].unknown || len(w.parts) > 1 || p.src(pos) != "$") {
			e.value, e.nested = w, w.nested
			return e
		}
		e.nested = w.nested
		if w.parts[0].varName == "" && !w.parts[0].unknown || len(w.parts) > 1 {
			e.residual.strs = append(e.residual.strs, literalParts(w.parts))
		}
	}
	res, nested := p.residual(closer, true, false)
	e.residual.bare += res.bare
	e.residual.strs = append(e.residual.strs, res.strs...)
	e.nested = append(e.nested, nested...)
	p.skipped(pos)
	return e
}

// residual reads text the front-end does not parse, up to the end of the statement (or of the pipeline element
// when pipe is set; or up to closer alone in a hashtable), with every nested script cut out and read on its own.
func (p *psParser) residual(closer rune, pipe, hash bool) (psText, []*psScript) {
	var t psText
	var b strings.Builder
	var nested []*psScript
	start := p.i
	defer func() { p.skipped(start) }()
	if hash {
		// A hashtable or type inside another one counts as a level of nesting, as a nested script does.
		if p.depth >= maxASTDepth {
			return p.deep(start, closer), nil
		}
		p.depth++
		defer func() { p.depth-- }()
	}
	afterType := false // the last thing read was a type literal
	for !p.eof() {
		c := p.peek(0)
		afterType = afterType && c == '['
		if hash {
			if c == closer {
				p.i++
				break
			}
		} else {
			// In a pipeline element an expression also ends at "|", at "&" (it runs as a background job) and at
			// an assignment's operator.
			if p.atStmtEnd(closer) || pipe && (c == '|' || c == '&' || p.assignOp() > 0) || c == ')' || c == '}' {
				break
			}
		}
		switch {
		case c == '#' || c == '<' && p.peek(1) == '#' || c == '`' && isPSNewline(p.peek(1)):
			p.skipSpace()
			b.WriteByte(' ')
		case c == '`':
			p.i++
			if !p.eof() {
				b.WriteString(p.escape())
			}
		case c == '@' && (isPSSingleQuote(p.peek(1)) || isPSDoubleQuote(p.peek(1))) && p.hereStringStart():
			w := p.hereString()
			nested = append(nested, w.nested...)
			t.strs = append(t.strs, literalParts(w.parts))
			b.WriteByte(' ')
		case isPSSingleQuote(c):
			t.strs = append(t.strs, p.singleQuoted())
			b.WriteByte(' ')
		case isPSDoubleQuote(c):
			w := p.doubleQuoted()
			nested = append(nested, w.nested...)
			t.strs = append(t.strs, literalParts(w.parts))
			b.WriteByte(' ')
		case c == '$' && p.peek(1) == '(', c == '@' && p.peek(1) == '(':
			p.i += 2
			nested = append(nested, p.script(')'))
			b.WriteByte(' ')
		case c == '@' && p.peek(1) == '{':
			p.i += 2
			res, inner := p.hashBody()
			nested = append(nested, inner...)
			b.WriteString(" " + res.bare + " ")
			t.strs = append(t.strs, res.strs...)
		case c == '(':
			p.i++
			nested = append(nested, p.script(')'))
			b.WriteByte(' ')
		case c == '{':
			p.i++
			nested = append(nested, p.script('}'))
			b.WriteByte(' ')
		case c == '[' && !hash:
			// Right after a value ("$a[0]", "(...)[1]", "$a[0][1]") it is an index, an expression that may run
			// commands; else it is a type ("[int]", "[format]", "[Parameter()][string]"), whose name is never a
			// command.
			prev := p.peek(-1)
			p.i++
			if isPSNameChar(prev) || prev == ')' || prev == ']' && !afterType || prev == '}' || isPSSingleQuote(prev) || isPSDoubleQuote(prev) {
				nested = append(nested, p.script(']'))
				b.WriteByte(' ')
				afterType = false
				continue
			}
			res, inner := p.residual(']', false, true)
			nested = append(nested, inner...)
			b.WriteString(" " + res.bare + " ")
			t.strs = append(t.strs, res.strs...)
			afterType = true
			continue
		default:
			b.WriteRune(c)
			p.i++
		}
	}
	t.bare = b.String()
	return t, nested
}

// literalParts joins the literal parts of a word, leaving a space for each part that is not literal.
func literalParts(parts []psPart) string {
	var b strings.Builder
	for _, pt := range parts {
		if pt.varName == "" && !pt.unknown {
			b.WriteString(pt.lit)
		} else {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

// atArgEnd reports the end of a command's words.
func (p *psParser) atArgEnd(closer rune) bool {
	if p.atStmtEnd(closer) {
		return true
	}
	c := p.peek(0)
	return c == '|' || c == '&' || c == ')' || c == '}'
}

func (p *psParser) command(closer rune) *psElem {
	e := &psElem{pos: p.i, command: true}
	if c := p.peek(0); c == '&' && p.peek(1) != '&' || c == '.' && (isPSSpace(p.peek(1)) || p.peek(1) == '{' || isPSSingleQuote(p.peek(1)) || isPSDoubleQuote(p.peek(1)) || p.peek(1) == '$' || p.peek(1) == '(') {
		p.i++ // the call operator, or dot-sourcing
		p.skipSpace()
	}
	e.name = p.word()
	for {
		p.skipSpace()
		if p.atArgEnd(closer) {
			break
		}
		before := p.i
		if r, ok := p.redirection(); ok {
			e.redirs = append(e.redirs, r)
			continue
		}
		c := p.peek(0)
		switch {
		case c == ',':
			p.i++
			p.skipSpaceNL()
			if p.atArgEnd(closer) {
				continue
			}
			if w := p.argWord(); w != nil {
				w.comma = true
				e.args = append(e.args, w)
			}
		case c == '-' && p.peek(1) == '-' && p.peek(2) == '%' && (p.i+3 >= len(p.r) || isPSSpace(p.peek(3)) || isPSNewline(p.peek(3))):
			p.i += 3
			e.args = append(e.args, p.stopParsing()...)
		default:
			if w := p.argWord(); w != nil {
				e.args = append(e.args, w)
			}
		}
		if p.i == before {
			p.i++
		}
	}
	return e
}

// stopParsing reads the text after "--%" up to the end of the line, a "|", "&&" or "||", which PowerShell passes on
// as it is.
func (p *psParser) stopParsing() []*psWord {
	start := p.i
	for !p.eof() && !isPSNewline(p.peek(0)) && p.peek(0) != '|' && !(p.peek(0) == '&' && p.peek(1) == '&') {
		p.i++
	}
	var out []*psWord
	for _, a := range windowsArgv(string(p.r[start:p.i])) {
		w := &psWord{parts: []psPart{{lit: a}}, src: a}
		if strings.Contains(a, "%") {
			w.parts = []psPart{{unknown: true, src: a}}
		}
		out = append(out, w)
	}
	return out
}

// redirection reads a redirection operator and its target at the current position.
func (p *psParser) redirection() (psRedir, bool) {
	start := p.i
	j := p.i
	if j < len(p.r) && (p.r[j] == '*' || p.r[j] >= '1' && p.r[j] <= '6') && j+1 < len(p.r) && p.r[j+1] == '>' {
		j++
	}
	if j >= len(p.r) || p.r[j] != '>' && p.r[j] != '<' {
		return psRedir{}, false
	}
	if p.r[j] == '<' && j != start {
		return psRedir{}, false
	}
	op := p.r[j]
	j++
	if op == '>' && j < len(p.r) && p.r[j] == '>' {
		j++
	}
	if op == '>' && j < len(p.r) && p.r[j] == '&' && j+1 < len(p.r) && (p.r[j+1] == '1' || p.r[j+1] == '2') {
		p.i = j + 2
		return psRedir{op: string(p.r[start:p.i])}, true
	}
	p.i = j
	r := psRedir{op: string(p.r[start:j])}
	p.skipSpace()
	if !p.atArgEnd(0) {
		r.target = p.word()
	}
	return r, true
}

// argWord reads one argument: a parameter token, or a word.
func (p *psParser) argWord() *psWord {
	if isPSDash(p.peek(0)) && (unicode.IsLetter(p.peek(1)) || p.peek(1) == '_' || p.peek(1) == '?') {
		start := p.i
		j := p.i + 1
		for j < len(p.r) {
			c := p.r[j]
			if isPSSpace(c) || isPSNewline(c) || strings.ContainsRune(";|&(){},:<>'\"`$", c) || isPSSingleQuote(c) || isPSDoubleQuote(c) {
				break
			}
			j++
		}
		if j >= len(p.r) || !(isPSSingleQuote(p.r[j]) || isPSDoubleQuote(p.r[j]) || p.r[j] == '`' || p.r[j] == '$') {
			w := &psWord{param: "-" + string(p.r[start+1:j])}
			p.i = j
			if p.peek(0) == ':' {
				p.i++
				if isPSSpace(p.peek(0)) {
					p.skipSpace()
				}
				if !p.atArgEnd(0) {
					w.value = p.word()
				}
			}
			w.src = p.src(start)
			return w
		}
	}
	return p.word()
}

// word reads one word. A word that starts with a quote ends at its closing quote; a bare word goes on through
// quotes, variables and escapes up to a blank or an operator.
func (p *psParser) word() *psWord {
	start := p.i
	w := &psWord{}
	defer func() { w.src = p.src(start) }()
	if p.eof() {
		return w
	}
	c := p.peek(0)
	switch {
	case c == '@' && (isPSSingleQuote(p.peek(1)) || isPSDoubleQuote(p.peek(1))) && p.hereStringStart():
		hw := p.hereString()
		w.parts, w.nested = hw.parts, hw.nested
		return w
	case isPSSingleQuote(c):
		w.parts = []psPart{{lit: p.singleQuoted()}}
		return w
	case isPSDoubleQuote(c):
		dw := p.doubleQuoted()
		w.parts, w.nested = dw.parts, dw.nested
		return w
	case c == '(' || c == '{' || c == '@' && (p.peek(1) == '(' || p.peek(1) == '{'):
		closer := ')'
		if c == '{' || c == '@' && p.peek(1) == '{' {
			closer = '}'
		}
		if c == '@' {
			p.i++
		}
		p.i++
		if c == '@' && closer == '}' {
			res, inner := p.hashBody()
			w.nested = inner
			if !res.empty() {
				w.nested = append(w.nested, &psScript{stmts: []*psStmt{{kind: psOther, residual: res}}})
			}
		} else {
			w.nested = append(w.nested, p.script(closer))
		}
		w.parts = []psPart{{unknown: true, src: p.src(start)}}
		return w
	case c == '@' && isPSNameChar(p.peek(1)):
		p.i++
		for !p.eof() && isPSNameChar(p.peek(0)) {
			p.i++
		}
		w.parts = []psPart{{unknown: true, src: p.src(start)}}
		return w
	}
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			w.parts = append(w.parts, psPart{lit: lit.String()})
			lit.Reset()
		}
	}
	for !p.eof() {
		c := p.peek(0)
		if isPSSpace(c) || isPSNewline(c) || strings.ContainsRune(";|&(){},<>", c) {
			break
		}
		switch {
		case c == '`':
			if isPSNewline(p.peek(1)) || p.i+1 >= len(p.r) {
				flush()
				return w
			}
			p.i++
			lit.WriteString(p.escape())
		case isPSSingleQuote(c):
			lit.WriteString(p.singleQuoted())
		case isPSDoubleQuote(c):
			flush()
			dw := p.doubleQuoted()
			w.parts = append(w.parts, dw.parts...)
			w.nested = append(w.nested, dw.nested...)
		case c == '$':
			part, inner := p.variable(false)
			if part.varName == "" && !part.unknown {
				lit.WriteString(part.lit)
				continue
			}
			flush()
			w.parts = append(w.parts, part)
			w.nested = append(w.nested, inner...)
		default:
			lit.WriteRune(c)
			p.i++
		}
	}
	flush()
	return w
}

// psScopes are the prefixes of a variable name that only choose its scope.
var psScopes = []string{"global:", "script:", "local:", "private:", "using:", "variable:"}

// variable reads a variable reference at "$": $name, ${name}, $env:NAME, $_ and the like, $(...). Outside a string
// a member access or index after it ($x.Name, $x[0]) makes the value unknown; inside a string it is literal text.
// A "$" that starts nothing is literal.
func (p *psParser) variable(inString bool) (psPart, []*psScript) {
	start := p.i
	p.i++ // $
	switch c := p.peek(0); {
	case c == '(':
		p.i++
		inner := p.script(')')
		return psPart{unknown: true, src: p.src(start)}, []*psScript{inner}
	case c == '{':
		j := p.i + 1
		for j < len(p.r) && p.r[j] != '}' {
			if p.r[j] == '`' {
				j++
			}
			j++
		}
		name := string(p.r[min(p.i+1, len(p.r)):min(j, len(p.r))])
		p.i = min(j+1, len(p.r))
		return psPart{varName: psVarName(name), src: p.src(start)}, nil
	case c == '_' && !isPSNameChar(p.peek(1)) && p.peek(1) != ':', c == '$', c == '?', c == '^':
		p.i++
		part := psPart{varName: string(c), src: p.src(start)}
		return p.member(part, inString, start)
	case isPSNameChar(c):
		j := p.i
		for j < len(p.r) && isPSNameChar(p.r[j]) {
			j++
		}
		if j+1 < len(p.r) && p.r[j] == ':' && isPSNameChar(p.r[j+1]) {
			j++
			for j < len(p.r) && isPSNameChar(p.r[j]) {
				j++
			}
		}
		name := string(p.r[p.i:j])
		p.i = j
		return p.member(psPart{varName: psVarName(name), src: p.src(start)}, inString, start)
	}
	return psPart{lit: "$"}, nil
}

// member reads a member access or index after a variable outside a string; either makes its value unknown.
func (p *psParser) member(part psPart, inString bool, start int) (psPart, []*psScript) {
	if inString {
		return part, nil
	}
	var nested []*psScript
	for {
		switch {
		case p.peek(0) == '.' && (isPSNameChar(p.peek(1)) || p.peek(1) == '$'):
			p.i++
			for !p.eof() && (isPSNameChar(p.peek(0)) || p.peek(0) == '$') {
				p.i++
			}
			if p.peek(0) == '(' {
				p.i++
				nested = append(nested, p.script(')'))
			}
		case p.peek(0) == ':' && p.peek(1) == ':' && isPSNameChar(p.peek(2)):
			p.i += 2
		case p.peek(0) == '[':
			p.i++
			nested = append(nested, p.script(']'))
		default:
			if p.src(start) != part.src {
				return psPart{unknown: true, src: p.src(start)}, nested
			}
			return part, nil
		}
	}
}

// psVarName is the lower-case name of a variable with any scope prefix removed.
func psVarName(name string) string {
	l := strings.ToLower(name)
	for _, s := range psScopes {
		l = strings.TrimPrefix(l, s)
	}
	return l
}

// escape reads the character after a backtick and returns what it stands for. PowerShell 7 reads "`u{hex}" as
// that character and "`e" as escape; Windows PowerShell 5.1 reads both as the plain letter.
func (p *psParser) escape() string {
	c := p.peek(0)
	p.i++
	if p.v5 && (c == 'e' || c == 'u') {
		return string(c)
	}
	if c == 'u' && p.peek(0) == '{' {
		j := p.i + 1
		for j < len(p.r) && j-p.i <= 6 && strings.ContainsRune("0123456789abcdefABCDEF", p.r[j]) {
			j++
		}
		if j > p.i+1 && j < len(p.r) && p.r[j] == '}' {
			if v, err := strconv.ParseUint(string(p.r[p.i+1:j]), 16, 32); err == nil && v <= 0x10FFFF {
				p.i = j + 1
				return string(rune(v))
			}
		}
	}
	return psEscape(c)
}

// psEscape is what PowerShell makes of a backtick followed by c.
func psEscape(c rune) string {
	switch c {
	case '0':
		return "\x00"
	case 'a':
		return "\a"
	case 'b':
		return "\b"
	case 'e':
		return "\x1b"
	case 'f':
		return "\f"
	case 'n':
		return "\n"
	case 'r':
		return "\r"
	case 't':
		return "\t"
	case 'v':
		return "\v"
	}
	return string(c)
}

// singleQuoted reads a single-quoted string at its opening quote and returns its value: no escapes, a doubled
// quote is one quote. Any of PowerShell's single-quote characters opens and closes it.
func (p *psParser) singleQuoted() string {
	p.i++
	var b strings.Builder
	for !p.eof() {
		c := p.peek(0)
		if isPSSingleQuote(c) {
			if isPSSingleQuote(p.peek(1)) {
				b.WriteRune(c)
				p.i += 2
				continue
			}
			p.i++
			return b.String()
		}
		b.WriteRune(c)
		p.i++
	}
	return b.String()
}

// doubleQuoted reads a double-quoted (expandable) string at its opening quote.
func (p *psParser) doubleQuoted() *psWord {
	p.i++
	return p.expandable(func() (bool, int) {
		if isPSDoubleQuote(p.peek(0)) {
			if isPSDoubleQuote(p.peek(1)) {
				return false, 0
			}
			return true, 1
		}
		return false, 0
	}, true)
}

// hereStringStart reports "@'" or "@\"" followed by only blanks up to the end of the line.
func (p *psParser) hereStringStart() bool {
	j := p.i + 2
	for j < len(p.r) && isPSSpace(p.r[j]) {
		j++
	}
	return j < len(p.r) && isPSNewline(p.r[j])
}

// hereString reads a here-string at "@": its body runs from the next line to a line that starts with the closing
// quote and "@".
func (p *psParser) hereString() *psWord {
	single := isPSSingleQuote(p.peek(1))
	p.i += 2
	for !p.eof() && !isPSNewline(p.peek(0)) {
		p.i++
	}
	if p.peek(0) == '\r' && p.peek(1) == '\n' {
		p.i++
	}
	p.i++
	body := p.i
	end := func() (bool, int) {
		if p.i == body {
			if q := p.peek(0); (single && isPSSingleQuote(q) || !single && isPSDoubleQuote(q)) && p.peek(1) == '@' {
				return true, 2
			}
		}
		if !isPSNewline(p.peek(0)) {
			return false, 0
		}
		k := 1
		if p.peek(0) == '\r' && p.peek(1) == '\n' {
			k = 2
		}
		q := p.peek(k)
		if (single && isPSSingleQuote(q) || !single && isPSDoubleQuote(q)) && p.peek(k+1) == '@' {
			return true, k + 2
		}
		return false, 0
	}
	if single {
		var b strings.Builder
		for !p.eof() {
			if done, n := end(); done {
				p.i += n
				break
			}
			b.WriteRune(p.peek(0))
			p.i++
		}
		return &psWord{parts: []psPart{{lit: b.String()}}}
	}
	return p.expandable(end, false)
}

// expandable reads the body of an expandable string up to the end end reports (it returns how many characters
// close the string). Inside, a backtick escapes, "$name" and "$(...)" are values, and doubled quotes are one
// quote when dq is set.
func (p *psParser) expandable(end func() (bool, int), dq bool) *psWord {
	w := &psWord{}
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			w.parts = append(w.parts, psPart{lit: lit.String()})
			lit.Reset()
		}
	}
	for !p.eof() {
		if done, n := end(); done {
			p.i += n
			break
		}
		c := p.peek(0)
		switch {
		case dq && isPSDoubleQuote(c) && isPSDoubleQuote(p.peek(1)):
			lit.WriteRune(c)
			p.i += 2
		case c == '`':
			p.i++
			if !p.eof() {
				lit.WriteString(p.escape())
			}
		case c == '$' && (p.peek(1) == '(' || p.peek(1) == '{' || isPSNameChar(p.peek(1)) || p.peek(1) == '$' || p.peek(1) == '^'):
			part, inner := p.variable(true)
			if part.varName == "" && !part.unknown {
				lit.WriteString(part.lit)
				continue
			}
			flush()
			w.parts = append(w.parts, part)
			w.nested = append(w.nested, inner...)
		default:
			lit.WriteRune(c)
			p.i++
		}
	}
	flush()
	if len(w.parts) == 0 {
		w.parts = []psPart{{lit: ""}}
	}
	return w
}

// windowsArgv splits a command line as a Windows program's C runtime does: blanks separate arguments, double
// quotes group them, and backslashes are literal except before a double quote.
func windowsArgv(s string) []string {
	var out []string
	var b strings.Builder
	inQuote, have := false, false
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		c := rs[i]
		switch {
		case c == '\\':
			n := 0
			for i < len(rs) && rs[i] == '\\' {
				n++
				i++
			}
			if i < len(rs) && rs[i] == '"' {
				b.WriteString(strings.Repeat(`\`, n/2))
				if n%2 == 1 {
					b.WriteRune('"')
				} else {
					inQuote = !inQuote
				}
			} else {
				b.WriteString(strings.Repeat(`\`, n))
				i--
			}
			have = true
		case c == '"':
			if inQuote && i+1 < len(rs) && rs[i+1] == '"' {
				b.WriteRune('"')
				i++
			} else {
				inQuote = !inQuote
			}
			have = true
		case (c == ' ' || c == '\t') && !inQuote:
			if have {
				out = append(out, b.String())
				b.Reset()
				have = false
			}
		default:
			b.WriteRune(c)
			have = true
		}
	}
	if have {
		out = append(out, b.String())
	}
	return out
}
