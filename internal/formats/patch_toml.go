package formats

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

type tomlHeaderKey struct {
	Segments []string
	IsArray  bool
}

type tomlSection struct {
	hasHeader     bool
	key           tomlHeaderKey
	leadingTrivia []string
	lines         []string
}

type ownedTOMLEntry struct {
	rawName string
	key     tomlHeaderKey
	body    string
}

// PatchTOML surgically replaces or removes ONLY the specified TOML table sections
// (e.g., "mcp_servers.opskit") without relying on fragile comment markers, preserving
// foreign tables and comments immediately above foreign tables verbatim, dropping stale
// child subtables of replaced parents, and validating both input and output TOML.
func PatchTOML(src []byte, ownedTables map[string]string, removeTables []string) ([]byte, error) {
	norm := strings.ReplaceAll(string(src), "\r\n", "\n")
	if err := validateTOMLText(norm, "parse input TOML"); err != nil {
		return nil, err
	}

	removeKeys := make([]tomlHeaderKey, 0, len(removeTables))
	for _, t := range removeTables {
		k, err := parseTOMLKeySpec(strings.TrimSpace(t), false)
		if err != nil {
			return nil, fmt.Errorf("invalid removeTables key %q: %w", t, err)
		}
		removeKeys = append(removeKeys, k)
	}

	ownedEntries := make([]ownedTOMLEntry, 0, len(ownedTables))
	for name, body := range ownedTables {
		cleanName := strings.TrimSpace(name)
		expectedKey, err := parseTOMLKeySpec(cleanName, false)
		if err != nil {
			return nil, fmt.Errorf("invalid ownedTables key %q: %w", name, err)
		}
		cleanBody := strings.TrimRight(strings.ReplaceAll(body, "\r\n", "\n"), "\n") + "\n"
		if err := validateTOMLText(cleanBody, fmt.Sprintf("invalid owned TOML table %q", cleanName)); err != nil {
			return nil, err
		}
		if err := verifyOwnedSnippetHeader(cleanBody, expectedKey); err != nil {
			return nil, fmt.Errorf("owned TOML table %q: %w", cleanName, err)
		}
		ownedEntries = append(ownedEntries, ownedTOMLEntry{
			rawName: cleanName,
			key:     expectedKey,
			body:    strings.TrimRight(cleanBody, "\n"),
		})
	}
	sort.Slice(ownedEntries, func(i, j int) bool {
		return ownedEntries[i].rawName < ownedEntries[j].rawName
	})

	sections := splitTOMLSections(norm)
	seen := make([]bool, len(ownedEntries))
	var outParts []string

	for _, sec := range sections {
		if !sec.hasHeader {
			if s := formatTOMLSection(sec); s != "" {
				outParts = append(outParts, s)
			}
			continue
		}

		// Exact owned replacement?
		matchedIdx := -1
		for idx, entry := range ownedEntries {
			if keysEqual(sec.key, entry.key) {
				matchedIdx = idx
				break
			}
		}
		if matchedIdx >= 0 {
			seen[matchedIdx] = true
			outParts = append(outParts, formatSectionWithTrivia(sec.leadingTrivia, ownedEntries[matchedIdx].body))
			continue
		}

		// Stale child subtable of an owned parent (unless explicitly re-supplied above)?
		if isChildOfAnyOwned(sec.key, ownedEntries) {
			continue
		}

		// Explicit removal (exact or child subtable)?
		if matchesAnyTarget(sec.key, removeKeys) {
			continue
		}

		outParts = append(outParts, formatTOMLSection(sec))
	}

	// Append newly introduced owned tables in deterministic sorted order.
	for idx, entry := range ownedEntries {
		if !seen[idx] {
			outParts = append(outParts, entry.body)
		}
	}

	result := assembleTOMLOutput(outParts)
	if err := validateTOMLText(result, "validate patched TOML"); err != nil {
		return nil, err
	}
	return []byte(result), nil
}

func formatSectionWithTrivia(trivia []string, body string) string {
	var cleanTrivia []string
	for _, line := range trivia {
		if strings.TrimSpace(line) != "" || len(cleanTrivia) > 0 {
			cleanTrivia = append(cleanTrivia, line)
		}
	}
	for len(cleanTrivia) > 0 && strings.TrimSpace(cleanTrivia[len(cleanTrivia)-1]) == "" {
		cleanTrivia = cleanTrivia[:len(cleanTrivia)-1]
	}
	if len(cleanTrivia) == 0 {
		return body
	}
	if body == "" {
		return strings.Join(cleanTrivia, "\n")
	}
	return strings.Join(cleanTrivia, "\n") + "\n" + body
}

func verifyOwnedSnippetHeader(snippet string, expected tomlHeaderKey) error {
	lines := strings.Split(strings.TrimSuffix(snippet, "\n"), "\n")
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		key, ok := parseTOMLTableHeader(line)
		if !ok {
			return fmt.Errorf("snippet must begin with table header [%s], found preamble line %q", strings.Join(expected.Segments, "."), t)
		}
		if !keysEqual(key, expected) {
			return fmt.Errorf("snippet header %v does not match declared key %v", key.Segments, expected.Segments)
		}
		return nil
	}
	return fmt.Errorf("empty TOML table snippet")
}

func keysEqual(a, b tomlHeaderKey) bool {
	return a.IsArray == b.IsArray && slices.Equal(a.Segments, b.Segments)
}

func keyHasChildPrefix(child, parent tomlHeaderKey) bool {
	if parent.IsArray || len(child.Segments) <= len(parent.Segments) {
		return false
	}
	return slices.Equal(child.Segments[:len(parent.Segments)], parent.Segments)
}

func isChildOfAnyOwned(secKey tomlHeaderKey, owned []ownedTOMLEntry) bool {
	for _, entry := range owned {
		if keyHasChildPrefix(secKey, entry.key) {
			return true
		}
	}
	return false
}

func matchesAnyTarget(secKey tomlHeaderKey, targets []tomlHeaderKey) bool {
	for _, target := range targets {
		if keysEqual(secKey, target) || keyHasChildPrefix(secKey, target) {
			return true
		}
	}
	return false
}

func splitTOMLSections(src string) []tomlSection {
	if src == "" {
		return nil
	}
	rawLines := strings.Split(strings.TrimSuffix(src, "\n"), "\n")
	var sections []tomlSection
	cur := tomlSection{}

	inTripleDouble := false
	inTripleSingle := false
	bracketDepth := 0

	for _, line := range rawLines {
		if !inTripleDouble && !inTripleSingle && bracketDepth == 0 {
			if key, ok := parseTOMLTableHeader(line); ok {
				trivia := detachTrailingTrivia(&cur.lines)
				if cur.hasHeader || len(cur.lines) > 0 {
					sections = append(sections, cur)
				}
				cur = tomlSection{
					hasHeader:     true,
					key:           key,
					leadingTrivia: trivia,
					lines:         []string{line},
				}
				continue
			}
		}
		cur.lines = append(cur.lines, line)
		inTripleDouble, inTripleSingle, bracketDepth = updateTOMLScanState(line, inTripleDouble, inTripleSingle, bracketDepth)
	}
	if cur.hasHeader || len(cur.lines) > 0 {
		sections = append(sections, cur)
	}
	return sections
}

// detachTrailingTrivia splits contiguous trailing blank and comment lines off lines so
// comments immediately preceding a table header stay bound to that header, not the section above it.
func detachTrailingTrivia(lines *[]string) []string {
	s := *lines
	cut := len(s)
	for cut > 0 {
		t := strings.TrimSpace(s[cut-1])
		if t == "" || strings.HasPrefix(t, "#") {
			cut--
			continue
		}
		break
	}
	if cut == len(s) {
		return nil
	}
	trivia := append([]string(nil), s[cut:]...)
	*lines = s[:cut]
	// Only keep trivia if it actually contains a comment (pure blank separators are handled by join).
	hasComment := false
	for _, l := range trivia {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			hasComment = true
			break
		}
	}
	if !hasComment {
		return nil
	}
	return trivia
}

func parseTOMLTableHeader(line string) (tomlHeaderKey, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "[") {
		return tomlHeaderKey{}, false
	}
	isArray := strings.HasPrefix(trimmed, "[[")
	rest := trimmed[1:]
	endNeedle := "]"
	if isArray {
		rest = trimmed[2:]
		endNeedle = "]]"
	}
	endIdx := findClosingBracket(rest, isArray)
	if endIdx < 0 {
		return tomlHeaderKey{}, false
	}
	after := strings.TrimSpace(rest[endIdx+len(endNeedle):])
	if after != "" && !strings.HasPrefix(after, "#") {
		return tomlHeaderKey{}, false
	}
	name := strings.TrimSpace(rest[:endIdx])
	if name == "" {
		return tomlHeaderKey{}, false
	}
	key, err := parseTOMLKeySpec(name, isArray)
	if err != nil {
		return tomlHeaderKey{}, false
	}
	return key, true
}

func findClosingBracket(s string, isArray bool) int {
	inDouble := false
	inSingle := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if c == '"' {
			inDouble = true
			continue
		}
		if c == '\'' {
			inSingle = true
			continue
		}
		if c == ']' {
			if isArray {
				if i+1 < len(s) && s[i+1] == ']' {
					return i
				}
				return -1
			}
			return i
		}
	}
	return -1
}

func parseTOMLKeySpec(raw string, isArray bool) (tomlHeaderKey, error) {
	var segments []string
	i := 0
	for {
		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i >= len(raw) {
			return tomlHeaderKey{}, fmt.Errorf("empty key segment in %q", raw)
		}
		var seg strings.Builder
		switch raw[i] {
		case '"':
			i++
			escaped := false
			closed := false
			for i < len(raw) {
				c := raw[i]
				i++
				if escaped {
					switch c {
					case 'n':
						seg.WriteByte('\n')
					case 't':
						seg.WriteByte('\t')
					case 'r':
						seg.WriteByte('\r')
					case '"', '\\':
						seg.WriteByte(c)
					default:
						seg.WriteByte(c)
					}
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == '"' {
					closed = true
					break
				}
				seg.WriteByte(c)
			}
			if !closed {
				return tomlHeaderKey{}, fmt.Errorf("unclosed double-quoted key in %q", raw)
			}
		case '\'':
			i++
			closed := false
			for i < len(raw) {
				c := raw[i]
				i++
				if c == '\'' {
					closed = true
					break
				}
				seg.WriteByte(c)
			}
			if !closed {
				return tomlHeaderKey{}, fmt.Errorf("unclosed single-quoted key in %q", raw)
			}
		default:
			start := i
			for i < len(raw) && raw[i] != '.' && raw[i] != ' ' && raw[i] != '\t' {
				i++
			}
			if i == start {
				return tomlHeaderKey{}, fmt.Errorf("empty bare key in %q", raw)
			}
			seg.WriteString(raw[start:i])
		}
		segments = append(segments, seg.String())

		for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		if i == len(raw) {
			break
		}
		if raw[i] != '.' {
			return tomlHeaderKey{}, fmt.Errorf("unexpected character %q in TOML key %q", raw[i], raw)
		}
		i++
	}
	return tomlHeaderKey{Segments: segments, IsArray: isArray}, nil
}

func updateTOMLScanState(line string, inDouble, inSingle bool, bracketDepth int) (bool, bool, int) {
	i := 0
	for i < len(line) {
		if inDouble {
			if line[i] == '\\' {
				i += 2
				continue
			}
			if strings.HasPrefix(line[i:], `"""`) {
				inDouble = false
				i += 3
				continue
			}
			i++
			continue
		}
		if inSingle {
			if strings.HasPrefix(line[i:], `'''`) {
				inSingle = false
				i += 3
				continue
			}
			i++
			continue
		}
		if line[i] == '#' {
			break
		}
		if strings.HasPrefix(line[i:], `"""`) {
			inDouble = true
			i += 3
			continue
		}
		if strings.HasPrefix(line[i:], `'''`) {
			inSingle = true
			i += 3
			continue
		}
		if line[i] == '"' {
			i++
			for i < len(line) {
				if line[i] == '\\' {
					i += 2
					continue
				}
				if line[i] == '"' {
					i++
					break
				}
				i++
			}
			continue
		}
		if line[i] == '\'' {
			i++
			for i < len(line) {
				if line[i] == '\'' {
					i++
					break
				}
				i++
			}
			continue
		}
		if line[i] == '[' {
			bracketDepth++
		} else if line[i] == ']' && bracketDepth > 0 {
			bracketDepth--
		}
		i++
	}
	return inDouble, inSingle, bracketDepth
}

// TOMLMCPTableKey formats a canonical TOML table key under tablePrefix (e.g. "mcp_servers")
// for a server name, validating already-prefixed specs via parseTOMLKeySpec and quoting
// names that contain dots, spaces, or non-bare TOML characters.
func TOMLMCPTableKey(tablePrefix, name string) string {
	trimmed := strings.TrimSpace(name)
	if key, err := parseTOMLKeySpec(trimmed, false); err == nil && len(key.Segments) == 2 && key.Segments[0] == tablePrefix {
		return formatTOMLMCPKey(tablePrefix, key.Segments[1])
	}
	trimmed = strings.TrimPrefix(trimmed, tablePrefix+".")
	return formatTOMLMCPKey(tablePrefix, trimmed)
}

func formatTOMLMCPKey(tablePrefix, serverName string) string {
	if isTOMLBareKey(serverName) {
		return tablePrefix + "." + serverName
	}
	return fmt.Sprintf("%s.%q", tablePrefix, serverName)
}

// TOMLMCPServerName extracts the unquoted server name from a TOML table key such as
// `mcp_servers.opskit` or `mcp_servers."foo.bar"`.
func TOMLMCPServerName(tablePrefix, tableKey string) string {
	trimmed := strings.TrimSpace(tableKey)
	if key, err := parseTOMLKeySpec(trimmed, false); err == nil && len(key.Segments) >= 2 && key.Segments[0] == tablePrefix {
		return key.Segments[1]
	}
	return strings.TrimPrefix(trimmed, tablePrefix+".")
}

func isTOMLBareKey(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// TOMLHookEntry describes one hook command extracted from a TOML array-of-tables hook surface.
type TOMLHookEntry struct {
	Group   string
	Event   string
	Matcher string
	Command string
}

type tomlHookBody struct {
	Event   string
	Matcher string
	Command string
}

func decodeTOMLSectionBody(lines []string) (tomlHookBody, error) {
	if len(lines) <= 1 {
		return tomlHookBody{}, nil
	}
	body := strings.Join(lines[1:], "\n")
	if strings.TrimSpace(body) == "" {
		return tomlHookBody{}, nil
	}
	var raw map[string]any
	if err := toml.Unmarshal([]byte(body), &raw); err != nil {
		return tomlHookBody{}, err
	}
	var out tomlHookBody
	if s, ok := raw["event"].(string); ok {
		out.Event = s
	}
	if s, ok := raw["matcher"].(string); ok {
		out.Matcher = s
	}
	if s, ok := raw["command"].(string); ok {
		out.Command = s
	}
	return out, nil
}

func formatTOMLSection(sec tomlSection) string {
	body := strings.Trim(strings.Join(sec.lines, "\n"), "\n")
	if !sec.hasHeader {
		return body
	}
	return formatSectionWithTrivia(sec.leadingTrivia, body)
}

func assembleTOMLOutput(outParts []string) string {
	if len(outParts) == 0 {
		return ""
	}
	nonEmpty := make([]string, 0, len(outParts))
	for _, p := range outParts {
		trimmed := strings.Trim(p, "\n")
		if trimmed != "" {
			nonEmpty = append(nonEmpty, trimmed)
		}
	}
	if len(nonEmpty) == 0 {
		return ""
	}
	return strings.Join(nonEmpty, "\n\n") + "\n"
}

func validateTOMLText(norm, phase string) error {
	if strings.TrimSpace(norm) == "" {
		return nil
	}
	var check any
	if err := toml.Unmarshal([]byte(norm), &check); err != nil {
		return fmt.Errorf("%s: %w", phase, err)
	}
	return nil
}

// ExtractTOMLArrayHooks extracts hook command entries from TOML array-of-tables hook formats.
// Supported kinds:
//   - "codex_toml": two-level [[hooks.<Event>]] + [[hooks.<Event>.hooks]] and flat [[hooks.<Event>]]
//   - "kimi_toml": flat [[hooks]] tables with event, matcher, and command fields
func ExtractTOMLArrayHooks(src []byte, kind string) ([]TOMLHookEntry, error) {
	if kind != "codex_toml" && kind != "kimi_toml" {
		return nil, fmt.Errorf("unsupported TOML hook kind %q", kind)
	}
	norm := strings.ReplaceAll(string(src), "\r\n", "\n")
	if strings.TrimSpace(norm) == "" {
		return nil, nil
	}
	if err := validateTOMLText(norm, "parse input TOML"); err != nil {
		return nil, err
	}

	sections := splitTOMLSections(norm)
	var out []TOMLHookEntry

	switch kind {
	case "codex_toml":
		curEvent := ""
		curMatcher := ""
		for _, sec := range sections {
			if !sec.hasHeader || !sec.key.IsArray || len(sec.key.Segments) < 2 || sec.key.Segments[0] != "hooks" {
				curEvent = ""
				curMatcher = ""
				continue
			}
			switch len(sec.key.Segments) {
			case 2:
				ev := sec.key.Segments[1]
				body, err := decodeTOMLSectionBody(sec.lines)
				if err != nil {
					return nil, fmt.Errorf("parse TOML hook section [[hooks.%s]]: %w", ev, err)
				}
				curEvent = ev
				curMatcher = body.Matcher
				if cmd := strings.TrimSpace(body.Command); cmd != "" {
					out = append(out, TOMLHookEntry{
						Group:   "",
						Event:   ev,
						Matcher: curMatcher,
						Command: cmd,
					})
				}
			case 3:
				if sec.key.Segments[2] != "hooks" {
					curEvent = ""
					curMatcher = ""
					continue
				}
				ev := sec.key.Segments[1]
				matcher := ""
				if curEvent == ev {
					matcher = curMatcher
				}
				body, err := decodeTOMLSectionBody(sec.lines)
				if err != nil {
					return nil, fmt.Errorf("parse TOML hook section [[hooks.%s.hooks]]: %w", ev, err)
				}
				if body.Matcher != "" {
					matcher = body.Matcher
				}
				if cmd := strings.TrimSpace(body.Command); cmd != "" {
					out = append(out, TOMLHookEntry{
						Group:   "",
						Event:   ev,
						Matcher: matcher,
						Command: cmd,
					})
				}
			default:
				curEvent = ""
				curMatcher = ""
			}
		}

	case "kimi_toml":
		for _, sec := range sections {
			if !sec.hasHeader || !sec.key.IsArray || len(sec.key.Segments) != 1 || sec.key.Segments[0] != "hooks" {
				continue
			}
			body, err := decodeTOMLSectionBody(sec.lines)
			if err != nil {
				return nil, fmt.Errorf("parse TOML hook section [[hooks]]: %w", err)
			}
			if cmd := strings.TrimSpace(body.Command); cmd != "" {
				out = append(out, TOMLHookEntry{
					Group:   "",
					Event:   strings.TrimSpace(body.Event),
					Matcher: body.Matcher,
					Command: cmd,
				})
			}
		}
	}

	return out, nil
}

// FilterTOMLArrayHooks surgically drops hook array-of-tables sections matching shouldStrip
// while preserving all non-hook sections, root keys, and comments above kept tables verbatim.
func FilterTOMLArrayHooks(src []byte, kind string, shouldStrip func(group, event, command string) bool) ([]byte, error) {
	if kind != "codex_toml" && kind != "kimi_toml" {
		return nil, fmt.Errorf("unsupported TOML hook kind %q", kind)
	}
	norm := strings.ReplaceAll(string(src), "\r\n", "\n")
	if strings.TrimSpace(norm) == "" {
		return []byte(norm), nil
	}
	if err := validateTOMLText(norm, "parse input TOML"); err != nil {
		return nil, err
	}
	if shouldStrip == nil {
		return []byte(norm), nil
	}

	sections := splitTOMLSections(norm)
	var outParts []string
	appendSection := func(sec tomlSection) {
		if s := formatTOMLSection(sec); s != "" {
			outParts = append(outParts, s)
		}
	}

	switch kind {
	case "codex_toml":
		type pendingGroup struct {
			active         bool
			event          string
			parent         tomlSection
			parentStripped bool
			hadChildren    bool
			keptChildren   []tomlSection
		}
		var grp pendingGroup
		flushGroup := func() {
			if !grp.active {
				return
			}
			if grp.hadChildren {
				if len(grp.keptChildren) > 0 {
					appendSection(grp.parent)
					for _, child := range grp.keptChildren {
						appendSection(child)
					}
				}
			} else if !grp.parentStripped {
				appendSection(grp.parent)
			}
			grp = pendingGroup{}
		}

		for _, sec := range sections {
			if sec.hasHeader && sec.key.IsArray && len(sec.key.Segments) == 2 && sec.key.Segments[0] == "hooks" {
				flushGroup()
				ev := sec.key.Segments[1]
				body, err := decodeTOMLSectionBody(sec.lines)
				if err != nil {
					return nil, fmt.Errorf("parse TOML hook section [[hooks.%s]]: %w", ev, err)
				}
				flatCmd := strings.TrimSpace(body.Command)
				grp = pendingGroup{
					active:         true,
					event:          ev,
					parent:         sec,
					parentStripped: flatCmd != "" && shouldStrip("", ev, flatCmd),
				}
				continue
			}
			if sec.hasHeader && sec.key.IsArray && len(sec.key.Segments) == 3 && sec.key.Segments[0] == "hooks" && sec.key.Segments[2] == "hooks" {
				ev := sec.key.Segments[1]
				body, err := decodeTOMLSectionBody(sec.lines)
				if err != nil {
					return nil, fmt.Errorf("parse TOML hook section [[hooks.%s.hooks]]: %w", ev, err)
				}
				cmd := strings.TrimSpace(body.Command)
				stripped := cmd != "" && shouldStrip("", ev, cmd)
				if grp.active && grp.event == ev {
					grp.hadChildren = true
					if !stripped {
						grp.keptChildren = append(grp.keptChildren, sec)
					}
				} else {
					flushGroup()
					if !stripped {
						appendSection(sec)
					}
				}
				continue
			}
			flushGroup()
			appendSection(sec)
		}
		flushGroup()

	case "kimi_toml":
		for _, sec := range sections {
			if sec.hasHeader && sec.key.IsArray && len(sec.key.Segments) == 1 && sec.key.Segments[0] == "hooks" {
				body, err := decodeTOMLSectionBody(sec.lines)
				if err != nil {
					return nil, fmt.Errorf("parse TOML hook section [[hooks]]: %w", err)
				}
				ev := strings.TrimSpace(body.Event)
				cmd := strings.TrimSpace(body.Command)
				if cmd != "" && shouldStrip("", ev, cmd) {
					continue
				}
			}
			appendSection(sec)
		}
	}

	result := assembleTOMLOutput(outParts)
	if err := validateTOMLText(result, "validate filtered TOML"); err != nil {
		return nil, err
	}
	return []byte(result), nil
}
