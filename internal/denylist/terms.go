package denylist

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// EnvTermsFile names the environment variable that points at a private terms file.
// It is the CI/override input; a machine's profile.yaml key is the durable one
// (resolved by the git-gate, which may import the config packages this one may not).
const EnvTermsFile = "OPSKIT_DENYLIST_LITERALS"

// maxTermsFileBytes bounds a terms file so a wrong path (a log, a database) fails loudly.
const maxTermsFileBytes = 1 << 20

// Terms is a set of private literal terms: names, machine names, personal handles.
// Matching is case-insensitive on word boundaries (see Match). The list is never
// printed, logged or returned; callers report where a term matched, never what.
type Terms struct {
	lowered []string
}

// ErrNoTerms is returned for a terms file that holds no terms. An empty list would
// silently arm nothing, so every loader treats it as a failure.
var ErrNoTerms = errors.New("terms file holds no terms")

// LoadTerms reads a terms file: one term per line, `#` comment lines and blank lines
// ignored, surrounding whitespace trimmed. Errors never include a term; an unreadable
// or empty file is an error so the gate can fail closed.
func LoadTerms(path string) (*Terms, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("terms file: %w", pathErrOnly(err))
	}
	if info.IsDir() || info.Size() > maxTermsFileBytes {
		return nil, fmt.Errorf("terms file %s: not a regular file of at most %d bytes", path, maxTermsFileBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("terms file: %w", pathErrOnly(err))
	}
	return ParseTerms(raw)
}

// ParseTerms parses terms from bytes using the LoadTerms line format.
func ParseTerms(raw []byte) (*Terms, error) {
	t := &Terms{}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(strings.TrimPrefix(line, "\xef\xbb\xbf"))
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		lower := norm.NFC.String(strings.ToLower(trimmed))
		if !seen[lower] {
			seen[lower] = true
			t.lowered = append(t.lowered, lower)
		}
	}
	if len(t.lowered) == 0 {
		return nil, ErrNoTerms
	}
	return t, nil
}

// Len reports how many distinct terms are loaded (a count is safe to print).
func (t *Terms) Len() int {
	if t == nil {
		return 0
	}
	return len(t.lowered)
}

// Match reports whether s contains any term. A term matches case-insensitively and only
// where it is not glued to a neighbouring word: the rune before and after the match must
// not be a letter. Every other rune, including digits, `-`, `_`, `.`, `/`, `@` and
// whitespace, ends a word, so a short name matches `alice2`, `pc01alice`, `alice-laptop`,
// `alice_ws`, `/alice/` and `alice@host` but not `malice` or `alicein`. A term whose own
// first or last rune is not a letter (for example `.corp` or `host1`) needs no boundary on
// that side. Names fused in camelCase (`AliceLaptop`) are one word and must be listed whole.
func (t *Terms) Match(s string) bool {
	if t == nil || len(t.lowered) == 0 || s == "" {
		return false
	}
	// NFC on both sides: macOS tools write file names decomposed (e + U+0301), editors compose.
	lower := norm.NFC.String(strings.ToLower(s))
	for _, term := range t.lowered {
		if containsWord(lower, term) {
			return true
		}
	}
	return false
}

func containsWord(s, term string) bool {
	first, _ := utf8.DecodeRuneInString(term)
	last, _ := utf8.DecodeLastRuneInString(term)
	needBefore, needAfter := isWordRune(first), isWordRune(last)
	for from := 0; from <= len(s)-len(term); {
		i := strings.Index(s[from:], term)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(term)
		ok := true
		if needBefore && i > 0 {
			r, _ := utf8.DecodeLastRuneInString(s[:i])
			ok = !isWordRune(r)
		}
		if ok && needAfter && end < len(s) {
			r, _ := utf8.DecodeRuneInString(s[end:])
			ok = !isWordRune(r)
		}
		if ok {
			return true
		}
		_, w := utf8.DecodeRuneInString(s[i:])
		from = i + w
	}
	return false
}

// isWordRune: a letter or a mark attached to one. Digits and punctuation end a word.
func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsMark(r) }

// MatchBinary reports whether content that holds NUL bytes carries a term: as raw bytes, or
// read as UTF-16 little- or big-endian (how Windows tools write text).
func (t *Terms) MatchBinary(raw []byte) bool {
	if t == nil || len(t.lowered) == 0 {
		return false
	}
	if t.Match(string(raw)) {
		return true
	}
	units := make([]uint16, len(raw)/2)
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for i := range units {
			units[i] = order.Uint16(raw[2*i:])
		}
		if t.Match(string(utf16.Decode(units))) {
			return true
		}
	}
	return false
}

// pathErrOnly strips everything but the OS error so a message never echoes content.
func pathErrOnly(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s %s: %w", pe.Op, pe.Path, pe.Err)
	}
	return err
}
