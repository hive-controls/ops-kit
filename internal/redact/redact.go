// Package redact scrubs plaintext credentials, JWTs, private keys, and URL
// userinfo before text leaves opskit via MCP tool responses or daemon logs.
package redact

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CredentialKind identifies a secret pattern matched by ScanCredentials.
type CredentialKind string

const (
	CredentialPrefix     CredentialKind = "credential_prefix"
	CredentialSKToken    CredentialKind = "sk_token"
	CredentialJWT        CredentialKind = "jwt"
	CredentialPrivateKey CredentialKind = "private_key"
)

// SecretMatch represents a redacted-by-kind credential finding on a single line.
type SecretMatch struct {
	Kind  CredentialKind
	Value string
}

var (
	reDLPCredentialPrefix = regexp.MustCompile(`(^|[^A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[abprs]-[A-Za-z0-9-]{10,})`)
	reDLPSKPrefix         = regexp.MustCompile(`(^|[^A-Za-z0-9])(sk-[A-Za-z0-9_-]{20,})`)
	reDLPJWT              = regexp.MustCompile(`(^|[^A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)
	reDLPPEM              = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	reDLPPEMHeader        = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	reDLPURLUserinfo      = regexp.MustCompile(`(://)([^/\s@]*:[^/\s@]*)@`)
)

// ScanCredentials inspects a single line of text and returns all matching credential
// findings using opskit's unified regexes and plausibility/sanitization filters.
func ScanCredentials(line string) []SecretMatch {
	var matches []SecretMatch
	for _, m := range reDLPCredentialPrefix.FindAllStringSubmatch(line, -1) {
		if len(m) >= 3 && !isSanitizedToken(m[2]) {
			matches = append(matches, SecretMatch{Kind: CredentialPrefix, Value: m[2]})
		}
	}
	for _, m := range reDLPSKPrefix.FindAllStringSubmatch(line, -1) {
		if len(m) >= 3 && IsPlausibleSecretToken(m[2]) && !isSanitizedToken(m[2]) {
			matches = append(matches, SecretMatch{Kind: CredentialSKToken, Value: m[2]})
		}
	}
	for _, m := range reDLPJWT.FindAllStringSubmatch(line, -1) {
		if len(m) >= 3 && !isSanitizedToken(m[2]) {
			matches = append(matches, SecretMatch{Kind: CredentialJWT, Value: m[2]})
		}
	}
	upperLine := strings.ToUpper(line)
	if !strings.Contains(upperLine, "[REDACTED]") && !strings.Contains(upperLine, "REDACTED_PRIVATE_KEY") {
		for _, m := range reDLPPEMHeader.FindAllString(line, -1) {
			matches = append(matches, SecretMatch{Kind: CredentialPrivateKey, Value: m})
		}
	}
	return matches
}

func isSanitizedToken(tok string) bool {
	upper := strings.ToUpper(tok)
	for _, marker := range []string{"REDACTED", "PLACEHOLDER", "DUMMY", "TEST_ONLY"} {
		if strings.Contains(upper, marker) {
			return true
		}
	}
	payload := stripKnownTokenPrefix(tok)
	if len(payload) < 8 {
		return false
	}
	if hasConsecutiveSameRune(payload, 6) {
		return true
	}
	return countDistinctRunes(payload) < 4
}

func stripKnownTokenPrefix(tok string) string {
	for _, prefix := range []string{"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "AKIA", "ASIA", "AIza", "sk-proj-"} {
		if strings.HasPrefix(tok, prefix) {
			return strings.TrimPrefix(tok, prefix)
		}
	}
	if strings.HasPrefix(tok, "sk-") {
		return strings.TrimPrefix(tok, "sk-")
	}
	if strings.HasPrefix(tok, "xox") && len(tok) > 5 && tok[4] == '-' {
		return tok[5:]
	}
	return tok
}

func hasConsecutiveSameRune(s string, minRun int) bool {
	var prev rune
	run := 0
	for _, r := range s {
		if r == prev {
			run++
			if run >= minRun {
				return true
			}
		} else {
			prev = r
			run = 1
		}
	}
	return false
}

func countDistinctRunes(s string) int {
	seen := make(map[rune]struct{}, 16)
	for _, r := range s {
		seen[r] = struct{}{}
	}
	return len(seen)
}

// DLP scrubs plaintext secret tokens, JWTs, PEM blocks, and embedded URL
// credentials from arbitrary output text.
func DLP(text string) string {
	out := reDLPPEM.ReplaceAllString(text, "[REDACTED_PRIVATE_KEY]")
	out = reDLPURLUserinfo.ReplaceAllString(out, "${1}[REDACTED]@")
	out = reDLPCredentialPrefix.ReplaceAllString(out, "${1}[REDACTED_TOKEN]")
	out = reDLPJWT.ReplaceAllString(out, "${1}[REDACTED_JWT]")
	out = reDLPSKPrefix.ReplaceAllStringFunc(out, func(match string) string {
		prefix := ""
		tok := match
		if !strings.HasPrefix(tok, "sk-") && len(tok) > 1 {
			prefix = tok[:1]
			tok = tok[1:]
		}
		if IsPlausibleSecretToken(tok) {
			return prefix + "[REDACTED_TOKEN]"
		}
		return match
	})
	return out
}

// IsPlausibleSecretToken filters high-entropy sk-* API tokens from prose kebab identifiers.
func IsPlausibleSecretToken(tok string) bool {
	digits := 0
	hasUpper, hasLower := false, false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		}
	}
	return digits >= 2 || (hasUpper && hasLower)
}

// terminalUnsafe is the one definition of what Terminal replaces or removes:
// control characters (newline and tab only outside multiline), invalid UTF-8,
// DEL, line and paragraph separators, and the Cf format characters other than
// U+200C and U+200D (zero-width non-joiner and joiner, which ordinary Persian
// spelling and emoji sequences need).
func terminalUnsafe(r rune, multiline bool) bool {
	switch {
	case (r == '\n' || r == '\t') && multiline:
		return false
	case r == utf8.RuneError, r < 0x20, r >= 0x7f && r <= 0x9f, r == '\u2028', r == '\u2029':
		return true
	}
	return unicode.Is(unicode.Cf, r) && r != '\u200c' && r != '\u200d'
}

// IsTerminalSafe reports whether Terminal would change s other than by trimming
// its ends: false when s holds a control or format character or invalid UTF-8.
// A caller that must leave safe text byte for byte as it is (a tool result whose
// exact form is pinned) filters with Terminal only when this is false.
func IsTerminalSafe(s string, multiline bool) bool {
	for _, r := range s {
		if terminalUnsafe(r, multiline) {
			return false
		}
	}
	return true
}

// TerminalOptions tunes Terminal.
type TerminalOptions struct {
	// MaxRunes caps the result in runes; 0 means no cap.
	MaxRunes int
	// Ellipsis appends "…" when MaxRunes cut the text.
	Ellipsis bool
	// Multiline keeps newline and tab, for a body that is meant to span lines.
	// Every other control character is still replaced.
	Multiline bool
}

// OneLine is Terminal for a field that belongs on one line: no newline or tab
// survives, so a value cannot start a line of its own in a formatted document.
func OneLine(s string) string { return Terminal(s, TerminalOptions{}) }

// Terminal makes text from another machine, a server or an agent safe to print
// to a terminal. C0 and C1 control characters (so no escape sequence survives
// as an instruction), DEL, line and paragraph separators and invalid UTF-8
// become spaces; format characters (the Cf category: the bidi overrides and
// isolates, zero-width space, the BOM and the rest) are removed, except U+200C
// and U+200D (zero-width non-joiner and joiner), which ordinary Persian
// spelling and emoji sequences need. Newline and tab are kept only with
// Multiline, so a field that belongs on one line must not use it. The result is
// trimmed and capped. It does not scrub credentials: callers that need that
// apply DLP first. It is the one filter for text output of untrusted strings.
//
// JSON output does not use it. `--json` is data: it carries strings as stored
// (Go's encoder escapes only C0 characters, `<`, `>`, `&`, U+2028 and U+2029, so
// C1 controls and bidi characters pass through raw), and a consumer must not
// print them to a terminal unfiltered.
func Terminal(s string, o TerminalOptions) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case !terminalUnsafe(r, o.Multiline):
			b.WriteRune(r)
		case unicode.Is(unicode.Cf, r):
			// dropped
		default:
			b.WriteByte(' ')
		}
	}
	out := strings.TrimSpace(b.String())
	if o.MaxRunes > 0 {
		if runes := []rune(out); len(runes) > o.MaxRunes {
			out = strings.TrimSpace(string(runes[:o.MaxRunes]))
			if o.Ellipsis {
				out += "…"
			}
		}
	}
	return out
}
