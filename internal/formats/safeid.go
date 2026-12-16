package formats

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	reSafeID     = regexp.MustCompile(`^[A-Za-z0-9._:@+~-]{1,128}$`)
	reStrictSlug = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reSafeKebab  = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

// IsServerIDShape reports whether id has the shape the Cockpit server accepts for
// an identifier it stores or binds (a machine id, a project, a message id): 1 to
// 128 of A-Z a-z 0-9 . _ : @ + ~ -. It is the one definition of that shape; SafeID
// adds the kit's own refusals (".", "..", a leading hyphen) and
// cockpit.ValidMachineID adds the server's (".", ".."). id must already be trimmed.
func IsServerIDShape(id string) bool { return reSafeID.MatchString(id) }

// SafeID validates an identifier against strict safe-character bounds,
// rejecting empty values, ".", "..", and flag-like leading hyphens.
func SafeID(id string) error {
	trimmed := strings.TrimSpace(id)
	if trimmed == "." || trimmed == ".." || strings.HasPrefix(trimmed, "-") || !IsServerIDShape(trimmed) {
		return fmt.Errorf("invalid identifier %q", id)
	}
	return nil
}

// SanitizeSafeID normalizes a best-effort identifier (e.g., OS hostname) into SafeID bounds.
func SanitizeSafeID(raw, fallback string) string {
	var sb strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			r == '.' || r == '_' || r == ':' || r == '@' || r == '+' || r == '~' || r == '-' {
			sb.WriteRune(r)
		} else if sb.Len() > 0 {
			sb.WriteByte('-')
		}
		if sb.Len() >= 64 {
			break
		}
	}
	cleaned := strings.TrimLeft(sb.String(), "-.")
	cleaned = strings.TrimRight(cleaned, "-.")
	if cleaned == "" || SafeID(cleaned) != nil {
		return fallback
	}
	return cleaned
}

// ValidateNamedID validates a trimmed non-empty field against pattern while rejecting
// leading hyphens and ".." traversal segments.
func ValidateNamedID(field, raw string, pattern *regexp.Regexp) (string, error) {
	val := strings.TrimSpace(raw)
	if val == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if strings.HasPrefix(val, "-") || strings.Contains(val, "..") || !pattern.MatchString(val) {
		return "", fmt.Errorf("invalid %s %q", field, val)
	}
	return val, nil
}

// ValidateStrictSlug enforces ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ on CLI target/profile slugs.
func ValidateStrictSlug(field, val string) error {
	if !reStrictSlug.MatchString(val) {
		return fmt.Errorf("invalid %s %q: must match %s", field, val, reStrictSlug.String())
	}
	return nil
}

// IsSafeKebabID reports whether s matches ^[a-z][a-z0-9-]*$ (used for pack, local, and agent identifiers).
func IsSafeKebabID(s string) bool {
	return reSafeKebab.MatchString(s)
}

// ValidateSafeKebabID enforces ^[a-z][a-z0-9-]*$ on pack, local rule/skill/agent, and canonical agent names.
func ValidateSafeKebabID(kind, s string) error {
	if !IsSafeKebabID(s) {
		return fmt.Errorf("invalid %s name %q (must match %s)", kind, s, reSafeKebab.String())
	}
	return nil
}
