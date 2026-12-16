package mcp

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
)

var reSafeOwnRepo = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

// SafeID validates an identifier against strict safe-character bounds,
// rejecting empty values, ".", "..", and flag-like leading hyphens.
func SafeID(id string) error {
	return formats.SafeID(id)
}

// SafeOwnerRepo validates an owner/repo GitHub repository identifier strictly.
func SafeOwnerRepo(repo string) error {
	trimmed := strings.TrimSpace(repo)
	if !reSafeOwnRepo.MatchString(trimmed) {
		return fmt.Errorf("invalid repository %q", repo)
	}
	owner, name, _ := strings.Cut(trimmed, "/")
	if owner == "." || owner == ".." || name == "." || name == ".." || strings.HasPrefix(owner, "-") || strings.HasPrefix(name, "-") {
		return fmt.Errorf("invalid repository %q", repo)
	}
	return nil
}

// SanitizeSafeID normalizes a best-effort identifier (e.g. OS hostname) into Cockpit safe-ID characters.
func SanitizeSafeID(raw, fallback string) string {
	return formats.SanitizeSafeID(raw, fallback)
}

// ContainPath delegates to paths.ContainPath.
func ContainPath(root, target string) (string, error) {
	return paths.ContainPath(root, target)
}

// EvalExistingPrefix delegates to paths.EvalExistingPrefix.
func EvalExistingPrefix(absPath string) (string, error) {
	return paths.EvalExistingPrefix(absPath)
}

// IsSecretPath delegates to paths.IsSecretPath.
func IsSecretPath(p string) bool {
	return paths.IsSecretPath(p)
}

// IsSecretPathResolved delegates to paths.IsSecretPathResolved.
func IsSecretPathResolved(baseDir, p string) bool {
	return paths.IsSecretPathResolved(baseDir, p)
}

// RedactDLP scrubs plaintext secret tokens, JWTs, PEM blocks, and URL passwords from output text.
func RedactDLP(text string) string {
	return redact.DLP(text)
}
