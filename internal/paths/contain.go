package paths

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	reWindowsEnvVar = regexp.MustCompile(`%[A-Za-z_][A-Za-z0-9_]*%`)
	reWindowsDrive  = regexp.MustCompile(`^[A-Za-z]:$`)

	knownSecretFiles = map[string]bool{
		".env":                                 true,
		"settings.local.json":                  true,
		".netrc":                               true,
		"_netrc":                               true,
		".npmrc":                               true,
		".pypirc":                              true,
		".git-credentials":                     true,
		"credentials.json":                     true,
		"application_default_credentials.json": true,
		"kubeconfig":                           true,
		"secrets.yaml":                         true,
		"secrets.yml":                          true,
		"id_rsa":                               true,
		"id_dsa":                               true,
		"id_ecdsa":                             true,
		"id_ed25519":                           true,
	}

	knownSecretSuffixes = []string{
		"/gh/hosts.yml",
		"/.aws/credentials",
		"/.aws/config",
		"/.kube/config",
		"/.docker/config.json",
		"/.config/gcloud/credentials.db",
	}
)

// ContainPath resolves root and target safely and guarantees target stays within root
// even across symlinks or non-existent trailing path segments, while rejecting unexpanded
// tildes, env vars, file:// URIs, Windows device prefixes, and NUL bytes.
func ContainPath(root, target string) (string, error) {
	if strings.TrimSpace(root) == "" || strings.TrimSpace(target) == "" {
		return "", fmt.Errorf("contain path: empty root or target")
	}
	if strings.ContainsRune(target, 0) {
		return "", fmt.Errorf("contain path: NUL byte in target")
	}
	trimmed := strings.TrimSpace(target)
	if trimmed == "~" || strings.HasPrefix(trimmed, "~/") || strings.HasPrefix(trimmed, `~\`) {
		return "", fmt.Errorf("contain path: home tilde expansion disallowed in %q", target)
	}
	lowerTrimmed := strings.ToLower(trimmed)
	if strings.HasPrefix(lowerTrimmed, "file:") || strings.HasPrefix(trimmed, `\\?\`) || strings.HasPrefix(trimmed, `\\.\`) {
		return "", fmt.Errorf("contain path: URI or device prefix disallowed in %q", target)
	}
	if strings.Contains(trimmed, "$") || reWindowsEnvVar.MatchString(trimmed) {
		return "", fmt.Errorf("contain path: unexpanded environment variable disallowed in %q", target)
	}

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	realRoot, err := EvalExistingPrefix(absRoot)
	if err != nil {
		realRoot = filepath.Clean(absRoot)
	}

	cand := trimmed
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(absRoot, cand)
	}
	absCand, err := filepath.Abs(cand)
	if err != nil {
		return "", err
	}

	realCand, err := EvalExistingPrefix(absCand)
	if err != nil {
		return "", err
	}

	rel, err := filepath.Rel(realRoot, realCand)
	if err != nil {
		return "", err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes root %q", target, root)
	}
	return realCand, nil
}

// EvalExistingPrefix resolves symlinks along the longest existing prefix of absPath
// while keeping any non-existent trailing path components clean.
func EvalExistingPrefix(absPath string) (string, error) {
	cur := filepath.Clean(absPath)
	var suffix []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			parts := append([]string{resolved}, suffix...)
			return filepath.Join(parts...), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absPath), nil
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
	}
}

func normalizeSecretCandidate(p string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	if strings.HasPrefix(s, "@") {
		s = strings.TrimSpace(s[1:])
	} else if eq := strings.IndexByte(s, '='); eq > 0 && eq < len(s)-1 && !strings.ContainsAny(s[:eq], `/\`) {
		s = strings.TrimSpace(s[eq+1:])
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "file://") {
		s = s[len("file://"):]
	}
	s = strings.ReplaceAll(s, `\`, `/`)
	parts := strings.Split(s, "/")
	cleanedParts := make([]string, 0, len(parts))
	for i, seg := range parts {
		if seg == "" && i == 0 {
			cleanedParts = append(cleanedParts, "")
			continue
		}
		if seg == "" {
			continue
		}
		if i == 0 && reWindowsDrive.MatchString(seg) {
			cleanedParts = append(cleanedParts, strings.ToLower(seg))
			continue
		}
		if colon := strings.IndexByte(seg, ':'); colon > 0 {
			seg = seg[:colon]
		}
		seg = strings.TrimRight(seg, ". ")
		cleanedParts = append(cleanedParts, strings.ToLower(seg))
	}
	if len(cleanedParts) == 0 {
		return ""
	}
	joined := strings.Join(cleanedParts, "/")
	if strings.HasPrefix(s, "/") && !strings.HasPrefix(joined, "/") {
		joined = "/" + joined
	}
	return path.Clean(joined)
}

// IsSecretPath rejects secret-bearing credential files regardless of traversal tricks,
// @file/key= prefixes, Windows ADS suffixes, or trailing dot/space obfuscation.
func IsSecretPath(p string) bool {
	norm := normalizeSecretCandidate(p)
	if norm == "" || norm == "." {
		return false
	}
	base := path.Base(norm)
	if knownSecretFiles[base] {
		return true
	}
	if strings.HasPrefix(base, ".env.") && !IsEnvTemplate(base) {
		return true
	}
	if strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") ||
		strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") {
		return true
	}
	if strings.Contains(norm, "/.ssh/") || strings.HasPrefix(norm, ".ssh/") || base == ".ssh" {
		return true
	}
	if strings.Contains(norm, "/.opskit/override") || strings.HasPrefix(norm, ".opskit/override") ||
		strings.Contains(norm, "/.opskit/equip.yaml") || strings.HasPrefix(norm, ".opskit/equip.yaml") {
		return true
	}
	for _, suf := range knownSecretSuffixes {
		if strings.HasSuffix(norm, suf) || norm == strings.TrimPrefix(suf, "/") {
			return true
		}
	}
	return false
}

// envTemplateSuffixes are the last name parts that make a dot-env file a committed template rather than a
// file of values: .env.example, .env.local.example, .env.sample, .env.template, .env.dist and the like.
var envTemplateSuffixes = map[string]bool{"example": true, "sample": true, "template": true, "dist": true, "tmpl": true, "tpl": true}

// IsEnvTemplate reports whether the file name base is a dot-env template: it starts with ".env." and its last
// part is a template suffix. A name whose last part is anything else (.env, .env.local, .env.example.local) is not.
func IsEnvTemplate(base string) bool {
	b := strings.ToLower(base)
	return strings.HasPrefix(b, ".env.") && envTemplateSuffixes[b[strings.LastIndexByte(b, '.')+1:]]
}

// NewDefaultCanonicalizer returns a Canonicalizer for one decision made by this process: relative paths join to
// cwd (the process's own working directory when cwd is empty), "~" is the user's home directory, and the lookups
// are capped at DefaultMaxLookups and DefaultTimeout.
func NewDefaultCanonicalizer(cwd string) *Canonicalizer {
	return newDefaultCanonicalizer(cwd, nil, DefaultTimeout)
}

// NewDefaultCanonicalizerWithin is NewDefaultCanonicalizer with its deadline timeout from now, for a caller whose
// decision has a time limit of its own (the policy floor's analysis budget).
func NewDefaultCanonicalizerWithin(cwd string, timeout time.Duration) *Canonicalizer {
	return newDefaultCanonicalizer(cwd, nil, timeout)
}

func newDefaultCanonicalizer(cwd string, m *Memo, timeout time.Duration) *Canonicalizer {
	key := cwd
	if m != nil {
		m.mu.Lock()
		d, ok := m.defaults[key]
		m.mu.Unlock()
		if ok {
			return NewCanonicalizer(Options{Cwd: d[0], Home: d[1], Deadline: time.Now().Add(timeout), Memo: m})
		}
	}
	if strings.TrimSpace(cwd) == "" {
		cwd, _ = os.Getwd()
	}
	if abs, err := filepath.Abs(cwd); err == nil {
		cwd = abs
	}
	home, _ := os.UserHomeDir()
	if m != nil {
		m.mu.Lock()
		m.defaults[key] = [2]string{cwd, home}
		m.mu.Unlock()
	}
	return NewCanonicalizer(Options{Cwd: cwd, Home: home, Deadline: time.Now().Add(timeout), Memo: m})
}

// IsSecretPathResolved checks p directly and, when resolvable on disk (relative to baseDir), follows symlinks
// with a Canonicalizer to detect aliases pointing at secret files. It never looks up a network path, a link to
// one, or a path under a network or FUSE mount.
//
// A path the Canonicalizer does not understand is judged by why: when the lookup cap, the deadline or an
// unreadable link stopped it, the path is not shown safe and is reported secret (a chain of links or a deep
// directory tree could otherwise hide a link to a secret file). When it is a network location, a name rule or
// a syntax the resolver cannot read, it is checked by its name alone, as far as it was resolved followed by the
// rest as spelled: nothing is known about it, and refusing every network path would stop people who work on one.
func IsSecretPathResolved(baseDir, p string) bool { return IsSecretPathResolvedMemo(nil, baseDir, p) }

// IsSecretPathResolvedMemo is IsSecretPathResolved with the lookups' answers kept in m (nil: none kept), for the
// many paths of one decision.
func IsSecretPathResolvedMemo(m *Memo, baseDir, p string) bool {
	return IsSecretPathResolvedWithin(m, baseDir, p, DefaultTimeout)
}

// IsSecretPathResolvedWithin is IsSecretPathResolvedMemo with the lookups' deadline timeout from now, for a caller
// whose decision has a time limit of its own (the policy floor's analysis budget). Each call starts its own deadline.
// Past it the path is secret, so a test that gives a limit no run reaches gets the walk's answer, not the machine's
// speed.
func IsSecretPathResolvedWithin(m *Memo, baseDir, p string, timeout time.Duration) bool {
	if IsSecretPath(p) {
		return true
	}
	cand := strings.TrimSpace(p)
	if cand == "" {
		return false
	}
	if strings.HasPrefix(cand, "@") {
		cand = strings.TrimSpace(cand[1:])
	}
	if strings.HasPrefix(strings.ToLower(cand), "file://") {
		cand = cand[len("file://"):]
	}
	if cand == "" {
		return false
	}
	return secretVerdict(newDefaultCanonicalizer(baseDir, m, timeout).Canonicalize(cand))
}

// secretVerdict is whether a resolved or not-understood path is a secret file; see IsSecretPathResolved.
func secretVerdict(res Resolution) bool {
	if res.Understood() {
		return IsSecretPath(res.Path)
	}
	switch res.Reason {
	case ReasonBudget, ReasonDeadline, ReasonLookup:
		return true
	}
	return IsSecretPath(res.Lexical)
}

// RejectSymlinks verifies that target is contained within root and that neither target
// nor any intermediate path component between root and target is a symbolic link or, on
// Windows, a junction, a mount point or any other entry Go reports as irregular. The root
// itself is refused only when it is a symbolic link: the caller chose it, and an owner
// may have moved it with a junction on purpose.
func RejectSymlinks(root, target string) error {
	return rejectLinks(root, target, true)
}

// RejectSymlinksOnly is RejectSymlinks without the Windows junction and mount point check:
// it refuses symbolic links only. Use it where target is a folder the user pointed at
// (a repository or a pack directory) and may be a junction on purpose, such as a package
// manager's "current" folder.
func RejectSymlinksOnly(root, target string) error {
	return rejectLinks(root, target, false)
}

func rejectLinks(root, target string, redirects bool) error {
	cleanRoot, err := filepath.Abs(strings.TrimSpace(root))
	if err != nil {
		return fmt.Errorf("resolve root %q: %w", root, err)
	}
	cleanTarget, err := filepath.Abs(strings.TrimSpace(target))
	if err != nil {
		return fmt.Errorf("resolve target %q: %w", target, err)
	}
	if _, err := ContainPath(cleanRoot, cleanTarget); err != nil {
		return err
	}
	rel, err := filepath.Rel(cleanRoot, cleanTarget)
	if err != nil {
		return fmt.Errorf("relative path %q from %q: %w", cleanTarget, cleanRoot, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path %q escapes root %q", cleanTarget, cleanRoot)
	}
	// Check root itself first.
	if info, err := os.Lstat(cleanRoot); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink root %s", cleanRoot)
	}
	if rel == "." {
		return nil
	}
	cur := cleanRoot
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				// Remaining tail does not exist yet; safe so far.
				return nil
			}
			return fmt.Errorf("lstat %s: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink path component %s", cur)
		}
		if redirects && isOtherRedirect(info.Mode()) {
			return fmt.Errorf("refusing path component %s: it is a junction or other redirect, not a plain folder", cur)
		}
	}
	return nil
}
