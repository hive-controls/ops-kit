// Package denylist implements a pure-Go port of the universal secret, PII, home-path,
// private-IP, and AI-attribution scrubs plus strict .env.example heuristics.
package denylist

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/hive-controls/ops-kit/internal/redact"
)

// ScrubLiteral is the Finding.Scrub value for a private-term hit.
const ScrubLiteral = "literal"

// Finding describes a single denylist hit (with secret line text redacted when sensitive).
type Finding struct {
	File    string `json:"file"`
	Line    int    `json:"line"`
	Scrub   string `json:"scrub"`
	Message string `json:"message"`
}

// Options configures a directory or buffer denylist scan.
type Options struct {
	Terms              *Terms // private terms to match (never committed); the only way a list reaches a scan
	IgnoreMarker       bool   // commit and tag objects, ref names, paths, PR text: "export-denylist: ok" suppresses nothing
	StrictCredentials  bool   // when true, "export-denylist: ok" never suppresses credential scrubs
	AllowAIAttribution bool   // when true, permits AI attribution trailers (opt-in via policy.allow_ai_attribution)
}

var (
	rePrivateIPv4     = regexp.MustCompile(`(^|[^0-9.])(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3})([^0-9]|$)`)
	reHomePath        = regexp.MustCompile(`(?:^|[^A-Za-z0-9_./-])/(?:Users|home)/[A-Za-z0-9._-]+|/c/Users/[A-Za-z0-9._-]*|[A-Za-z]:[/\\]+Users[/\\]+[A-Za-z0-9._-]+`) // export-denylist: ok
	reHomeUserExtract = regexp.MustCompile(`^.*(?:Users|home)[/\\]+`)
	reEmail           = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]*[A-Za-z][A-Za-z0-9-]*(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)
	reAIAttribution   = regexp.MustCompile(`(?i)Co-Authored-By:.*\b(claude|anthropic|gemini|google|openai|chatgpt|copilot|cursor|windsurf|codex|antigravity|grok|kimi|gpt|bot)\b|Generated with \[?(claude|codex|grok|kimi|gpt)|🤖 Generated with|claude\.ai/code/session_`) // export-denylist: ok
	// GitHub adds these co-author lines itself when it squashes a dependency-update pull request.
	reMaintenanceBot = regexp.MustCompile(`(?i)^\s*Co-Authored-By:\s*(dependabot|renovate|github-actions)\[bot\]\s*<[0-9]+\+(dependabot|renovate|github-actions)\[bot\]@users\.noreply\.github\.com>\s*$`) // export-denylist: ok

	reEnvAssign         = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	reEnvLocationSuffix = regexp.MustCompile(`(?i)_(PATH|FILE|DIR|URL|HOST|PORT)$`)
	reEnvPlaceholder    = regexp.MustCompile(`(?i)(replace_me$|^<.+>$|^your[-_]|^changeme$|^xxx|^example$|\.example$)`)
	reEnvKeyPrefix      = regexp.MustCompile(`^(ghp_|gho_|github_pat_|sk-|AKIA|ASIA|xox[abp]-|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)`)
	reEnvKeyRun         = regexp.MustCompile(`[A-Za-z0-9+/=_-]{20,}`)
	reUUID              = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reSchemeURL         = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
	reURLUserInfo       = regexp.MustCompile(`://[^/@\s]*:[^/@\s]*@`)

	exactCredSegments = map[string]bool{
		"auth":     true,
		"oauth":    true,
		"pass":     true,
		"access":   true,
		"dsn":      true,
		"private":  true,
		"username": true,
	}
	suffixCredStems = []string{
		"key",
		"token",
		"secret",
		"password",
		"passwd",
		"credential",
		"credentials",
	}
)

// RepoScan is what one scan of a working tree found.
type RepoScan struct {
	Findings []Finding
	// Gone lists the paths (slash-separated, relative to the root) that were listed but no
	// longer existed when read, so they were not scanned: a temporary file an editor or a build
	// deleted mid-scan, a tracked file removed from the working tree, or one whose parent folder
	// was replaced by a file. Every other read error fails the scan.
	Gone []string
}

// ScanDir walks root and checks all non-binary files against universal scrubs and opts.Terms.
// A file deleted between the walk and its read is passed over (see RepoScan.Gone).
func ScanDir(root string, opts Options) ([]Finding, error) {
	scan, err := scanDir(root, opts)
	return scan.Findings, err
}

func scanDir(root string, opts Options) (RepoScan, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".bak" || name == "node_modules" || name == "dist" || name == ".breakage-build" || name == ".venv" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if name == ".git" || strings.Contains(name, ".bak-") {
			return nil
		}
		if name == ".env" || (strings.HasPrefix(name, ".env.") && name != ".env.example") {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		return RepoScan{}, fmt.Errorf("walk %s: %w", root, err)
	}
	sort.Strings(files)

	return scanFiles(root, files, opts)
}

// ScanGitRepo scans tracked and non-ignored files in a git repository (respecting
// .gitignore and .git/info/exclude via `git ls-files`), falling back to ScanDir when
// root is not a git repository or git is unavailable. It scans the working tree, not the
// index: staged content is the git-gate's to check at commit time.
func ScanGitRepo(root string, opts Options) (RepoScan, error) {
	if _, err := os.Stat(filepath.Join(root, ".git")); err != nil {
		return scanDir(root, opts)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	out, err := cmd.Output()
	if err != nil {
		return scanDir(root, opts)
	}

	var files []string
	for _, entry := range bytes.Split(out, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		rel := string(entry)
		base := filepath.Base(rel)
		if base == ".git" || strings.Contains(base, ".bak-") {
			continue
		}
		if base == ".env" || (strings.HasPrefix(base, ".env.") && base != ".env.example") {
			continue
		}
		full := filepath.Join(root, filepath.FromSlash(rel))
		// A path Lstat cannot see is still handed to the read, which alone decides what an
		// error means: gone (passed over and reported), or anything else (the scan fails).
		if info, lerr := os.Lstat(full); lerr == nil && (info.IsDir() || info.Mode()&os.ModeSymlink != 0) {
			continue
		}
		files = append(files, full)
	}
	sort.Strings(files)
	return scanFiles(root, files, opts)
}

func scanFiles(root string, files []string, opts Options) (RepoScan, error) {
	var scan RepoScan
	for _, fullPath := range files {
		rel, err := filepath.Rel(root, fullPath)
		if err != nil {
			rel = fullPath
		}
		rel = filepath.ToSlash(rel)

		raw, err := os.ReadFile(fullPath)
		if goneFromWorkingTree(err) {
			scan.Gone = append(scan.Gone, rel)
			continue
		}
		if err != nil {
			return RepoScan{}, fmt.Errorf("read %s: %w", fullPath, err)
		}
		if isBinary(raw) {
			continue
		}
		isEnvExample := filepath.Base(fullPath) == ".env.example" || strings.HasSuffix(filepath.Base(fullPath), ".env.example")
		scan.Findings = append(scan.Findings, scanTextWithOptions(rel, string(raw), isEnvExample, opts)...)
	}
	return scan, nil
}

// goneFromWorkingTree reports whether a read error means the listed path is no longer in the
// working tree, so nothing of it is left to scan: the file does not exist (fs.ErrNotExist), or
// one of its parent folders was replaced by a file (ENOTDIR on Linux and macOS; Windows reports
// that case as "path not found", which is already fs.ErrNotExist). Only these are passed over;
// every other error, such as a file that exists but may not be read, fails the scan.
func goneFromWorkingTree(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

func isBinary(data []byte) bool {
	limit := len(data)
	if limit > 8192 {
		limit = 8192
	}
	return bytes.IndexByte(data[:limit], 0) >= 0
}

// ScanBytes scans an in-memory buffer (for staged git blobs or guardrails) without
// reading the working tree. When strictCredentials is true, "export-denylist: ok"
// never suppresses credential prefix, private-key, or live credential assignment hits.
func ScanBytes(rel string, raw []byte, strictCredentials bool) []Finding {
	return ScanBytesWithOptions(rel, raw, Options{StrictCredentials: strictCredentials})
}

// ScanBytesWithOptions scans an in-memory buffer using full denylist Options.
func ScanBytesWithOptions(rel string, raw []byte, opts Options) []Finding {
	if isBinary(raw) {
		return nil
	}
	base := filepath.Base(rel)
	isEnvExample := base == ".env.example" || strings.HasSuffix(base, ".env.example")
	return scanTextWithOptions(rel, string(raw), isEnvExample, opts)
}

func scanTextWithOptions(rel, content string, isEnvExample bool, opts Options) []Finding {
	strictCredentials := opts.StrictCredentials
	var findings []Finding
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for idx, line := range lines {
		lineno := idx + 1
		suppressed := !opts.IgnoreMarker && strings.Contains(line, "export-denylist: ok")
		// A private term is never suppressed by the marker: the marker lets the universal
		// scrubs pass a line, it does not un-list what the owner named as private.
		if opts.Terms.Match(line) {
			findings = append(findings, Finding{
				File:    rel,
				Line:    lineno,
				Scrub:   ScrubLiteral,
				Message: "matched private denylist term (line withheld)",
			})
		}
		if suppressed && !strictCredentials {
			continue
		}

		hasCredPrefix := false
		hasPrivateKey := false
		for _, m := range redact.ScanCredentials(line) {
			switch m.Kind {
			case redact.CredentialPrefix, redact.CredentialSKToken, redact.CredentialJWT:
				hasCredPrefix = true
			case redact.CredentialPrivateKey:
				hasPrivateKey = true
			}
		}
		suppressedNote := ""
		if suppressed {
			suppressedNote = "; export-denylist: ok does not suppress credential scrubs (use a placeholder like <your-key> or ${VAR})"
		}
		if hasCredPrefix {
			findings = append(findings, Finding{
				File:    rel,
				Line:    lineno,
				Scrub:   "credential-prefix",
				Message: "potential credential prefix detected (line withheld)" + suppressedNote,
			})
		}
		if hasPrivateKey {
			findings = append(findings, Finding{
				File:    rel,
				Line:    lineno,
				Scrub:   "private-key",
				Message: "PEM private key header detected (line withheld)" + suppressedNote,
			})
		}
		if hasCredentialAssignmentHit(line, isEnvExample) {
			findings = append(findings, Finding{
				File:    rel,
				Line:    lineno,
				Scrub:   "credential-line",
				Message: "live-looking credential assignment detected (line withheld)" + suppressedNote,
			})
		}
		if suppressed {
			continue
		}
		if rePrivateIPv4.MatchString(line) {
			findings = append(findings, Finding{
				File:    rel,
				Line:    lineno,
				Scrub:   "private-ipv4",
				Message: "private or CGNAT IPv4 address detected",
			})
		}
		if lineHasRealHomePath(line) {
			findings = append(findings, Finding{
				File:    rel,
				Line:    lineno,
				Scrub:   "home-path",
				Message: "non-placeholder local user home directory path detected",
			})
		}
		if lineHasRealEmail(line) {
			findings = append(findings, Finding{
				File:    rel,
				Line:    lineno,
				Scrub:   "email",
				Message: "non-placeholder email address detected",
			})
		}
		if !opts.AllowAIAttribution && reAIAttribution.MatchString(line) && !reMaintenanceBot.MatchString(line) {
			findings = append(findings, Finding{
				File:    rel,
				Line:    lineno,
				Scrub:   "ai-attribution",
				Message: "AI attribution trailer detected",
			})
		}
	}
	return findings
}

func lineHasRealHomePath(line string) bool {
	matches := reHomePath.FindAllString(line, -1)
	for _, m := range matches {
		rest := reHomeUserExtract.ReplaceAllString(m, "")
		user := strings.TrimRight(rest, `/\`)
		if idx := strings.IndexAny(user, `/\`); idx >= 0 {
			user = user[:idx]
		}
		switch strings.ToLower(user) {
		case "example", "user", "username", "you", "your-user", "your_user", "placeholder":
		default:
			return true
		}
	}
	return false
}

func lineHasRealEmail(line string) bool {
	matches := reEmail.FindAllString(line, -1)
	for _, addr := range matches {
		if !EmailIsPlaceholder(addr) {
			return true
		}
	}
	return false
}

// EmailIsPlaceholder reports whether addr is a noreply or documentation address that
// may appear in public files and commit metadata.
func EmailIsPlaceholder(addr string) bool {
	lower := strings.ToLower(addr)
	at := strings.LastIndexByte(lower, '@')
	if at < 0 {
		return false
	}
	local := lower[:at]
	domain := lower[at+1:]
	switch local {
	case "noreply", "no-reply", "donotreply":
		return true
	}
	if lower == "support"+"@github.com" { // the address Dependabot signs its commits off with
		return true
	}
	if domain == "users.noreply.github.com" {
		return true
	}
	for _, exact := range []string{"example.com", "example.org", "example.net", "test", "example", "invalid", "localhost"} {
		if domain == exact || strings.HasSuffix(domain, "."+exact) {
			return true
		}
	}
	return false
}

func hasCredentialAssignmentHit(line string, strictEnvExample bool) bool {
	cand := strings.TrimSpace(line)
	if strings.HasPrefix(cand, "#") {
		cand = strings.TrimSpace(strings.TrimPrefix(cand, "#"))
	}
	if strictEnvExample {
		if strings.HasPrefix(cand, "export") && len(cand) > 6 && (cand[6] == ' ' || cand[6] == '\t') {
			cand = strings.TrimSpace(cand[6:])
		}
		loc := reEnvAssign.FindStringIndex(cand)
		if loc == nil || loc[0] != 0 {
			return false
		}
		name := cand[:loc[1]-1]
		rest := cand[loc[1]:]
		val := extractEnvExampleValue(rest)
		return isCredentialAssignmentMatch(name, val, true)
	}

	for _, pair := range extractShellEnvAssignments(cand) {
		if isCredentialAssignmentMatch(pair[0], pair[1], false) {
			return true
		}
	}
	return false
}

func isCredentialAssignmentMatch(name, val string, strictEnvExample bool) bool {
	if val == "" || isPlaceholderEnvValue(val) {
		return false
	}
	nameIsCred := isCredentialEnvName(name)
	looksLikeKey := envValueLooksLikeKey(val)
	if strictEnvExample {
		return nameIsCred || looksLikeKey
	}
	return nameIsCred && looksLikeKey
}

func isCredentialEnvName(name string) bool {
	if reEnvLocationSuffix.MatchString(name) {
		return false
	}
	for _, seg := range splitIdentifierSegments(name) {
		if exactCredSegments[seg] {
			return true
		}
		for _, suf := range suffixCredStems {
			if strings.HasSuffix(seg, suf) {
				return true
			}
		}
	}
	return false
}

func splitIdentifierSegments(s string) []string {
	var out []string
	start := -1
	flush := func(end int) {
		if start >= 0 && end > start {
			out = append(out, strings.ToLower(s[start:end]))
		}
		start = -1
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isASCIIAlnum(c) {
			flush(i)
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := s[i-1]
		boundary := false
		switch {
		case isASCIILower(prev) && isASCIIUpper(c):
			boundary = true
		case isASCIIUpper(prev) && isASCIIUpper(c) && i+1 < len(s) && isASCIILower(s[i+1]):
			boundary = true
		case isASCIILetter(prev) && isASCIIDigit(c):
			boundary = true
		case isASCIIDigit(prev) && isASCIILetter(c):
			boundary = true
		}
		if boundary {
			flush(i)
			start = i
		}
	}
	flush(len(s))
	return out
}

func isASCIIUpper(b byte) bool  { return b >= 'A' && b <= 'Z' }
func isASCIILower(b byte) bool  { return b >= 'a' && b <= 'z' }
func isASCIIDigit(b byte) bool  { return b >= '0' && b <= '9' }
func isASCIILetter(b byte) bool { return isASCIIUpper(b) || isASCIILower(b) }
func isASCIIAlnum(b byte) bool  { return isASCIILetter(b) || isASCIIDigit(b) }

func isPlaceholderEnvValue(val string) bool {
	if isPureInterpolationExpr(val) {
		return true
	}
	if reEnvPlaceholder.MatchString(val) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(val))
	switch lower {
	case "placeholder", "redacted", "dummy", "sample", "none", "null", "todo", "tbd":
		return true
	}
	if (strings.Contains(lower, "_your_") || strings.Contains(lower, "-your_") || strings.HasPrefix(lower, "your_") || strings.HasPrefix(lower, "your-")) && strings.HasSuffix(lower, "_here") {
		return true
	}
	for _, pfx := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "xoxr-"} {
		if strings.HasPrefix(lower, pfx) {
			rest := lower[len(pfx):]
			if rest != "" && allSameByte(rest, 'x', '0', '*', '.') {
				return true
			}
		}
	}
	return false
}

func allSameByte(s string, allowed ...byte) bool {
	if s == "" {
		return false
	}
	first := s[0]
	okChar := false
	for _, a := range allowed {
		if first == a {
			okChar = true
			break
		}
	}
	if !okChar {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] != first {
			return false
		}
	}
	return true
}

// IsCredentialScrub reports whether scrub represents a strict credential, key,
// external literal, or AI attribution check that cannot be bypassed by policy.denylist_ignore.
func IsCredentialScrub(scrub string) bool {
	switch scrub {
	case "credential-prefix", "private-key", "credential-line", "ai-attribution", ScrubLiteral:
		return true
	default:
		return false
	}
}

// ValidateIgnorePattern validates and normalizes a repo-relative denylist_ignore pattern.
// Catch-all patterns (*, **, ., etc.) and non-relative / backslash paths are rejected.
func ValidateIgnorePattern(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("empty pattern")
	}
	if strings.ContainsRune(trimmed, '\\') {
		return "", fmt.Errorf("denylist_ignore pattern %q must use POSIX '/' separators", raw)
	}
	if strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("denylist_ignore pattern %q must be repository-relative", raw)
	}
	hadTrailingSlash := strings.HasSuffix(trimmed, "/")
	cleaned := path.Clean(trimmed)
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("denylist_ignore pattern %q must stay within repository root", raw)
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return "", fmt.Errorf("denylist_ignore pattern %q cannot contain '..'", raw)
		}
	}
	if hadTrailingSlash {
		cleaned += "/**"
	}
	parts := strings.Split(cleaned, "/")
	allWildcard := true
	for _, seg := range parts {
		if seg != "*" && seg != "**" {
			allWildcard = false
			break
		}
	}
	if allWildcard {
		return "", fmt.Errorf("catch-all denylist_ignore pattern %q is not permitted", raw)
	}
	return cleaned, nil
}

// ExpandLocalSkillIgnorePatterns returns patterns plus projected-skill copies for any
// normalized ".opskit/local-skills/<rest>" entry across skillPrefixes. Every expanded
// pattern is validated through ValidateIgnorePattern.
func ExpandLocalSkillIgnorePatterns(patterns, skillPrefixes []string) []string {
	if len(patterns) == 0 {
		return nil
	}
	const localSkillsPrefix = ".opskit/local-skills/"
	out := make([]string, 0, len(patterns))
	seen := make(map[string]struct{}, len(patterns))
	add := func(p string) {
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}

	normPrefixes := make([]string, 0, len(skillPrefixes))
	for _, rawPfx := range skillPrefixes {
		p := strings.TrimSpace(rawPfx)
		if p == "" || strings.ContainsRune(p, '\\') || strings.HasPrefix(p, "/") {
			continue
		}
		cleaned := path.Clean(p)
		if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			continue
		}
		normPrefixes = append(normPrefixes, cleaned+"/")
	}

	for _, raw := range patterns {
		add(raw)
		if norm, err := ValidateIgnorePattern(raw); err == nil {
			seen[norm] = struct{}{}
		}
	}
	for _, raw := range patterns {
		norm, err := ValidateIgnorePattern(raw)
		if err != nil || !strings.HasPrefix(norm, localSkillsPrefix) {
			continue
		}
		rest := strings.TrimPrefix(norm, localSkillsPrefix)
		if rest == "" {
			continue
		}
		for _, pfx := range normPrefixes {
			expanded, err := ValidateIgnorePattern(pfx + rest)
			if err != nil {
				continue
			}
			add(expanded)
		}
	}
	return out
}

// MatchIgnorePath reports whether repo-relative path rel matches any validated pattern in patterns.
func MatchIgnorePath(rel string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	normRel := path.Clean(filepath.ToSlash(strings.TrimSpace(rel)))
	normRel = strings.TrimPrefix(normRel, "./")
	if normRel == "" || normRel == "." || strings.HasPrefix(normRel, "../") {
		return false
	}
	relParts := strings.Split(normRel, "/")
	for _, rawPat := range patterns {
		pat, err := ValidateIgnorePattern(rawPat)
		if err != nil {
			continue
		}
		if normRel == pat {
			return true
		}
		if matchPatternSegments(relParts, strings.Split(pat, "/")) {
			return true
		}
	}
	return false
}

func matchPatternSegments(relParts, patParts []string) bool {
	if len(patParts) == 0 {
		return len(relParts) == 0
	}
	if patParts[0] == "**" {
		if len(patParts) == 1 {
			return true
		}
		for i := 0; i <= len(relParts); i++ {
			if matchPatternSegments(relParts[i:], patParts[1:]) {
				return true
			}
		}
		return false
	}
	if len(relParts) == 0 {
		return false
	}
	ok, err := path.Match(patParts[0], relParts[0])
	if err != nil || !ok {
		return false
	}
	return matchPatternSegments(relParts[1:], patParts[1:])
}

func extractEnvExampleValue(rest string) string {
	trimmed := strings.TrimLeft(rest, " \t")
	if len(trimmed) > 0 && (trimmed[0] == '"' || trimmed[0] == '\'') {
		if qVal, _, ok := scanQuotedLiteral(trimmed, 0); ok {
			return strings.TrimSpace(qVal)
		}
	}
	return stripMatchingQuotes(strings.TrimSpace(stripInlineHashComment(rest)))
}

func stripInlineHashComment(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func extractShellEnvAssignments(cand string) [][2]string {
	var out [][2]string
	var outerQuote byte
	i := 0
	for i < len(cand) {
		for i < len(cand) && isShellSepOrSpace(cand[i]) {
			i++
		}
		if i >= len(cand) {
			break
		}
		if outerQuote == 0 {
			if cand[i] == '#' {
				break
			}
			if cand[i] == '"' || cand[i] == '\'' || cand[i] == '`' {
				outerQuote = cand[i]
				i++
				continue
			}
		} else {
			if outerQuote == '"' && cand[i] == '\\' && i+1 < len(cand) {
				i += 2
				continue
			}
			if cand[i] == outerQuote {
				outerQuote = 0
				i++
				continue
			}
		}
		if loc := reEnvAssign.FindStringIndex(cand[i:]); loc != nil && loc[0] == 0 {
			name := cand[i : i+loc[1]-1]
			val, next, closedOuter := scanShellValue(cand, i+loc[1], outerQuote)
			out = append(out, [2]string{name, val})
			i = next
			if closedOuter {
				outerQuote = 0
			}
			continue
		}
		for i < len(cand) && !isShellSepOrSpace(cand[i]) {
			if outerQuote != 0 {
				if outerQuote == '"' && cand[i] == '\\' && i+1 < len(cand) {
					i += 2
					continue
				}
				if cand[i] == outerQuote {
					outerQuote = 0
					i++
					break
				}
			} else if cand[i] == '"' || cand[i] == '\'' || cand[i] == '`' {
				outerQuote = cand[i]
				i++
				break
			}
			i++
		}
	}
	return out
}

func isShellSepOrSpace(b byte) bool {
	switch b {
	case ' ', '\t', ';', '&', '|', '(', ')':
		return true
	}
	return false
}

func scanShellValue(s string, start int, outerQuote byte) (string, int, bool) {
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') && s[start] != outerQuote {
		start++
	}
	if outerQuote != 0 && start < len(s) && s[start] == outerQuote {
		return "", start + 1, true
	}
	if start >= len(s) {
		return "", start, false
	}
	var b strings.Builder
	i := start
	for i < len(s) && !isShellSepOrSpace(s[i]) {
		if outerQuote != 0 && s[i] == outerQuote {
			return strings.TrimSpace(b.String()), i + 1, true
		}
		if isInterpolationStart(s, i) {
			if _, end, ok := matchBalancedInterpolation(s, i); ok {
				b.WriteString(s[i:end])
				i = end
				continue
			}
		}
		if (s[i] == '"' || s[i] == '\'') && (outerQuote == 0 || s[i] != outerQuote) {
			q := s[i]
			var inner strings.Builder
			closedInner := false
			j := i + 1
			for j < len(s) {
				if outerQuote != 0 && s[j] == outerQuote {
					b.WriteString(inner.String())
					return strings.TrimSpace(b.String()), j + 1, true
				}
				if q == '"' && s[j] == '\\' && j+1 < len(s) {
					next := s[j+1]
					if next == '"' || next == '\\' {
						inner.WriteByte(next)
					} else {
						inner.WriteByte('\\')
						inner.WriteByte(next)
					}
					j += 2
					continue
				}
				if q == '"' && isInterpolationStart(s, j) {
					if _, end, ok := matchBalancedInterpolation(s, j); ok {
						inner.WriteString(s[j:end])
						j = end
						continue
					}
				}
				if s[j] == q {
					b.WriteString(inner.String())
					i = j + 1
					closedInner = true
					break
				}
				inner.WriteByte(s[j])
				j++
			}
			if closedInner {
				continue
			}
			b.WriteString(inner.String())
			i = len(s)
			break
		}
		if outerQuote == '"' && s[i] == '\\' && i+1 < len(s) && s[i+1] == '"' {
			var inner strings.Builder
			closedEsc := false
			j := i + 2
			for j < len(s) {
				if s[j] == '\\' && j+1 < len(s) && s[j+1] == '"' {
					b.WriteString(inner.String())
					i = j + 2
					closedEsc = true
					break
				}
				if s[j] == '"' {
					b.WriteString(inner.String())
					return strings.TrimSpace(b.String()), j + 1, true
				}
				if s[j] == '\\' && j+1 < len(s) {
					inner.WriteByte(s[j+1])
					j += 2
					continue
				}
				inner.WriteByte(s[j])
				j++
			}
			if closedEsc {
				continue
			}
			b.WriteString(inner.String())
			i = len(s)
			break
		}
		if s[i] == '\\' && i+1 < len(s) {
			b.WriteByte(s[i+1])
			i += 2
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return strings.TrimSpace(b.String()), i, false
}

func scanQuotedLiteral(s string, start int) (string, int, bool) {
	if start >= len(s) {
		return "", start, false
	}
	q := s[start]
	if q == '\'' {
		if end := strings.IndexByte(s[start+1:], '\''); end >= 0 {
			return s[start+1 : start+1+end], start + 1 + end + 1, true
		}
		return "", len(s), false
	}
	if q != '"' {
		return "", start, false
	}
	var b strings.Builder
	for i := start + 1; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '"' || next == '\\' {
				b.WriteByte(next)
			} else {
				b.WriteByte('\\')
				b.WriteByte(next)
			}
			i++
			continue
		}
		if isInterpolationStart(s, i) {
			if _, end, ok := matchBalancedInterpolation(s, i); ok {
				b.WriteString(s[i:end])
				i = end - 1
				continue
			}
		}
		if s[i] == '"' {
			return b.String(), i + 1, true
		}
		b.WriteByte(s[i])
	}
	return "", len(s), false
}

func stripMatchingQuotes(v string) string {
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	return v
}

func isUUID(s string) bool {
	return len(s) == 36 && reUUID.MatchString(s)
}

func envValueLooksLikeKey(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || isUUID(trimmed) || isPathShaped(trimmed) {
		return false
	}
	if reURLUserInfo.MatchString(trimmed) {
		return true
	}
	if reSchemeURL.MatchString(trimmed) {
		return reEnvKeyPrefix.MatchString(trimmed)
	}
	if reEnvKeyPrefix.MatchString(trimmed) {
		return true
	}
	for _, run := range reEnvKeyRun.FindAllString(trimmed, -1) {
		if isUUID(run) {
			continue
		}
		if redact.IsPlausibleSecretToken(run) {
			return true
		}
	}
	return false
}

func isPathShaped(val string) bool {
	if strings.ContainsAny(val, "+= \t\r\n") {
		return false
	}
	for _, prefix := range []string{"$HOME/", "${HOME}/"} {
		if strings.HasPrefix(val, prefix) {
			return len(val) > len(prefix)
		}
	}
	for _, prefix := range []string{"/", "./", "~/"} {
		if strings.HasPrefix(val, prefix) {
			rest := val[len(prefix):]
			return strings.Contains(rest, "/")
		}
	}
	return false
}

const maxInterpDepth = 16

func isInterpolationStart(s string, i int) bool {
	if i+1 >= len(s) {
		return false
	}
	return (s[i] == '#' && s[i+1] == '{') ||
		(s[i] == '$' && (s[i+1] == '{' || s[i+1] == '('))
}

func matchBalancedInterpolation(s string, start int) (string, int, bool) {
	return matchBalancedInterpolationDepth(s, start, 0)
}

func matchBalancedInterpolationDepth(s string, start, recDepth int) (string, int, bool) {
	if start+2 > len(s) || recDepth > maxInterpDepth {
		return "", start, false
	}
	var open, closeCh byte
	switch {
	case (s[start] == '#' || s[start] == '$') && s[start+1] == '{':
		open, closeCh = '{', '}'
	case s[start] == '$' && s[start+1] == '(':
		open, closeCh = '(', ')'
	default:
		return "", start, false
	}
	depth := 1
	var quote byte
	for i := start + 2; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if quote != '\'' && c == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if quote == '"' && isInterpolationStart(s, i) {
				if _, end, ok := matchBalancedInterpolationDepth(s, i, recDepth+1); ok {
					i = end - 1
					continue
				}
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if isInterpolationStart(s, i) {
			if _, end, ok := matchBalancedInterpolationDepth(s, i, recDepth+1); ok {
				i = end - 1
				continue
			}
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			continue
		}
		if c == open {
			depth++
		} else if c == closeCh {
			depth--
			if depth == 0 {
				return s[start+2 : i], i + 1, true
			}
		}
	}
	return "", len(s), false
}

func isPureInterpolationExpr(val string) bool {
	return isPureInterpolationExprDepth(val, 0)
}

func isPureInterpolationExprDepth(val string, depth int) bool {
	if depth > maxInterpDepth {
		return false
	}
	trimmed := strings.TrimRight(strings.TrimSpace(val), ",.:;]")
	inner, end, ok := matchBalancedInterpolationDepth(trimmed, 0, depth)
	if !ok || end != len(trimmed) {
		return false
	}
	inner = strings.TrimSpace(inner)
	if inner == "" {
		return false
	}
	if len(redact.ScanCredentials(inner)) > 0 || reURLUserInfo.MatchString(inner) {
		return false
	}
	if strings.HasPrefix(trimmed, "${") {
		if param, word, hasOp := splitShellParamExpansion(inner); hasOp {
			if !interpUnquotedTokenSafe(param) {
				return false
			}
			return shellParamDefaultSafe(word, depth+1)
		}
	}
	return interpBodySafe(inner, depth+1)
}

func splitShellParamExpansion(inner string) (string, string, bool) {
	i := 0
	for i < len(inner) {
		c := inner[i]
		if i == 0 {
			if !isASCIILetter(c) && c != '_' {
				return "", "", false
			}
		} else if !isASCIIAlnum(c) && c != '_' {
			break
		}
		i++
	}
	if i == 0 || i >= len(inner) {
		return "", "", false
	}
	switch inner[i] {
	case ':':
		if i+1 < len(inner) {
			switch inner[i+1] {
			case '-', '=', '?', '+':
				return inner[:i], inner[i+2:], true
			}
		}
	case '-', '=', '?', '+':
		return inner[:i], inner[i+1:], true
	}
	return "", "", false
}

func shellParamDefaultSafe(word string, depth int) bool {
	trimmed := strings.TrimSpace(word)
	if trimmed == "" {
		return true
	}
	if isPureInterpolationExprDepth(trimmed, depth) {
		return true
	}
	if reEnvPlaceholder.MatchString(trimmed) {
		return true
	}
	if len(redact.ScanCredentials(trimmed)) > 0 || reURLUserInfo.MatchString(trimmed) {
		return false
	}
	if len(trimmed) >= 2 && trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'' && strings.IndexByte(trimmed[1:len(trimmed)-1], '\'') < 0 {
		return !envValueLooksLikeKey(trimmed[1 : len(trimmed)-1])
	}
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		if lit, end, ok := scanDoubleQuotedInterp(trimmed, 0, depth); ok && end == len(trimmed) {
			return !envValueLooksLikeKey(lit)
		}
		return false
	}
	if strings.Contains(trimmed, "$(") || strings.Contains(trimmed, "${") {
		return interpBodySafe(trimmed, depth)
	}
	return !envValueLooksLikeKey(trimmed)
}

func scanDoubleQuotedInterp(s string, start, depth int) (string, int, bool) {
	if start >= len(s) || s[start] != '"' || depth > maxInterpDepth {
		return "", start, false
	}
	var lit strings.Builder
	for i := start + 1; i < len(s); {
		c := s[i]
		if c == '\\' && i+1 < len(s) {
			next := s[i+1]
			if next == '"' || next == '\\' {
				lit.WriteByte(next)
			} else {
				lit.WriteByte('\\')
				lit.WriteByte(next)
			}
			i += 2
			continue
		}
		if isInterpolationStart(s, i) {
			_, end, ok := matchBalancedInterpolationDepth(s, i, depth)
			if !ok || !isPureInterpolationExprDepth(s[i:end], depth+1) {
				return "", end, false
			}
			if lit.Len() > 0 {
				lit.WriteByte(' ')
			}
			i = end
			continue
		}
		if c == '"' {
			return lit.String(), i + 1, true
		}
		lit.WriteByte(c)
		i++
	}
	return "", len(s), false
}

func interpBodySafe(body string, depth int) bool {
	if depth > maxInterpDepth {
		return false
	}
	if len(redact.ScanCredentials(body)) > 0 || reURLUserInfo.MatchString(body) {
		return false
	}

	var wordBuf strings.Builder
	wordHasQuote := false
	flushWord := func() bool {
		if wordBuf.Len() == 0 {
			wordHasQuote = false
			return true
		}
		word := wordBuf.String()
		hasQuote := wordHasQuote
		wordBuf.Reset()
		wordHasQuote = false
		if hasQuote {
			return interpWordWithQuoteSafe(word)
		}
		return interpUnquotedWordSafe(word)
	}

	for i := 0; i < len(body); {
		c := body[i]
		if isShellSepOrSpace(c) {
			if !flushWord() {
				return false
			}
			i++
			continue
		}
		if isInterpolationStart(body, i) {
			_, end, ok := matchBalancedInterpolationDepth(body, i, depth)
			if !ok || !isPureInterpolationExprDepth(body[i:end], depth+1) {
				return false
			}
			if !flushWord() {
				return false
			}
			i = end
			continue
		}
		switch c {
		case '\\':
			if i+1 < len(body) {
				wordBuf.WriteByte(body[i+1])
				i += 2
				continue
			}
			wordBuf.WriteByte(c)
			i++
		case '\'':
			end := strings.IndexByte(body[i+1:], '\'')
			if end < 0 {
				return false
			}
			lit := body[i+1 : i+1+end]
			if envValueLooksLikeKey(lit) {
				return false
			}
			wordBuf.WriteString(lit)
			wordHasQuote = true
			i += end + 2
		case '"':
			lit, next, ok := scanDoubleQuotedInterp(body, i, depth)
			if !ok || envValueLooksLikeKey(lit) {
				return false
			}
			if lit != "" {
				wordBuf.WriteString(lit)
				wordHasQuote = true
			} else if !flushWord() {
				return false
			}
			i = next
		case '`':
			end := strings.IndexByte(body[i+1:], '`')
			if end < 0 {
				return false
			}
			if !interpBodySafe(body[i+1:i+1+end], depth+1) {
				return false
			}
			if !flushWord() {
				return false
			}
			i += end + 2
		default:
			wordBuf.WriteByte(c)
			i++
		}
	}
	return flushWord()
}

func interpWordWithQuoteSafe(word string) bool {
	if idx := strings.IndexByte(word, '='); idx > 0 && idx+1 < len(word) {
		lhs, rhs := word[:idx], word[idx+1:]
		if (isPathShaped(rhs) || isUUID(rhs)) && !envValueLooksLikeKey(lhs) {
			return true
		}
	}
	return !envValueLooksLikeKey(word)
}

func interpUnquotedWordSafe(word string) bool {
	if isUUID(word) || isPathShaped(word) {
		return true
	}
	if reSchemeURL.MatchString(word) {
		return !reURLUserInfo.MatchString(word) && !reEnvKeyPrefix.MatchString(word)
	}
	if idx := strings.IndexByte(word, '='); idx > 0 && idx+1 < len(word) {
		lhs, rhs := word[:idx], word[idx+1:]
		if (isPathShaped(rhs) || isUUID(rhs)) && interpUnquotedWordSafe(lhs) {
			return true
		}
	}
	for _, run := range reEnvKeyRun.FindAllString(word, -1) {
		if !interpUnquotedTokenSafe(run) {
			return false
		}
	}
	return true
}

func interpUnquotedTokenSafe(run string) bool {
	if isUUID(run) || isPathShaped(run) {
		return true
	}
	if reEnvKeyPrefix.MatchString(run) {
		return false
	}
	if redact.IsPlausibleSecretToken(run) && !looksLikeCodeIdentifier(run) {
		return false
	}
	return true
}

func looksLikeCodeIdentifier(tok string) bool {
	if len(tok) == 0 || !(isASCIILetter(tok[0]) || tok[0] == '_') {
		return false
	}
	digits := 0
	hasUpper, hasLower, hasUnderscore := false, false, false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case isASCIIUpper(c):
			hasUpper = true
		case isASCIILower(c):
			hasLower = true
		case isASCIIDigit(c):
			digits++
		case c == '_':
			hasUnderscore = true
		default:
			return false
		}
	}
	if hasUpper && !hasLower && hasUnderscore {
		if digits*3 >= len(tok) {
			return false
		}
		alphaSegs := 0
		for _, seg := range splitIdentifierSegments(tok) {
			if len(seg) >= 2 && isASCIILetter(seg[0]) {
				alphaSegs++
			}
		}
		return alphaSegs >= 2
	}
	if digits > 1 {
		return false
	}
	segs := splitIdentifierSegments(tok)
	var alphaSegs []string
	for _, seg := range segs {
		if len(seg) > 0 && isASCIILetter(seg[0]) {
			alphaSegs = append(alphaSegs, seg)
		}
	}
	if len(alphaSegs) == 0 {
		return false
	}
	totalChars := 0
	longChars := 0
	shortSegs := 0
	maxLen := 0
	for _, seg := range alphaSegs {
		n := len(seg)
		totalChars += n
		if n >= 4 {
			longChars += n
		}
		if n <= 2 {
			shortSegs++
		}
		if n > maxLen {
			maxLen = n
		}
	}
	return maxLen >= 5 &&
		totalChars >= len(alphaSegs)*4 &&
		shortSegs*10 <= len(alphaSegs)*3 &&
		longChars*10 >= totalChars*6
}
