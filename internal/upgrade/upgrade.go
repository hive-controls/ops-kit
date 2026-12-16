package upgrade

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultOwner      = "hive-controls"
	DefaultRepo       = "ops-kit"
	DefaultAPIBaseURL = "https://api.github.com"

	defaultMaxChecksumBytes int64 = 1 * 1024 * 1024
	defaultMaxMetadataBytes int64 = 4 * 1024 * 1024
	defaultMaxArchiveBytes  int64 = 256 * 1024 * 1024
	defaultHTTPTimeout            = 60 * time.Second
)

var defaultAllowedHosts = map[string]bool{
	"api.github.com":                       true,
	"github.com":                           true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
}

var (
	// ErrUntrustedHost is returned when a URL or HTTP redirect targets a non-pinned host.
	ErrUntrustedHost = errors.New("untrusted release host")
	// ErrDowngradeRefused is returned when an upgrade would silently downgrade without --version.
	ErrDowngradeRefused = errors.New("silent downgrade refused (pass --version to pin an older release)")
	// ErrPrereleaseRefused is returned when an implicit release resolves to a prerelease without --pre.
	ErrPrereleaseRefused = errors.New("prerelease refused without --pre or explicit --version")
	// ErrChecksumMismatch is returned when an archive fails SHA-256 verification prior to extraction.
	ErrChecksumMismatch = errors.New("archive SHA-256 checksum mismatch")
	// ErrChecksumMissing is returned when checksums.txt lacks an entry for the target archive.
	ErrChecksumMissing = errors.New("archive checksum missing from checksums.txt")
	// ErrNoReleaseFound is returned when GitHub Releases has no eligible release.
	ErrNoReleaseFound = errors.New("no matching release found")
	// ErrUnsupportedTarget is returned when OS/arch is not in the GoReleaser release matrix.
	ErrUnsupportedTarget = errors.New("unsupported OS/architecture target")
)

// Semver represents a parsed Semantic Version 2.0.0 tag.
type Semver struct {
	Major int
	Minor int
	Patch int
	Pre   string
	Build string
	Raw   string
}

// ParseSemver parses a tag like "v0.1.0", "0.1.0-rc1", or "v1.2.3-rc.1+meta"
// following strict SemVer 2.0.0 syntax. Returns (zero, false) for dev builds
// such as "dev", "none", bare commit hashes, "-dirty", or git-describe suffixes.
func ParseSemver(raw string) (Semver, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Semver{}, false
	}
	orig := s
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	build := ""
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build = s[idx+1:]
		if !isValidIdentList(build) {
			return Semver{}, false
		}
		s = s[:idx]
	}
	pre := ""
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
		if pre == "" || pre == "dirty" || strings.HasSuffix(pre, "-dirty") || isGitDescribeSuffix(pre) {
			return Semver{}, false
		}
		if !isValidIdentList(pre) {
			return Semver{}, false
		}
		for _, seg := range strings.Split(pre, ".") {
			if isAllDigits(seg) {
				if _, err := parseStrictUint(seg); err != nil {
					return Semver{}, false
				}
			}
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Semver{}, false
	}
	maj, err := parseStrictUint(parts[0])
	if err != nil {
		return Semver{}, false
	}
	minV, err := parseStrictUint(parts[1])
	if err != nil {
		return Semver{}, false
	}
	pat, err := parseStrictUint(parts[2])
	if err != nil {
		return Semver{}, false
	}
	return Semver{
		Major: maj,
		Minor: minV,
		Patch: pat,
		Pre:   pre,
		Build: build,
		Raw:   orig,
	}, true
}

// IsReleaseBuild reports whether version is the stamp of a tagged release build
// (for example "v0.1.0" or "v0.1.0-rc1"): the exact condition under which
// ParseSemver accepts it. An unstamped "dev" build, a git-describe build past a
// tag ("v0.1.0-rc1-4-g283bfbd"), a "-dirty" tree, a bare commit hash and a
// GoReleaser snapshot ("0.1.1-SNAPSHOT-283bfbd", whose stamp .goreleaser.yaml
// pins) are not release builds. This is the single definition; callers must not
// re-parse.
func IsReleaseBuild(version string) bool {
	v, ok := ParseSemver(version)
	if !ok {
		return false
	}
	for _, id := range strings.FieldsFunc(v.Pre, func(r rune) bool { return r == '.' || r == '-' }) {
		if id == SnapshotIdentifier {
			return false
		}
	}
	return true
}

// SnapshotIdentifier is the pre-release identifier .goreleaser.yaml's
// snapshot.version_template writes into a snapshot stamp.
const SnapshotIdentifier = "SNAPSHOT"

func parseStrictUint(s string) (int, error) {
	if !isAllDigits(s) {
		return 0, errors.New("non-digit")
	}
	if len(s) > 1 && s[0] == '0' {
		return 0, errors.New("leading zero")
	}
	return strconv.Atoi(s)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidIdentList(s string) bool {
	if s == "" {
		return false
	}
	for _, seg := range strings.Split(s, ".") {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-') {
				return false
			}
		}
	}
	return true
}

func isGitDescribeSuffix(pre string) bool {
	lastDash := strings.LastIndexByte(pre, '-')
	if lastDash <= 0 || lastDash+2 >= len(pre) {
		return false
	}
	hashPart := pre[lastDash+1:]
	if hashPart[0] != 'g' || len(hashPart) < 5 {
		return false
	}
	for i := 1; i < len(hashPart); i++ {
		c := hashPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	prefix := pre[:lastDash]
	if prevDash := strings.LastIndexByte(prefix, '-'); prevDash >= 0 {
		prefix = prefix[prevDash+1:]
	}
	return isAllDigits(prefix)
}

// IsNewerSemver reports whether latest is a valid semantic version strictly greater
// than current. Returns false when either version is empty, "dev", a non-semver
// commit SHA, a git-describe dirty/post-tag build, or when current >= latest.
func IsNewerSemver(current, latest string) bool {
	cur, okCur := ParseSemver(current)
	lat, okLat := ParseSemver(latest)
	if !okCur || !okLat {
		return false
	}
	return CompareSemver(cur, lat) < 0
}

// CompareSemver returns -1 if a < b, 0 if a == b, and +1 if a > b per SemVer 2.0.0 precedence.
func CompareSemver(a, b Semver) int {
	if a.Major != b.Major {
		return cmpInt(a.Major, b.Major)
	}
	if a.Minor != b.Minor {
		return cmpInt(a.Minor, b.Minor)
	}
	if a.Patch != b.Patch {
		return cmpInt(a.Patch, b.Patch)
	}
	if a.Pre == "" && b.Pre == "" {
		return 0
	}
	if a.Pre == "" {
		return 1
	}
	if b.Pre == "" {
		return -1
	}
	aParts := strings.Split(a.Pre, ".")
	bParts := strings.Split(b.Pre, ".")
	limit := len(aParts)
	if len(bParts) < limit {
		limit = len(bParts)
	}
	for i := 0; i < limit; i++ {
		if aParts[i] == bParts[i] {
			continue
		}
		aNum, aErr := parseStrictUint(aParts[i])
		bNum, bErr := parseStrictUint(bParts[i])
		switch {
		case aErr == nil && bErr == nil:
			return cmpInt(aNum, bNum)
		case aErr == nil && bErr != nil:
			return -1
		case aErr != nil && bErr == nil:
			return 1
		default:
			if aParts[i] < bParts[i] {
				return -1
			}
			return 1
		}
	}
	return cmpInt(len(aParts), len(bParts))
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

// ReleaseAsset describes an asset attached to a GitHub release.
type ReleaseAsset struct {
	URL                string `json:"url"`
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

// Release models the subset of GitHub Release API fields needed by the updater.
type Release struct {
	TagName    string         `json:"tag_name"`
	Name       string         `json:"name"`
	Body       string         `json:"body"`
	Prerelease bool           `json:"prerelease"`
	Draft      bool           `json:"draft"`
	Assets     []ReleaseAsset `json:"assets"`
}

// CheckResult reports release availability and installation context without modifying disk.
type CheckResult struct {
	CurrentVersion    string          `json:"current_version"`
	CurrentIsDev      bool            `json:"current_is_dev"`
	TargetVersion     string          `json:"target_version"`
	UpdateAvailable   bool            `json:"update_available"`
	IsPrerelease      bool            `json:"is_prerelease"`
	DowngradeBlocked  bool            `json:"downgrade_blocked,omitempty"`
	PrereleaseBlocked bool            `json:"prerelease_blocked,omitempty"`
	Changelog         string          `json:"changelog"`
	ArchiveName       string          `json:"archive_name"`
	Location          InstallLocation `json:"-"`
	Release           Release         `json:"-"`
}

// ApplyResult summarizes a completed self-upgrade and post-upgrade child executions.
type ApplyResult struct {
	CheckResult
	Applied         bool   `json:"applied"`
	DaemonRestarted bool   `json:"daemon_restarted"`
	DaemonOutput    string `json:"daemon_output,omitempty"`
	SyncOutput      string `json:"sync_output,omitempty"`
}

// Options configures Check and Apply behavior.
type Options struct {
	CurrentVersion string
	TargetVersion  string
	IncludePre     bool
	Token          string
	GOOS           string
	GOARCH         string
	WorkDir        string
	LookupEnv      func(string) (string, bool)
	Location       *InstallLocation
	LocationOpts   LocationOptions

	// Unexported test hooks (only used inside package upgrade unit tests).
	apiBaseURL      string
	allowedHosts    map[string]bool
	allowHTTP       bool
	transport       http.RoundTripper
	maxArchiveBytes int64
	maxBinaryBytes  int64
	execChild       func(ctx context.Context, workDir, bin string, args ...string) ([]byte, error)
	swapFn          func(stagedPath, targetPath string) error
}

// ArchiveName builds the GoReleaser archive filename for tag, goos, and goarch.
func ArchiveName(tag, goos, goarch string) (string, error) {
	cleanOS := strings.ToLower(strings.TrimSpace(goos))
	cleanArch := strings.ToLower(strings.TrimSpace(goarch))
	switch cleanOS {
	case "darwin", "linux":
		if cleanArch != "amd64" && cleanArch != "arm64" {
			return "", fmt.Errorf("%w: %s/%s", ErrUnsupportedTarget, cleanOS, cleanArch)
		}
	case "windows":
		if cleanArch != "amd64" {
			return "", fmt.Errorf("%w: %s/%s", ErrUnsupportedTarget, cleanOS, cleanArch)
		}
	default:
		return "", fmt.Errorf("%w: %s/%s", ErrUnsupportedTarget, cleanOS, cleanArch)
	}

	trimmedTag := strings.Trim(tag, " ")
	ver := strings.TrimPrefix(trimmedTag, "v")
	if ver == "" {
		return "", fmt.Errorf("empty release tag %q", tag)
	}
	if err := validateSafeTagComponent(ver); err != nil {
		return "", fmt.Errorf("unsafe release tag %q: %w", tag, err)
	}
	ext := ".tar.gz"
	if cleanOS == "windows" {
		ext = ".zip"
	}
	return fmt.Sprintf("opskit_%s_%s_%s%s", ver, cleanOS, cleanArch, ext), nil
}

func validateSafeTagComponent(s string) error {
	if s == "" {
		return errors.New("empty tag")
	}
	if strings.Contains(s, "/") || strings.Contains(s, `\`) || strings.Contains(s, "..") {
		return errors.New("path separator or traversal sequence disallowed")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c == 0x7f {
			return errors.New("control, whitespace, or NUL character disallowed")
		}
	}
	return nil
}

// ParseChecksums parses GoReleaser checksums.txt ("<sha256>  <filename>") into a map.
func ParseChecksums(data []byte) (map[string]string, error) {
	out := make(map[string]string)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("malformed checksums.txt line %q", line)
		}
		digest := strings.ToLower(fields[0])
		if len(digest) != 64 || !isHexString(digest) {
			return nil, fmt.Errorf("invalid SHA-256 digest %q in checksums.txt", fields[0])
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		if prev, exists := out[name]; exists && prev != digest {
			return nil, fmt.Errorf("conflicting checksum entries for %q", name)
		}
		out[name] = digest
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan checksums.txt: %w", err)
	}
	return out, nil
}

func isHexString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		isDigit := c >= '0' && c <= '9'
		isLowerHex := c >= 'a' && c <= 'f'
		if !isDigit && !isLowerHex {
			return false
		}
	}
	return true
}

// Check queries GitHub Releases and evaluates upgrade availability without modifying disk.
func Check(ctx context.Context, opts Options) (CheckResult, error) {
	opts = normalizeOptions(opts)
	loc, err := resolveLocation(opts)
	if err != nil {
		return CheckResult{}, err
	}

	client := newPinnedHTTPClient(opts)
	rel, err := resolveTargetRelease(ctx, client, opts)
	if err != nil {
		return CheckResult{}, err
	}

	archiveName, err := ArchiveName(rel.TagName, opts.GOOS, opts.GOARCH)
	if err != nil {
		return CheckResult{}, err
	}

	curSem, curOK := ParseSemver(opts.CurrentVersion)
	tgtSem, tgtOK := ParseSemver(rel.TagName)
	isPre := rel.Prerelease || (tgtOK && tgtSem.Pre != "")

	res := CheckResult{
		CurrentVersion: opts.CurrentVersion,
		CurrentIsDev:   !curOK,
		TargetVersion:  rel.TagName,
		IsPrerelease:   isPre,
		Changelog:      rel.Body,
		ArchiveName:    archiveName,
		Location:       loc,
		Release:        rel,
	}

	if isPre && !opts.IncludePre && strings.TrimSpace(opts.TargetVersion) == "" {
		res.PrereleaseBlocked = true
		return res, fmt.Errorf("%w: %s", ErrPrereleaseRefused, rel.TagName)
	}

	if !curOK {
		res.UpdateAvailable = true
		return res, nil
	}
	if !tgtOK {
		res.UpdateAvailable = opts.CurrentVersion != rel.TagName
		return res, nil
	}

	cmp := CompareSemver(tgtSem, curSem)
	switch {
	case cmp > 0:
		res.UpdateAvailable = true
	case cmp == 0:
		res.UpdateAvailable = false
	default:
		if strings.TrimSpace(opts.TargetVersion) != "" {
			res.UpdateAvailable = true
		} else {
			res.UpdateAvailable = false
			res.DowngradeBlocked = true
		}
	}
	return res, nil
}

// Apply downloads checksums.txt and the target archive, verifies SHA-256 BEFORE extraction,
// extracts only the opskit binary into an adjacent staging file, swaps atomically, and executes
// the newly installed binary for `daemon restart --if-installed` and `sync`.
func Apply(ctx context.Context, opts Options) (ApplyResult, error) {
	opts = normalizeOptions(opts)
	loc, err := resolveLocation(opts)
	if err != nil {
		return ApplyResult{}, err
	}
	if loc.ManagedBy != PkgMgrNone {
		return ApplyResult{
			CheckResult: CheckResult{
				CurrentVersion: opts.CurrentVersion,
				Location:       loc,
			},
		}, fmt.Errorf("%w (%s): run %q instead", ErrPackageManagerManaged, loc.ManagedBy, loc.Advice)
	}
	opts.Location = &loc

	chk, err := Check(ctx, opts)
	if err != nil {
		return ApplyResult{CheckResult: chk}, err
	}
	return ApplyWithCheck(ctx, opts, chk)
}

// ApplyWithCheck executes the verified upgrade using a previously resolved CheckResult,
// avoiding a duplicate GitHub Releases API metadata query.
func ApplyWithCheck(ctx context.Context, opts Options, chk CheckResult) (ApplyResult, error) {
	opts = normalizeOptions(opts)
	if chk.Location.TargetPath == "" {
		loc, err := resolveLocation(opts)
		if err != nil {
			return ApplyResult{CheckResult: chk}, err
		}
		chk.Location = loc
	} else if chk.Location.ManagedBy == PkgMgrNone {
		chk.Location.ManagedBy, chk.Location.Advice = DetectPackageManagerForPaths(
			chk.Location.UnresolvedPath, chk.Location.ResolvedPath, chk.Location.TargetPath,
		)
	}
	if chk.Location.ManagedBy != PkgMgrNone {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("%w (%s): run %q instead",
			ErrPackageManagerManaged, chk.Location.ManagedBy, chk.Location.Advice)
	}
	if chk.PrereleaseBlocked {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("%w: %s", ErrPrereleaseRefused, chk.TargetVersion)
	}
	if chk.DowngradeBlocked {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("%w: current=%s target=%s",
			ErrDowngradeRefused, chk.CurrentVersion, chk.TargetVersion)
	}
	if !chk.UpdateAvailable {
		return ApplyResult{CheckResult: chk, Applied: false}, nil
	}
	if chk.ArchiveName == "" {
		archiveName, err := ArchiveName(chk.TargetVersion, opts.GOOS, opts.GOARCH)
		if err != nil {
			return ApplyResult{CheckResult: chk}, err
		}
		chk.ArchiveName = archiveName
	} else if err := validateSafeTagComponent(chk.ArchiveName); err != nil {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("unsafe archive name %q: %w", chk.ArchiveName, err)
	}

	checksumsAsset, ok := findAsset(chk.Release.Assets, "checksums.txt")
	if !ok {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("release %s missing checksums.txt asset", chk.TargetVersion)
	}
	archiveAsset, ok := findAsset(chk.Release.Assets, chk.ArchiveName)
	if !ok {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("release %s missing archive asset %s", chk.TargetVersion, chk.ArchiveName)
	}

	client := newPinnedHTTPClient(opts)
	checksumsBytes, err := downloadBytes(ctx, client, assetDownloadRequestURL(checksumsAsset, opts.Token), opts, defaultMaxChecksumBytes)
	if err != nil {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("download checksums.txt: %w", err)
	}
	checksums, err := ParseChecksums(checksumsBytes)
	if err != nil {
		return ApplyResult{CheckResult: chk}, err
	}
	expectedSHA, ok := checksums[chk.ArchiveName]
	if !ok {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("%w: %s", ErrChecksumMissing, chk.ArchiveName)
	}

	tmpDir, err := os.MkdirTemp("", "opskit-upgrade-dl-*")
	if err != nil {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("create download temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	archivePath := filepath.Join(tmpDir, chk.ArchiveName)
	actualSHA, err := downloadToFile(ctx, client, assetDownloadRequestURL(archiveAsset, opts.Token), archivePath, opts)
	if err != nil {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("download %s: %w", chk.ArchiveName, err)
	}
	if !strings.EqualFold(actualSHA, expectedSHA) {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("%w for %s: expected %s, got %s",
			ErrChecksumMismatch, chk.ArchiveName, expectedSHA, actualSHA)
	}

	targetBinary := chk.Location.TargetPath
	stageDir := filepath.Dir(targetBinary)
	stagedPath, err := ExtractBinaryFromArchive(archivePath, stageDir, opts.GOOS, opts.maxBinaryBytes)
	if err != nil {
		return ApplyResult{CheckResult: chk}, fmt.Errorf("extract %s: %w", chk.ArchiveName, err)
	}
	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			_ = os.Remove(stagedPath)
		}
	}()

	swap := opts.swapFn
	if swap == nil {
		swap = swapBinary
	}
	if err := swap(stagedPath, targetBinary); err != nil {
		return ApplyResult{CheckResult: chk}, err
	}
	cleanupStaged = false

	res := ApplyResult{
		CheckResult: chk,
		Applied:     true,
	}

	execChild := opts.execChild
	if execChild == nil {
		execChild = defaultExecChild
	}

	daemonOut, err := execChild(ctx, opts.WorkDir, targetBinary, "daemon", "restart", "--if-installed")
	res.DaemonOutput = strings.TrimSpace(string(daemonOut))
	if err != nil {
		return res, fmt.Errorf("post-upgrade `%s daemon restart --if-installed`: %w", targetBinary, err)
	}
	if !strings.Contains(strings.ToLower(res.DaemonOutput), "skipping restart") {
		res.DaemonRestarted = true
	}

	syncOut, err := execChild(ctx, opts.WorkDir, targetBinary, "sync")
	res.SyncOutput = strings.TrimSpace(string(syncOut))
	if err != nil {
		return res, fmt.Errorf("post-upgrade `%s sync`: %w", targetBinary, err)
	}

	return res, nil
}

// ResolveGitHubToken resolves a GitHub API token from GITHUB_TOKEN, then GH_TOKEN.
func ResolveGitHubToken() string {
	return ResolveGitHubTokenFromEnv(os.LookupEnv)
}

// ResolveGitHubTokenFromEnv resolves a GitHub API token using lookup (GITHUB_TOKEN, then GH_TOKEN).
func ResolveGitHubTokenFromEnv(lookup func(string) (string, bool)) string {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	for _, key := range []string{"GITHUB_TOKEN", "GH_TOKEN"} {
		if tok, ok := lookup(key); ok {
			if trimmed := strings.TrimSpace(tok); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}

func normalizeOptions(opts Options) Options {
	if strings.TrimSpace(opts.CurrentVersion) == "" {
		opts.CurrentVersion = "dev"
	}
	if strings.TrimSpace(opts.GOOS) == "" {
		opts.GOOS = runtime.GOOS
	}
	if strings.TrimSpace(opts.GOARCH) == "" {
		opts.GOARCH = runtime.GOARCH
	}
	if strings.TrimSpace(opts.Token) == "" {
		opts.Token = ResolveGitHubTokenFromEnv(opts.LookupEnv)
	}
	if strings.TrimSpace(opts.apiBaseURL) == "" {
		opts.apiBaseURL = DefaultAPIBaseURL
	}
	if opts.allowedHosts == nil {
		opts.allowedHosts = defaultAllowedHosts
	}
	if opts.maxArchiveBytes <= 0 {
		opts.maxArchiveBytes = defaultMaxArchiveBytes
	}
	if opts.maxBinaryBytes <= 0 {
		opts.maxBinaryBytes = DefaultMaxBinaryBytes
	}
	return opts
}

func resolveLocation(opts Options) (InstallLocation, error) {
	if opts.Location != nil {
		loc := *opts.Location
		if loc.ManagedBy == PkgMgrNone {
			loc.ManagedBy, loc.Advice = DetectPackageManagerForPaths(loc.UnresolvedPath, loc.ResolvedPath, loc.TargetPath)
		}
		return loc, nil
	}
	return InspectInstallLocation(opts.LocationOpts)
}

// ValidatePinnedHostURL verifies that rawURL uses HTTPS (or HTTP only when allowHTTP is true),
// contains no userinfo, specifies no explicit port in production mode, and targets an allowlisted host.
func ValidatePinnedHostURL(rawURL string, allowed map[string]bool, allowHTTP bool) error {
	_, err := parseAndValidatePinnedURL(rawURL, allowed, allowHTTP)
	return err
}

func parseAndValidatePinnedURL(rawURL string, allowed map[string]bool, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("parse URL %q: %w", rawURL, err)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo disallowed in %q", ErrUntrustedHost, u.Redacted())
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return nil, fmt.Errorf("%w: scheme %q disallowed", ErrUntrustedHost, u.Scheme)
	}
	if !allowHTTP && u.Port() != "" {
		return nil, fmt.Errorf("%w: explicit port %q disallowed", ErrUntrustedHost, u.Port())
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || !allowed[host] {
		return nil, fmt.Errorf("%w: host %q is not in allowlist", ErrUntrustedHost, host)
	}
	return u, nil
}

// NewPinnedGitHubHTTPClient returns an HTTP client with bounded timeout, a 5-redirect cap,
// allowlisted host enforcement on every redirect, and cross-host Authorization header stripping.
func NewPinnedGitHubHTTPClient(timeout time.Duration, transport http.RoundTripper, allowed map[string]bool, allowHTTP bool) *http.Client {
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	if allowed == nil {
		allowed = defaultAllowedHosts
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			u, err := parseAndValidatePinnedURL(req.URL.String(), allowed, allowHTTP)
			if err != nil {
				return fmt.Errorf("redirect rejected: %w", err)
			}
			if len(via) > 0 && !strings.EqualFold(u.Hostname(), via[0].URL.Hostname()) {
				req.Header.Del("Authorization")
			}
			return nil
		},
	}
}

func validatePinnedURL(rawURL string, opts Options) (*url.URL, error) {
	return parseAndValidatePinnedURL(rawURL, opts.allowedHosts, opts.allowHTTP)
}

func newPinnedHTTPClient(opts Options) *http.Client {
	return NewPinnedGitHubHTTPClient(defaultHTTPTimeout, opts.transport, opts.allowedHosts, opts.allowHTTP)
}

func resolveTargetRelease(ctx context.Context, client *http.Client, opts Options) (Release, error) {
	base := strings.TrimRight(opts.apiBaseURL, "/")
	if tag := strings.TrimSpace(opts.TargetVersion); tag != "" {
		if err := validateSafeTagComponent(strings.TrimPrefix(tag, "v")); err != nil {
			return Release{}, fmt.Errorf("unsafe target version %q: %w", tag, err)
		}
		if !strings.HasPrefix(tag, "v") {
			tag = "v" + tag
		}
		endpoint := fmt.Sprintf("%s/repos/%s/%s/releases/tags/%s", base, DefaultOwner, DefaultRepo, url.PathEscape(tag))
		raw, err := fetchAPIJSON(ctx, client, endpoint, opts)
		if err != nil {
			return Release{}, err
		}
		var rel Release
		if err := json.Unmarshal(raw, &rel); err != nil {
			return Release{}, fmt.Errorf("decode release %s: %w", tag, err)
		}
		if rel.Draft {
			return Release{}, fmt.Errorf("%w: %s is a draft release", ErrNoReleaseFound, tag)
		}
		return rel, nil
	}

	if !opts.IncludePre {
		endpoint := fmt.Sprintf("%s/repos/%s/%s/releases/latest", base, DefaultOwner, DefaultRepo)
		raw, err := fetchAPIJSON(ctx, client, endpoint, opts)
		if err != nil {
			var statusErr *apiStatusError
			if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
				return Release{}, classifyLatestNotFound(ctx, client, base, opts, statusErr)
			}
			return Release{}, err
		}
		var rel Release
		if err := json.Unmarshal(raw, &rel); err != nil {
			return Release{}, fmt.Errorf("decode latest release: %w", err)
		}
		if rel.TagName == "" || rel.Draft {
			return Release{}, ErrNoReleaseFound
		}
		return rel, nil
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=20", base, DefaultOwner, DefaultRepo)
	raw, err := fetchAPIJSON(ctx, client, endpoint, opts)
	if err != nil {
		return Release{}, err
	}
	var releases []Release
	if err := json.Unmarshal(raw, &releases); err != nil {
		return Release{}, fmt.Errorf("decode releases list: %w", err)
	}
	var best Release
	var bestSem Semver
	found := false
	for _, rel := range releases {
		if rel.Draft || strings.TrimSpace(rel.TagName) == "" {
			continue
		}
		sv, ok := ParseSemver(rel.TagName)
		if !found {
			best = rel
			bestSem = sv
			found = true
			continue
		}
		if ok {
			_, bestOK := ParseSemver(best.TagName)
			if !bestOK || CompareSemver(sv, bestSem) > 0 {
				best = rel
				bestSem = sv
			}
		}
	}
	if !found {
		return Release{}, ErrNoReleaseFound
	}
	return best, nil
}

func classifyLatestNotFound(ctx context.Context, client *http.Client, base string, opts Options, origErr *apiStatusError) error {
	probeEndpoint := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=1", base, DefaultOwner, DefaultRepo)
	_, probeErr := fetchAPIJSON(ctx, client, probeEndpoint, opts)
	if probeErr == nil {
		return fmt.Errorf("%w: no stable release published yet; pass --pre to check prereleases or --version <tag>", ErrNoReleaseFound)
	}
	var probeStatus *apiStatusError
	if errors.As(probeErr, &probeStatus) && probeStatus.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w (repository %s/%s not found or requires authentication; GITHUB_TOKEN or GH_TOKEN is needed for a private fork and also lifts the anonymous rate limit)", origErr, DefaultOwner, DefaultRepo)
	}
	return probeErr
}

type apiStatusError struct {
	Path       string
	StatusCode int
	Body       string
}

func (e *apiStatusError) Error() string {
	return fmt.Sprintf("github API %s returned HTTP %d: %s", e.Path, e.StatusCode, e.Body)
}

func fetchAPIJSON(ctx context.Context, client *http.Client, endpoint string, opts Options) ([]byte, error) {
	u, err := validatePinnedURL(endpoint, opts)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "opskit-upgrader")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if opts.Token != "" {
		req.Header.Set("Authorization", "Bearer "+opts.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, &apiStatusError{
			Path:       u.Path,
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(string(body)),
		}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, defaultMaxMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > defaultMaxMetadataBytes {
		return nil, fmt.Errorf("github API response exceeds %d bytes", defaultMaxMetadataBytes)
	}
	return data, nil
}

func findAsset(assets []ReleaseAsset, name string) (ReleaseAsset, bool) {
	for _, a := range assets {
		if a.Name == name {
			return a, true
		}
	}
	return ReleaseAsset{}, false
}

func assetDownloadRequestURL(asset ReleaseAsset, token string) string {
	if token != "" && strings.TrimSpace(asset.URL) != "" {
		return asset.URL
	}
	if strings.TrimSpace(asset.BrowserDownloadURL) != "" {
		return asset.BrowserDownloadURL
	}
	return asset.URL
}

func openPinnedAssetStream(ctx context.Context, client *http.Client, rawURL string, opts Options) (*http.Response, error) {
	u, err := validatePinnedURL(rawURL, opts)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "opskit-upgrader")
	if opts.Token != "" && strings.EqualFold(u.Hostname(), "api.github.com") {
		req.Header.Set("Authorization", "Bearer "+opts.Token)
	} else if opts.Token != "" && u.Hostname() == strings.ToLower(mustHost(opts.apiBaseURL)) {
		req.Header.Set("Authorization", "Bearer "+opts.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("download %s returned HTTP %d", u.Path, resp.StatusCode)
	}
	return resp, nil
}

func mustHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func downloadBytes(ctx context.Context, client *http.Client, rawURL string, opts Options, limit int64) ([]byte, error) {
	resp, err := openPinnedAssetStream(ctx, client, rawURL, opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("asset exceeds %d byte cap", limit)
	}
	return data, nil
}

func downloadToFile(ctx context.Context, client *http.Client, rawURL, destPath string, opts Options) (string, error) {
	resp, err := openPinnedAssetStream(ctx, client, rawURL, opts)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(destPath)
		}
	}()

	h := sha256.New()
	written, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, opts.maxArchiveBytes+1))
	if err != nil {
		return "", err
	}
	if written > opts.maxArchiveBytes {
		return "", fmt.Errorf("archive exceeds %d byte cap", opts.maxArchiveBytes)
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	cleanup = false
	return hex.EncodeToString(h.Sum(nil)), nil
}

func defaultExecChild(ctx context.Context, workDir, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if strings.TrimSpace(workDir) != "" {
		cmd.Dir = workDir
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%w (output: %s)", err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func swapBinaryWindowsDance(stagedPath, targetPath string, renameFn func(string, string) error) error {
	oldPath := targetPath + ".old"
	_ = os.Remove(oldPath)

	if _, err := os.Stat(targetPath); err == nil {
		if err := renameFn(targetPath, oldPath); err != nil {
			return fmt.Errorf("move running binary to %s: %w", oldPath, err)
		}
		if err := renameFn(stagedPath, targetPath); err != nil {
			if rbErr := renameFn(oldPath, targetPath); rbErr != nil {
				return fmt.Errorf("install staged binary %s: %w (rollback failed: %v)", targetPath, err, rbErr)
			}
			return fmt.Errorf("install staged binary %s: %w (rolled back)", targetPath, err)
		}
		_ = os.Remove(oldPath)
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat target binary %s: %w", targetPath, err)
	}

	if err := renameFn(stagedPath, targetPath); err != nil {
		return fmt.Errorf("install staged binary %s: %w", targetPath, err)
	}
	return nil
}
