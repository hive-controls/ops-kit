package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/upgrade"
)

// UpdateCheckFilename is the cache filename written under <data-dir> by passive daemon polling.
const UpdateCheckFilename = "update-check.json"

const (
	defaultUpdateCheckRepo     = "hive-controls/ops-kit"
	defaultUpdateCheckHost     = "api.github.com"
	defaultUpdateCheckTimeout  = 10 * time.Second
	maxUpdateCheckResponseSize = 1 << 20 // 1 MiB
)

var (
	daemonPinnedAPIHosts = map[string]bool{
		defaultUpdateCheckHost: true,
	}
	daemonReleaseHTMLHosts = map[string]bool{
		"github.com":           true,
		defaultUpdateCheckHost: true,
	}
)

// UpdateCheckState records the cached GitHub release poll outcome in <data-dir>/update-check.json.
type UpdateCheckState struct {
	Version         int    `json:"version"`
	CheckedAt       string `json:"checked_at"`
	CurrentVersion  string `json:"current_version,omitempty"`
	LatestVersion   string `json:"latest_version,omitempty"`
	ReleaseURL      string `json:"release_url,omitempty"`
	Prerelease      bool   `json:"prerelease,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	Error           string `json:"error,omitempty"`
	// SourceStatus is the HTTP status (401, 403 or 404) when the check ran and the
	// release source refused it or has no release to offer. It is not a fault:
	// Error stays empty and UpdateAvailable is false because nothing is known,
	// not because the build is current.
	SourceStatus int `json:"source_status,omitempty"`
}

// ReleaseSourceRefusedError reports that the releases API answered 401, 403 or
// 404: the repository is private to this caller, or has no release. The daemon
// treats it as an ordinary, quiet outcome rather than a fault.
type ReleaseSourceRefusedError struct{ Status int }

func (e *ReleaseSourceRefusedError) Error() string {
	return fmt.Sprintf("github releases API returned status %d (release source refused or has no release)", e.Status)
}

func releaseSourceRefusal(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound
}

// UpdateCheckOptions configures CheckLatestRelease.
type UpdateCheckOptions struct {
	CurrentVersion string
	Repo           string
	EndpointURL    string
	Timeout        time.Duration
	Transport      http.RoundTripper
	LookupEnv      func(string) (string, bool)
	Now            func() time.Time
}

// UpdateCheckPath returns the canonical path to <dataDir>/update-check.json.
func UpdateCheckPath(dataDir string) string {
	return filepath.Join(dataDir, UpdateCheckFilename)
}

// LoadUpdateCheck reads <dataDir>/update-check.json while rejecting symlinks.
// When the file does not exist, it returns (UpdateCheckState{}, false, nil).
func LoadUpdateCheck(dataDir string) (UpdateCheckState, bool, error) {
	if strings.TrimSpace(dataDir) == "" {
		return UpdateCheckState{}, false, errors.New("daemon: dataDir must not be empty")
	}
	if _, err := os.Lstat(dataDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return UpdateCheckState{}, false, nil
		}
		return UpdateCheckState{}, false, fmt.Errorf("lstat %s: %w", dataDir, err)
	}
	target := UpdateCheckPath(dataDir)
	if err := paths.RejectSymlinks(dataDir, target); err != nil {
		return UpdateCheckState{}, false, err
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return UpdateCheckState{}, false, nil
		}
		return UpdateCheckState{}, false, fmt.Errorf("read %s: %w", target, err)
	}
	var st UpdateCheckState
	if err := json.Unmarshal(raw, &st); err != nil {
		return UpdateCheckState{}, false, fmt.Errorf("decode %s: %w", target, err)
	}
	return st, true, nil
}

// LoadUpdateCheckFor is LoadUpdateCheck for a reader that knows which build it
// is: a stored result describes the build that made it, so it is returned only
// when its current_version is runningVersion (v0.1.0 and 0.1.0 are equal, by
// upgrade.ParseSemver; a stamp that is not semver must match exactly). A result
// from another build is reported as absent; the file is left as it is. Every
// reader (node inventory, doctor, context) goes through this one function.
func LoadUpdateCheckFor(dataDir, runningVersion string) (UpdateCheckState, bool, error) {
	st, ok, err := LoadUpdateCheck(dataDir)
	if err != nil || !ok {
		return st, ok, err
	}
	if !sameBuildVersion(st.CurrentVersion, runningVersion) {
		return UpdateCheckState{}, false, nil
	}
	return st, true, nil
}

func sameBuildVersion(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	if va, ok := upgrade.ParseSemver(a); ok {
		if vb, ok := upgrade.ParseSemver(b); ok {
			return upgrade.CompareSemver(va, vb) == 0
		}
		return false
	}
	return a != "" && a == b
}

// WriteUpdateCheck atomically writes <dataDir>/update-check.json with mode 0600 while rejecting symlinks.
func WriteUpdateCheck(dataDir string, st UpdateCheckState) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("daemon: dataDir must not be empty")
	}
	if info, err := os.Lstat(dataDir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink root %s", dataDir)
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dataDir, err)
	}
	target := UpdateCheckPath(dataDir)
	if err := paths.RejectSymlinks(dataDir, target); err != nil {
		return err
	}
	if st.Version == 0 {
		st.Version = 1
	}
	encoded, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal update check state: %w", err)
	}
	encoded = append(encoded, '\n')
	return atomicfile.WriteAtomic(target, encoded, 0o600, atomicfile.WriteOptions{})
}

// CheckLatestRelease queries the GitHub Releases API (pinned strictly to https://api.github.com,
// including redirect verification) with a bounded 10s timeout and optional GITHUB_TOKEN auth.
func CheckLatestRelease(ctx context.Context, opts UpdateCheckOptions) (UpdateCheckState, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	checkedAt := nowFn().UTC().Format(time.RFC3339)
	curVer := strings.TrimSpace(opts.CurrentVersion)

	failState := func(err error) (UpdateCheckState, error) {
		return UpdateCheckState{
			Version:         1,
			CheckedAt:       checkedAt,
			CurrentVersion:  curVer,
			UpdateAvailable: false,
			Error:           redact.DLP(err.Error()),
		}, err
	}

	endpoint := strings.TrimSpace(opts.EndpointURL)
	if endpoint == "" {
		repo := strings.TrimSpace(opts.Repo)
		if repo == "" {
			repo = defaultUpdateCheckRepo
		}
		if err := validateGitHubRepoSlug(repo); err != nil {
			return failState(err)
		}
		endpoint = fmt.Sprintf("https://%s/repos/%s/releases/latest", defaultUpdateCheckHost, repo)
	}
	if err := upgrade.ValidatePinnedHostURL(endpoint, daemonPinnedAPIHosts, false); err != nil {
		return failState(fmt.Errorf("refusing unpinned release API host %q: %w", endpoint, err))
	}

	timeout := opts.Timeout
	if timeout <= 0 || timeout > defaultUpdateCheckTimeout {
		timeout = defaultUpdateCheckTimeout
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return failState(fmt.Errorf("build release check request: %w", err))
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	uaVer := curVer
	if uaVer == "" {
		uaVer = "dev"
	}
	req.Header.Set("User-Agent", "opskit/"+uaVer)

	if tok := upgrade.ResolveGitHubTokenFromEnv(opts.LookupEnv); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	client := upgrade.NewPinnedGitHubHTTPClient(timeout, opts.Transport, daemonPinnedAPIHosts, false)

	resp, err := client.Do(req)
	if err != nil {
		return failState(fmt.Errorf("query github releases: %w", err))
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpdateCheckResponseSize))
	if err != nil {
		return failState(fmt.Errorf("read release response: %w", err))
	}
	if releaseSourceRefusal(resp.StatusCode) {
		return UpdateCheckState{
			Version:        1,
			CheckedAt:      checkedAt,
			CurrentVersion: curVer,
		}, &ReleaseSourceRefusedError{Status: resp.StatusCode}
	}
	if resp.StatusCode != http.StatusOK {
		return failState(fmt.Errorf("github releases API returned status %d", resp.StatusCode))
	}

	var rel struct {
		TagName    string `json:"tag_name"`
		HTMLURL    string `json:"html_url"`
		Prerelease bool   `json:"prerelease"`
		Draft      bool   `json:"draft"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return failState(fmt.Errorf("decode release response: %w", err))
	}
	latestVer := strings.TrimSpace(rel.TagName)
	if latestVer == "" {
		return failState(errors.New("release response missing tag_name"))
	}
	if rel.Draft {
		return failState(errors.New("latest release response is a draft"))
	}

	return UpdateCheckState{
		Version:         1,
		CheckedAt:       checkedAt,
		CurrentVersion:  curVer,
		LatestVersion:   latestVer,
		ReleaseURL:      sanitizeReleaseHTMLURL(rel.HTMLURL),
		Prerelease:      rel.Prerelease,
		UpdateAvailable: IsNewerSemver(curVer, latestVer),
	}, nil
}

func validateGitHubRepoSlug(repo string) error {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 || !isSafeRepoSegment(parts[0]) || !isSafeRepoSegment(parts[1]) {
		return fmt.Errorf("invalid GitHub repository slug %q", repo)
	}
	return nil
}

func isSafeRepoSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func sanitizeReleaseHTMLURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	if err := upgrade.ValidatePinnedHostURL(trimmed, daemonReleaseHTMLHosts, false); err != nil {
		return ""
	}
	return trimmed
}

// IsNewerSemver reports whether latest is a valid semantic version strictly greater
// than current. Returns false when either version is empty, "dev", a non-semver
// commit SHA, a git-describe dirty/post-tag build, or when current >= latest.
func IsNewerSemver(current, latest string) bool {
	return upgrade.IsNewerSemver(current, latest)
}
