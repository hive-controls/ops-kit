package gitgate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// TermsSource says where the private terms list was configured.
type TermsSource string

const (
	TermsSourceNone    TermsSource = ""        // not configured: only the universal scrubs run
	TermsSourceEnv     TermsSource = "env"     // OPSKIT_DENYLIST_LITERALS (the CI/override input)
	TermsSourceProfile TermsSource = "profile" // private_terms_file in the machine's profile.yaml
)

// TermsStatus is the honest state of the private-terms mechanism for one repository.
// It carries a count, never a term.
type TermsStatus struct {
	Source TermsSource `json:"source"`
	Loaded bool        `json:"loaded"`
	Count  int         `json:"count"`
}

// Configured reports whether a list is named at all (loaded or not).
func (s TermsStatus) Configured() bool { return s.Source != TermsSourceNone }

// ResolveTerms is the one loader every gate path uses. The list is named by the
// OPSKIT_DENYLIST_LITERALS environment variable (any repository: an explicit override,
// the CI input) or, for a public_repo repository, by private_terms_file in the machine's
// profile.yaml. A repository's .opskit.yaml has no say in either.
//
// It fails closed: a configured file that is missing, unreadable, empty, relative, or
// inside the repository returns an error and a status with Loaded=false, and the caller
// must refuse. Nothing configured returns (nil, status{None}, nil). Errors never carry
// a term.
func ResolveTerms(resolver paths.Resolver, repoRoot string, publicRepo bool) (*denylist.Terms, TermsStatus, error) {
	var path string
	status := TermsStatus{}
	if v, ok := lookupEnv(resolver, denylist.EnvTermsFile); ok && strings.TrimSpace(v) != "" {
		path, status.Source = strings.TrimSpace(v), TermsSourceEnv
	} else if publicRepo {
		p, err := profileTermsFile(resolver)
		if err != nil {
			// A public repository on a machine whose profile cannot be read may be
			// hiding a configured list: refuse rather than assume there is none.
			return nil, TermsStatus{Source: TermsSourceProfile}, err
		}
		if p != "" {
			path, status.Source = p, TermsSourceProfile
		}
	}
	if path == "" {
		return nil, status, nil
	}
	if !filepath.IsAbs(path) {
		return nil, status, fmt.Errorf("private terms file must be an absolute path (%s)", sourceLabel(status.Source))
	}
	if insideRepo(repoRoot, path) {
		return nil, status, fmt.Errorf("private terms file is inside the repository; keep it outside every repository (%s)", sourceLabel(status.Source))
	}
	terms, err := denylist.LoadTerms(path)
	if err != nil {
		if errors.Is(err, denylist.ErrNoTerms) {
			return nil, status, fmt.Errorf("private terms file holds no terms (%s)", sourceLabel(status.Source))
		}
		return nil, status, fmt.Errorf("private terms file unusable (%s): %w", sourceLabel(status.Source), err)
	}
	status.Loaded, status.Count = true, terms.Len()
	return terms, status, nil
}

func sourceLabel(s TermsSource) string {
	if s == TermsSourceEnv {
		return denylist.EnvTermsFile
	}
	return "profile.yaml private_terms_file"
}

func lookupEnv(r paths.Resolver, key string) (string, bool) {
	if r.LookupEnv != nil {
		return r.LookupEnv(key)
	}
	return os.LookupEnv(key)
}

// profileTermsFile returns private_terms_file from the machine's profile.yaml, or ""
// when there is no profile or the key is unset.
func profileTermsFile(resolver paths.Resolver) (string, error) {
	pPath, err := resolver.ProfilePath()
	if err != nil || strings.TrimSpace(pPath) == "" {
		return "", nil
	}
	if _, lerr := os.Lstat(pPath); lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return "", nil
		}
		return "", fmt.Errorf("stat profile.yaml: %w", lerr)
	}
	if rerr := paths.RejectSymlinks(filepath.Dir(pPath), pPath); rerr != nil {
		return "", fmt.Errorf("profile.yaml: %w", rerr)
	}
	raw, err := os.ReadFile(pPath)
	if err != nil {
		return "", fmt.Errorf("read profile.yaml: %w", err)
	}
	prof, err := formats.LoadProfileYAML(raw)
	if err != nil {
		return "", fmt.Errorf("parse profile.yaml: %w", err)
	}
	return strings.TrimSpace(prof.PrivateTermsFile), nil
}

// insideRepo reports whether path lies under repoRoot, however it is reached. It compares
// file identity, not strings: every ancestor directory of the path (as written, and with
// symlinks resolved) is stat-ed, following symlinks and Windows junctions, and compared with
// the repository root. Go's EvalSymlinks does not follow Windows junctions, so a string
// comparison would miss a list reached through one.
func insideRepo(repoRoot, path string) bool {
	if strings.TrimSpace(repoRoot) == "" {
		return false
	}
	root, err := os.Stat(repoRoot)
	if err != nil {
		return false
	}
	candidates := []string{path}
	if resolved, err := paths.EvalExistingPrefix(path); err == nil && resolved != path {
		candidates = append(candidates, resolved)
	}
	for _, c := range candidates {
		for dir := filepath.Dir(filepath.Clean(c)); ; {
			if fi, err := os.Stat(dir); err == nil && os.SameFile(fi, root) {
				return true
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return false
}

// LoadRepoConfig reads and validates the repository's .opskit.yaml (zero value when absent).
func LoadRepoConfig(repoRoot string) (formats.OpskitConfig, error) { return loadRepoConfig(repoRoot) }

// RangeOptionsForRepo resolves everything a range or text scan needs for one repository:
// its config, the private terms (fail closed), and the metadata rule. forcePublic applies
// the public-repository rules whatever .opskit.yaml says; CI sets it, because a repository's
// own config is writable by whoever is being checked.
func RangeOptionsForRepo(resolver paths.Resolver, repoRoot string, forcePublic bool, skillPrefixes []string) (RangeOptions, TermsStatus, error) {
	cfg, err := loadRepoConfig(repoRoot)
	if err != nil {
		return RangeOptions{}, TermsStatus{}, err
	}
	if forcePublic {
		cfg.PublicRepo = true
	}
	terms, status, err := ResolveTerms(resolver, repoRoot, cfg.PublicRepo)
	if err != nil {
		return RangeOptions{}, status, fmt.Errorf("private terms list unavailable: %w", err)
	}
	return rangeOptionsFor(cfg, terms, skillPrefixes), status, nil
}
