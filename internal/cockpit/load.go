package cockpit

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/secrets"
)

// LoadOptions configures loading profile.yaml and equip.yaml to construct a Cockpit client.
type LoadOptions struct {
	Resolver   paths.Resolver
	Profile    *formats.ProfileConfig // optional pre-loaded profile; nil loads from Resolver.ProfilePath()
	EquipPath  string                 // optional override; empty resolves via Resolver.EquipPath()
	EnvLookup  func(string) (string, bool)
	HTTPClient *http.Client // optional custom HTTP transport/client (useful for offline tests)
}

// LoadClient resolves Cockpit configuration from profile.yaml, equip.yaml, and environment variables.
// When neither APIURL nor IngestURL is configured, it returns (nil, cfg, nil).
func LoadClient(opts LoadOptions) (*Client, Config, error) {
	lookupEnv := opts.EnvLookup
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}

	var prof formats.ProfileConfig
	if opts.Profile != nil {
		prof = *opts.Profile
	} else if pPath, err := opts.Resolver.ProfilePath(); err == nil && strings.TrimSpace(pPath) != "" {
		if _, lerr := os.Lstat(pPath); lerr == nil {
			if rerr := paths.RejectSymlinks(filepath.Dir(pPath), pPath); rerr != nil {
				return nil, Config{}, fmt.Errorf("profile.yaml: %w", rerr)
			}
			b, rerr := os.ReadFile(pPath)
			if rerr != nil {
				return nil, Config{}, fmt.Errorf("read %s: %w", pPath, rerr)
			}
			parsed, perr := formats.LoadProfileYAML(b)
			if perr != nil {
				return nil, Config{}, fmt.Errorf("parse %s: %w", pPath, perr)
			}
			prof = parsed
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return nil, Config{}, fmt.Errorf("stat %s: %w", pPath, lerr)
		}
	}

	cfg := ResolveConfig(prof, lookupEnv)
	if dataDir, err := opts.Resolver.DataDir(); err == nil {
		cfg.DataDir = strings.TrimSpace(dataDir)
	}
	if opts.HTTPClient != nil {
		cfg.HTTPClient = opts.HTTPClient
	}

	ePath := strings.TrimSpace(opts.EquipPath)
	if ePath == "" {
		if p, err := opts.Resolver.EquipPath(); err == nil {
			ePath = strings.TrimSpace(p)
		}
	}
	if ePath != "" {
		if _, lerr := os.Lstat(ePath); lerr == nil {
			if rerr := paths.RejectSymlinks(filepath.Dir(ePath), ePath); rerr != nil {
				return nil, Config{}, fmt.Errorf("equip.yaml: %w", rerr)
			}
			b, rerr := os.ReadFile(ePath)
			if rerr != nil {
				return nil, Config{}, fmt.Errorf("read %s: %w", ePath, rerr)
			}
			eq, perr := formats.LoadEquipYAML(b)
			if perr != nil {
				return nil, Config{}, fmt.Errorf("parse %s: %w", ePath, perr)
			}
			cfg.EquipSecrets = eq.Secrets
			cfg.SecretRegistry = secrets.NewRegistryWithEquipSecrets(eq.Secrets)
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return nil, Config{}, fmt.Errorf("stat %s: %w", ePath, lerr)
		}
	}

	client := NewClient(cfg)
	if !client.Configured() {
		return nil, cfg, nil
	}
	return client, cfg, nil
}
