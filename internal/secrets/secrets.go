// Package secrets resolves and health-checks non-plaintext secret references declared
// in equip.yaml without ever logging or writing resolved secret values to disk.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// State represents the verification state of a secret reference.
type State string

const (
	StateMet      State = "met"
	StateUnmet    State = "unmet"
	StateReserved State = "reserved"
)

// CheckResult describes a secret reference check without ever carrying the secret value.
type CheckResult struct {
	Name   string `json:"name"`
	Ref    string `json:"ref"`
	State  State  `json:"state"`
	Reason string `json:"reason,omitempty"`
	Hint   string `json:"hint,omitempty"`
}

// Resolver checks presence and resolves a secret reference for one scheme.
type Resolver interface {
	Scheme() string
	Check(ctx context.Context, name, ref string) CheckResult
	Resolve(ctx context.Context, ref string) (string, error)
}

// Registry routes secret references to scheme-specific resolvers.
type Registry struct {
	env      Resolver
	bws      Resolver
	file     Resolver
	keychain Resolver
	credman  Resolver
	reserved Resolver
}

// NewDefaultRegistry constructs the secret registry supporting env, bws, file, keychain, and credman schemes.
func NewDefaultRegistry() *Registry {
	return NewRegistryWithEquipSecrets(nil)
}

// IsAllowedBWSBootstrapRef reports whether ref uses a non-recursive OS-vault or
// 0600-file scheme permitted for bootstrapping BWS_ACCESS_TOKEN in background daemons.
func IsAllowedBWSBootstrapRef(ref string) bool {
	trimmed := strings.TrimSpace(ref)
	return strings.HasPrefix(trimmed, "keychain:") ||
		strings.HasPrefix(trimmed, "credman:") ||
		strings.HasPrefix(trimmed, "file:")
}

// NewRegistryWithEquipSecrets constructs a Registry supporting all secret schemes and
// optional BWS_ACCESS_TOKEN bootstrap from equip.yaml (strictly keychain:/credman:/file:).
func NewRegistryWithEquipSecrets(equipSecrets map[string]string) *Registry {
	return NewRegistryWithEquipSecretsAndEnv(equipSecrets, nil)
}

// NewRegistryWithEquipSecretsAndEnv constructs a Registry supporting all secret schemes,
// forwarding envLookup into env. and BWS_ACCESS_TOKEN lookups (defaults to os.LookupEnv
// when nil), plus optional BWS_ACCESS_TOKEN bootstrap from equip.yaml (strictly
// keychain:/credman:/file:).
func NewRegistryWithEquipSecretsAndEnv(equipSecrets map[string]string, envLookup func(string) (string, bool)) *Registry {
	bwsRes := NewBWSResolver(nil, envLookup)
	reg := &Registry{
		env:      NewEnvResolver(envLookup),
		bws:      bwsRes,
		file:     NewFileResolver(),
		keychain: NewKeychainResolver(nil),
		credman:  NewCredmanResolver(nil),
		reserved: NewReservedResolver(),
	}
	if bwsRef := strings.TrimSpace(equipSecrets["BWS_ACCESS_TOKEN"]); bwsRef != "" {
		bwsRes.BootstrapToken = func(ctx context.Context) (string, error) {
			if !IsAllowedBWSBootstrapRef(bwsRef) {
				return "", fmt.Errorf("BWS_ACCESS_TOKEN ref must use keychain:, credman:, or file: (not bws: or env.)")
			}
			return reg.Resolve(ctx, bwsRef)
		}
	}
	return reg
}

// LoadRegistryFromPath safely loads equip.yaml from equipPath (rejecting symlinks on
// equipPath and its parent config directory) and constructs a Registry wired with
// envLookup and optional BWS_ACCESS_TOKEN bootstrap. When equipPath is empty or does not
// exist, it returns (NewRegistryWithEquipSecretsAndEnv(nil, envLookup), nil, nil).
// Symlinked, unreadable, or malformed equip.yaml fails closed with an error.
func LoadRegistryFromPath(equipPath string, envLookup func(string) (string, bool)) (*Registry, *formats.EquipConfig, error) {
	trimmed := strings.TrimSpace(equipPath)
	if trimmed == "" {
		return NewRegistryWithEquipSecretsAndEnv(nil, envLookup), nil, nil
	}
	if _, lerr := os.Lstat(trimmed); lerr != nil {
		if errors.Is(lerr, os.ErrNotExist) {
			return NewRegistryWithEquipSecretsAndEnv(nil, envLookup), nil, nil
		}
		return nil, nil, fmt.Errorf("stat %s: %w", trimmed, lerr)
	}
	if rerr := paths.RejectSymlinks(filepath.Dir(trimmed), trimmed); rerr != nil {
		return nil, nil, fmt.Errorf("equip.yaml: %w", rerr)
	}
	raw, rerr := os.ReadFile(trimmed)
	if rerr != nil {
		return nil, nil, fmt.Errorf("read %s: %w", trimmed, rerr)
	}
	eq, perr := formats.LoadEquipYAML(raw)
	if perr != nil {
		return nil, nil, fmt.Errorf("parse %s: %w", trimmed, perr)
	}
	return NewRegistryWithEquipSecretsAndEnv(eq.Secrets, envLookup), &eq, nil
}

// LoadRegistryFromResolver resolves equip.yaml via res (defaulting to paths.Default()
// when res is nil or zero-valued) and delegates to LoadRegistryFromPath.
func LoadRegistryFromResolver(res *paths.Resolver, envLookup func(string) (string, bool)) (*Registry, *formats.EquipConfig, error) {
	var r paths.Resolver
	if res == nil || (res.GOOS == "" && res.HomeDir == nil && res.LookupEnv == nil) {
		r = paths.Default()
	} else {
		r = *res
	}
	if envLookup != nil && r.LookupEnv == nil {
		r.LookupEnv = envLookup
	}
	ePath, err := r.EquipPath()
	if err != nil {
		return nil, nil, fmt.Errorf("resolve equip.yaml path: %w", err)
	}
	return LoadRegistryFromPath(ePath, envLookup)
}

// Invalidate clears any cached bootstrap state associated with ref (called on HTTP 401 refresh).
func (r *Registry) Invalidate(ref string) {
	if r == nil {
		return
	}
	if strings.HasPrefix(strings.TrimSpace(ref), "bws:") || strings.TrimSpace(ref) == "" {
		if bwsRes, ok := r.bws.(*BWSResolver); ok {
			bwsRes.Invalidate(ref)
		}
	}
}

// NewRegistry constructs a Registry with custom resolvers (primarily for testing).
func NewRegistry(env, bws, reserved Resolver) *Registry {
	return &Registry{env: env, bws: bws, reserved: reserved}
}

func (r *Registry) resolverFor(ref string) (Resolver, error) {
	switch {
	case strings.HasPrefix(ref, "env."):
		return r.env, nil
	case strings.HasPrefix(ref, "bws:"):
		return r.bws, nil
	case strings.HasPrefix(ref, "file:"):
		if r.file != nil {
			return r.file, nil
		}
		return r.reserved, nil
	case strings.HasPrefix(ref, "keychain:"):
		if r.keychain != nil {
			return r.keychain, nil
		}
		return r.reserved, nil
	case strings.HasPrefix(ref, "credman:"):
		if r.credman != nil {
			return r.credman, nil
		}
		return r.reserved, nil
	default:
		return nil, fmt.Errorf("unsupported secret reference scheme")
	}
}

// Check evaluates a single named secret reference without exposing its value.
func (r *Registry) Check(ctx context.Context, name, ref string) CheckResult {
	res, err := r.resolverFor(ref)
	if err != nil {
		return CheckResult{
			Name:   name,
			Ref:    ref,
			State:  StateUnmet,
			Reason: err.Error(),
			Hint:   fmt.Sprintf("opskit equip secret %s env.%s", name, name),
		}
	}
	return res.Check(ctx, name, ref)
}

// Resolve retrieves the secret value in-memory for child process execution (never for disk configs).
func (r *Registry) Resolve(ctx context.Context, ref string) (string, error) {
	res, err := r.resolverFor(ref)
	if err != nil {
		return "", err
	}
	return res.Resolve(ctx, ref)
}

// CheckAll checks all configured secret references concurrently (bounded to 4 workers)
// and returns results in deterministic sorted order.
func (r *Registry) CheckAll(ctx context.Context, refs map[string]string) []CheckResult {
	names := make([]string, 0, len(refs))
	for name := range refs {
		names = append(names, name)
	}
	sort.Strings(names)
	results := make([]CheckResult, len(names))
	if len(names) <= 1 {
		for i, name := range names {
			results[i] = r.Check(ctx, name, refs[name])
		}
		return results
	}
	const maxWorkers = 4
	sem := make(chan struct{}, maxWorkers)
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, secretName, secretRef string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = r.Check(ctx, secretName, secretRef)
		}(i, name, refs[name])
	}
	wg.Wait()
	return results
}
