package hookrt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/internal/envclean"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/overlay"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/repos"
)

const (
	// maxLingerGrace is how long a killed lifecycle hook's output pipes may stay open before the
	// process stops waiting for them.
	maxLingerGrace                 = 500 * time.Millisecond
	maxSessionStartHookBytes       = 4096
	maxCapturedHookOutputBytes     = 64 * 1024
	untrustedLifecycleHooksWarning = "untrusted lifecycle_hooks; run 'opskit hook trust' from an interactive terminal"
)

type hookConfigCache struct {
	opskitChecked bool
	opskitPresent bool
	opskitCfg     formats.OpskitConfig
	opskitErr     error

	profileChecked bool
	profilePresent bool
	profileCfg     formats.ProfileConfig
	profileErr     error
}

func (c *hookConfigCache) getOpskit(repoRoot string) (formats.OpskitConfig, bool, error) {
	if c != nil && c.opskitChecked {
		return c.opskitCfg, c.opskitPresent, c.opskitErr
	}
	trimmedRoot := strings.TrimSpace(repoRoot)
	var cfg formats.OpskitConfig
	var present bool
	var err error
	if trimmedRoot != "" {
		opskitPath := filepath.Join(trimmedRoot, ".opskit.yaml")
		if _, serr := os.Lstat(opskitPath); serr == nil {
			if rerr := paths.RejectSymlinks(trimmedRoot, opskitPath); rerr != nil {
				err = fmt.Errorf(".opskit.yaml: %w", rerr)
			} else if raw, rerr := os.ReadFile(opskitPath); rerr != nil {
				err = fmt.Errorf("read .opskit.yaml: %w", rerr)
			} else if loaded, lerr := formats.LoadOpskitYAML(raw); lerr != nil {
				err = fmt.Errorf("parse .opskit.yaml: %w", lerr)
			} else {
				cfg = loaded
				present = true
			}
		} else if !os.IsNotExist(serr) {
			err = fmt.Errorf("stat .opskit.yaml: %w", serr)
		}
	}
	if c != nil {
		c.opskitChecked = true
		c.opskitPresent = present
		c.opskitCfg = cfg
		c.opskitErr = err
	}
	return cfg, present, err
}

func (c *hookConfigCache) getProfile(res paths.Resolver) (formats.ProfileConfig, bool, error) {
	if c != nil && c.profileChecked {
		return c.profileCfg, c.profilePresent, c.profileErr
	}
	var prof formats.ProfileConfig
	var present bool
	var err error
	if profPath, perr := res.ProfilePath(); perr == nil && strings.TrimSpace(profPath) != "" {
		if _, serr := os.Lstat(profPath); serr == nil {
			if rerr := paths.RejectSymlinks(filepath.Dir(profPath), profPath); rerr != nil {
				err = fmt.Errorf("profile.yaml: %w", rerr)
			} else if raw, rerr := os.ReadFile(profPath); rerr != nil {
				err = fmt.Errorf("read profile.yaml: %w", rerr)
			} else if loaded, lerr := formats.LoadProfileYAML(raw); lerr != nil {
				err = fmt.Errorf("parse profile.yaml: %w", lerr)
			} else {
				prof = loaded
				present = true
			}
		} else if !os.IsNotExist(serr) {
			err = fmt.Errorf("stat profile.yaml: %w", serr)
		}
	}
	if c != nil {
		c.profileChecked = true
		c.profilePresent = present
		c.profileCfg = prof
		c.profileErr = err
	}
	return prof, present, err
}

type lifecycleHookInput struct {
	Event    string   `json:"event"`
	Harness  string   `json:"harness"`
	ToolName string   `json:"tool_name,omitempty"`
	Command  string   `json:"command,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Cwd      string   `json:"cwd,omitempty"`
	RepoRoot string   `json:"repo_root,omitempty"`
}

// LoadEffectiveLifecycleHooks loads and merges repo lifecycle hooks from <repoRoot>/.opskit.yaml
// and any enabled overlays' <overlay>/repos/<slug>/repo.yaml in declaration order.
func LoadEffectiveLifecycleHooks(ctx context.Context, res paths.Resolver, repoRoot string) (*formats.LifecycleHooksConfig, error) {
	return loadEffectiveLifecycleHooks(ctx, res, "", repoRoot, nil)
}

func loadEffectiveLifecycleHooks(ctx context.Context, res paths.Resolver, dataDir, repoRoot string, cache *hookConfigCache) (*formats.LifecycleHooksConfig, error) {
	trimmedRoot := strings.TrimSpace(repoRoot)
	if trimmedRoot == "" {
		return nil, nil
	}

	var effective *formats.LifecycleHooksConfig

	cfg, present, err := cache.getOpskit(trimmedRoot)
	if err != nil {
		return nil, err
	}
	if present && cfg.LifecycleHooks != nil {
		effective = overlay.MergeLifecycleHooks(effective, cfg.LifecycleHooks)
	}

	prof, profPresent, perr := cache.getProfile(res)
	if perr != nil {
		return nil, perr
	}
	if profPresent && len(prof.Overlays) > 0 {
		ovs, oerr := overlay.ResolveOverlays(res, prof)
		if oerr != nil {
			return nil, fmt.Errorf("resolve overlays: %w", oerr)
		}
		ovsWithRepos, rerr := filterOverlaysWithReposDir(ovs)
		if rerr != nil {
			return nil, rerr
		}
		if len(ovsWithRepos) > 0 {
			slug := lookupCachedRepoSlug(res, dataDir, trimmedRoot)
			if slug == "" {
				// Git that does not answer is reported with the hooks known so far; each event
				// decides whether the overlays' unknown hooks matter (see overlayIdentityError).
				var serr error
				if slug, serr = repos.ResolveProjectSlug(ctx, trimmedRoot, ""); serr != nil {
					return effective, &overlayIdentityError{overlays: ovsWithRepos, cause: serr}
				}
			}
			if slug != "" {
				ovCfg, berr := overlay.LoadRepoOverrideConfig(ovsWithRepos, slug)
				if berr != nil {
					return nil, fmt.Errorf("load overlay repo override (%s): %w", slug, berr)
				}
				if ovCfg != nil && ovCfg.LifecycleHooks != nil {
					effective = overlay.MergeLifecycleHooks(effective, ovCfg.LifecycleHooks)
				}
			}
		}
	}

	return effective, nil
}

// overlayIdentityError means git did not answer, so which overlay repos/<slug>/repo.yaml applies to
// the repository is unknown. loadEffectiveLifecycleHooks returns it together with the hooks known
// without the overlays (the repository's own .opskit.yaml); callers decide what that costs.
type overlayIdentityError struct {
	overlays []overlay.Overlay
	cause    error
}

func (e *overlayIdentityError) Error() string {
	return "cannot tell which overlay hooks apply to this repository: " + e.cause.Error()
}

func (e *overlayIdentityError) Unwrap() error { return e.cause }

// scanOverlayHooks reads every overlay repo.yaml, since the repository's slug is unknown, and
// reports whether any declares lifecycle hooks and whether any declares a PreToolUse hook for
// toolName whose failure blocks. A repo.yaml that cannot be read or parsed counts as both.
func scanOverlayHooks(ovs []overlay.Overlay, toolName string) (declares, blocks bool) {
	for _, ov := range ovs {
		entries, err := os.ReadDir(filepath.Join(ov.Root, "repos"))
		if err != nil {
			return true, true
		}
		for _, e := range entries {
			if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			cfg, err := overlay.LoadRepoOverrideConfig([]overlay.Overlay{ov}, e.Name())
			if err != nil {
				return true, true
			}
			if cfg == nil || !HasLifecycleHooks(cfg.LifecycleHooks) {
				continue
			}
			declares = true
			if hasBlockingHook(matchPreToolHooks(cfg.LifecycleHooks.PreToolUse, toolName)) {
				blocks = true
			}
		}
	}
	return declares, blocks
}

func filterOverlaysWithReposDir(ovs []overlay.Overlay) ([]overlay.Overlay, error) {
	var withRepos []overlay.Overlay
	for _, ov := range ovs {
		reposDir := filepath.Join(ov.Root, "repos")
		info, err := os.Lstat(reposDir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("overlay %q repos: stat %s: %w", ov.Name, reposDir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("overlay %q repos: %s is a symlink (symlinks disallowed)", ov.Name, reposDir)
		}
		if !info.IsDir() {
			continue
		}
		entries, err := os.ReadDir(reposDir)
		if err != nil {
			return nil, fmt.Errorf("overlay %q repos: read %s: %w", ov.Name, reposDir, err)
		}
		hasRepoEntry := false
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".") {
				hasRepoEntry = true
				break
			}
		}
		if hasRepoEntry {
			withRepos = append(withRepos, ov)
		}
	}
	return withRepos, nil
}

func lookupCachedRepoSlug(res paths.Resolver, explicitDataDir, repoRoot string) string {
	dataDir := strings.TrimSpace(explicitDataDir)
	if dataDir == "" {
		resolvedDir, err := res.DataDir()
		if err != nil || strings.TrimSpace(resolvedDir) == "" {
			return ""
		}
		dataDir = resolvedDir
	}
	reg, err := repos.Load(dataDir)
	if err != nil || len(reg.Repos) == 0 {
		return ""
	}
	abs, err := filepath.Abs(strings.TrimSpace(repoRoot))
	if err != nil {
		return ""
	}
	cleanAbs := filepath.Clean(abs)
	resolvedAbs := cleanAbs
	if resolved, rerr := paths.EvalExistingPrefix(cleanAbs); rerr == nil {
		resolvedAbs = filepath.Clean(resolved)
	}
	for _, entry := range reg.Repos {
		slug := strings.TrimSpace(entry.Slug)
		if !repos.IsSafeSlug(slug) {
			continue
		}
		entryClean := filepath.Clean(entry.Root)
		if entryClean == cleanAbs || entryClean == resolvedAbs {
			return slug
		}
		if entryResolved, rerr := paths.EvalExistingPrefix(entryClean); rerr == nil {
			if filepath.Clean(entryResolved) == resolvedAbs {
				return slug
			}
		}
	}
	return ""
}

// MatchToolName reports whether matcher deterministically matches toolName via
// "*", exact case-sensitive match, or pipe-separated list (e.g. "Edit|Write").
func MatchToolName(matcher, toolName string) bool {
	trimmed := strings.TrimSpace(matcher)
	if trimmed == "" {
		return false
	}
	if trimmed == "*" {
		return true
	}
	for _, part := range strings.Split(trimmed, "|") {
		tok := strings.TrimSpace(part)
		if tok == "" {
			continue
		}
		if tok == "*" || tok == toolName {
			return true
		}
	}
	return false
}

func matchPreToolHooks(specs []formats.LifecycleHookSpec, toolName string) []formats.LifecycleHookSpec {
	var out []formats.LifecycleHookSpec
	for _, s := range specs {
		if MatchToolName(s.Matcher, toolName) {
			out = append(out, s)
		}
	}
	return out
}

func hasBlockingHook(specs []formats.LifecycleHookSpec) bool {
	for _, s := range specs {
		if strings.TrimSpace(s.OnFailure) == "block" {
			return true
		}
	}
	return false
}

// eventClock bounds all lifecycle hooks of one hook invocation to what is left of the harness's
// hook timeout, so this process answers before the harness gives up on it. The timeout is the only
// input: the budget keeps max(a quarter of it, 1 s) in reserve for the answer, and a killed
// lifecycle hook's lingering pipes get at most 500 ms of that reserve, however long the timeout.
type eventClock struct {
	ctx   context.Context
	grace time.Duration
}

// newEventClock derives the lifecycle budget from the configured hook timeout (profile
// hooks.timeout_seconds through formats.HooksConfig.EffectiveTimeoutSeconds, or opts.HookTimeout as
// given when set) counted from started, the moment this process began answering. An unreadable
// profile means the default timeout, the same one projection falls back to.
func newEventClock(opts Options, res paths.Resolver, cache *hookConfigCache, started time.Time) (eventClock, context.CancelFunc) {
	timeout := opts.HookTimeout
	if timeout <= 0 {
		var hooks *formats.HooksConfig
		if prof, present, err := cache.getProfile(res); err == nil && present {
			hooks = prof.Hooks
		}
		timeout = time.Duration(hooks.EffectiveTimeoutSeconds()) * time.Second
	}
	reserve := timeout / 4
	if reserve < time.Second {
		reserve = time.Second
	}
	grace := reserve / 2
	if grace > maxLingerGrace {
		grace = maxLingerGrace
	}
	ctx, cancel := context.WithDeadline(context.Background(), started.Add(timeout-reserve))
	return eventClock{ctx: ctx, grace: grace}, cancel
}

func runSessionStartLifecycleHooks(
	clock eventClock,
	opts Options,
	res paths.Resolver,
	cache *hookConfigCache,
	harnessName, repoRoot, cwd string,
	stderr io.Writer,
) []string {
	eventCtx := clock.ctx

	cfg, ok, _ := verifyLifecycleHooksForEvent(eventCtx, opts, res, cache, repoRoot, stderr)
	if !ok || cfg == nil || len(cfg.SessionStart) == 0 {
		return nil
	}
	childEnv, ok := loadSanitizedChildEnv(opts, res, stderr)
	if !ok {
		return nil
	}
	stdinBytes, err := marshalHookInput(lifecycleHookInput{
		Event:    "SessionStart",
		Harness:  harnessName,
		Cwd:      cwd,
		RepoRoot: repoRoot,
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit hook: encode SessionStart payload: %v\n", err)
		return nil
	}
	var outputs []string
	for _, spec := range cfg.SessionStart {
		if eventCtx.Err() != nil {
			fmt.Fprintf(stderr, "opskit hook: lifecycle hook %q skipped: aggregate event timeout exceeded\n", spec.Name)
			break
		}
		outStr, errStr, runErr := executeLifecycleHook(eventCtx, clock.grace, spec, repoRoot, childEnv, stdinBytes)
		if runErr != nil {
			fmt.Fprintf(stderr, "opskit hook: lifecycle hook %q warning: %s\n", spec.Name, formatHookFailureReason(outStr, errStr, runErr))
			continue
		}
		if trimmed := strings.TrimSpace(outStr); trimmed != "" {
			outputs = append(outputs, trimmed)
		}
	}
	return outputs
}

func runPreToolLifecycleHooks(
	clock eventClock,
	opts Options,
	res paths.Resolver,
	cache *hookConfigCache,
	harnessName, repoRoot, cwd string,
	payload parsedHookPayload,
	stderr io.Writer,
) (blocked bool, blockReason string) {
	eventCtx := clock.ctx

	dataDir := resolveDataDir(opts, res)
	if _, _, perr := cache.getProfile(res); perr != nil {
		msg := fmt.Sprintf("invalid profile configuration: %v", perr)
		fmt.Fprintf(stderr, "opskit hook: %s\n", msg)
		return true, msg
	}
	cfg, err := loadEffectiveLifecycleHooks(eventCtx, res, dataDir, repoRoot, cache)
	var idErr *overlayIdentityError
	if errors.As(err, &idErr) {
		// Refuse only when an overlay may hold a blocking hook for this call: a repository whose
		// identity git cannot tell must not lock out the very tool calls that would repair it.
		declares, blocks := scanOverlayHooks(idErr.overlays, payload.ToolName)
		if blocks {
			msg := fmt.Sprintf("refused: %v. An overlay declares a PreToolUse hook that blocks on failure (or its repo.yaml cannot be read), so this call cannot be allowed without knowing which applies. From your own terminal: retry; for a repository not enrolled yet, `opskit enroll` records its identity so git is not needed here again; if git reports dubious ownership, run the `git config --global --add safe.directory` command it prints", idErr)
			fmt.Fprintf(stderr, "opskit hook: %s\n", msg)
			return true, msg
		}
		if declares {
			fmt.Fprintf(stderr, "opskit hook: %v; using only the repository's own hooks\n", idErr)
		}
		err = nil
	}
	if err != nil {
		msg := fmt.Sprintf("invalid lifecycle_hooks configuration: %v", err)
		fmt.Fprintf(stderr, "opskit hook: %s\n", msg)
		return true, msg
	}
	if !HasLifecycleHooks(cfg) {
		return false, ""
	}
	matched := matchPreToolHooks(cfg.PreToolUse, payload.ToolName)
	trusted, _, terr := VerifyTrustedLifecycleHooks(dataDir, repoRoot, cfg)
	if terr != nil {
		msg := fmt.Sprintf("verify lifecycle_hooks trust: %v", terr)
		fmt.Fprintf(stderr, "opskit hook: %s\n", msg)
		return true, msg
	}
	if !trusted {
		fmt.Fprintln(stderr, untrustedLifecycleHooksWarning)
		if hasBlockingHook(matched) {
			return true, untrustedLifecycleHooksWarning
		}
		return false, ""
	}
	if len(matched) == 0 {
		return false, ""
	}
	childEnv, ok := loadSanitizedChildEnv(opts, res, stderr)
	if !ok {
		return true, "lifecycle hooks failed closed while loading equip.yaml secret keys"
	}
	stdinBytes, err := marshalHookInput(lifecycleHookInput{
		Event:    "PreToolUse",
		Harness:  harnessName,
		ToolName: payload.ToolName,
		Command:  payload.Command,
		Paths:    payload.Paths,
		Cwd:      cwd,
		RepoRoot: repoRoot,
	})
	if err != nil {
		return true, fmt.Sprintf("encode PreToolUse payload: %v", err)
	}
	for i, spec := range matched {
		if eventCtx.Err() != nil {
			reason := "aggregate event timeout exceeded"
			if hasBlockingHook(matched[i:]) {
				return true, fmt.Sprintf("lifecycle hook %q blocked: %s", spec.Name, reason)
			}
			fmt.Fprintf(stderr, "opskit hook: lifecycle hook %q warning: %s\n", spec.Name, reason)
			break
		}
		outStr, errStr, runErr := executeLifecycleHook(eventCtx, clock.grace, spec, repoRoot, childEnv, stdinBytes)
		if runErr == nil {
			continue
		}
		reason := formatHookFailureReason(outStr, errStr, runErr)
		if strings.TrimSpace(spec.OnFailure) == "block" {
			return true, fmt.Sprintf("lifecycle hook %q blocked: %s", spec.Name, reason)
		}
		fmt.Fprintf(stderr, "opskit hook: lifecycle hook %q warning: %s\n", spec.Name, reason)
	}
	return false, ""
}

func runPostOrStopLifecycleHooks(
	clock eventClock,
	opts Options,
	res paths.Resolver,
	cache *hookConfigCache,
	canonicalEvent, harnessName, repoRoot, cwd string,
	payload parsedHookPayload,
	stderr io.Writer,
) {
	eventCtx := clock.ctx

	cfg, ok, _ := verifyLifecycleHooksForEvent(eventCtx, opts, res, cache, repoRoot, stderr)
	if !ok || cfg == nil {
		return
	}
	var specs []formats.LifecycleHookSpec
	switch canonicalEvent {
	case "PostToolUse":
		for _, s := range cfg.PostToolUse {
			if strings.TrimSpace(s.Matcher) != "" && !MatchToolName(s.Matcher, payload.ToolName) {
				continue
			}
			specs = append(specs, s)
		}
	case "Stop":
		specs = cfg.Stop
	default:
		return
	}
	if len(specs) == 0 {
		return
	}
	childEnv, ok := loadSanitizedChildEnv(opts, res, stderr)
	if !ok {
		return
	}
	stdinBytes, err := marshalHookInput(lifecycleHookInput{
		Event:    canonicalEvent,
		Harness:  harnessName,
		ToolName: payload.ToolName,
		Command:  payload.Command,
		Paths:    payload.Paths,
		Cwd:      cwd,
		RepoRoot: repoRoot,
	})
	if err != nil {
		fmt.Fprintf(stderr, "opskit hook: encode %s payload: %v\n", canonicalEvent, err)
		return
	}
	for _, spec := range specs {
		if eventCtx.Err() != nil {
			fmt.Fprintf(stderr, "opskit hook: lifecycle hook %q skipped: aggregate event timeout exceeded\n", spec.Name)
			break
		}
		outStr, errStr, runErr := executeLifecycleHook(eventCtx, clock.grace, spec, repoRoot, childEnv, stdinBytes)
		if runErr != nil {
			fmt.Fprintf(stderr, "opskit hook: lifecycle hook %q warning: %s\n", spec.Name, formatHookFailureReason(outStr, errStr, runErr))
		}
	}
}

func verifyLifecycleHooksForEvent(
	ctx context.Context,
	opts Options,
	res paths.Resolver,
	cache *hookConfigCache,
	repoRoot string,
	stderr io.Writer,
) (*formats.LifecycleHooksConfig, bool, error) {
	dataDir := resolveDataDir(opts, res)
	cfg, err := loadEffectiveLifecycleHooks(ctx, res, dataDir, repoRoot, cache)
	var idErr *overlayIdentityError
	if errors.As(err, &idErr) {
		// A session never breaks over an identity git cannot tell: run the hooks known and warn.
		if declares, _ := scanOverlayHooks(idErr.overlays, ""); declares {
			fmt.Fprintf(stderr, "opskit hook: %v; using only the repository's own hooks\n", idErr)
		}
		err = nil
	}
	if err != nil {
		fmt.Fprintf(stderr, "opskit hook: load lifecycle_hooks: %v\n", err)
		return nil, false, err
	}
	if !HasLifecycleHooks(cfg) {
		return nil, false, nil
	}
	trusted, _, terr := VerifyTrustedLifecycleHooks(dataDir, repoRoot, cfg)
	if terr != nil {
		fmt.Fprintf(stderr, "opskit hook: verify lifecycle_hooks trust: %v\n", terr)
		return cfg, false, terr
	}
	if !trusted {
		fmt.Fprintln(stderr, untrustedLifecycleHooksWarning)
		return cfg, false, nil
	}
	return cfg, true, nil
}

func loadSanitizedChildEnv(opts Options, res paths.Resolver, stderr io.Writer) ([]string, bool) {
	equipPath, err := resolveEquipPath(opts, res)
	if err != nil {
		fmt.Fprintf(stderr, "opskit hook: %v\n", err)
		return nil, false
	}
	equipSecretKeys, err := envclean.EquipSecretKeys(equipPath)
	if err != nil {
		fmt.Fprintf(stderr, "opskit hook: load equip.yaml secret keys: %v\n", err)
		return nil, false
	}
	return envclean.Sanitize(os.Environ(), equipSecretKeys), true
}

func marshalHookInput(in lifecycleHookInput) ([]byte, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func executeLifecycleHook(
	ctx context.Context,
	grace time.Duration,
	spec formats.LifecycleHookSpec,
	repoRoot string,
	childEnv []string,
	stdinBytes []byte,
) (string, string, error) {
	timeoutSec := spec.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = defaultLifecycleHookTimeoutSeconds
	}
	if timeoutSec > maxLifecycleHookTimeoutSeconds {
		timeoutSec = maxLifecycleHookTimeoutSeconds
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, spec.Argv[0], spec.Argv[1:]...)
	cmd.Dir = repoRoot
	cmd.Env = childEnv
	cmd.Stdin = bytes.NewReader(stdinBytes)
	cmd.WaitDelay = grace

	outBuf := &limitedBuffer{max: maxCapturedHookOutputBytes}
	errBuf := &limitedBuffer{max: maxCapturedHookOutputBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf

	runErr := cmd.Run()
	if runErr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return outBuf.String(), errBuf.String(), fmt.Errorf("aggregate event timeout exceeded")
		}
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return outBuf.String(), errBuf.String(), fmt.Errorf("timed out after %ds", timeoutSec)
		}
	}
	return outBuf.String(), errBuf.String(), runErr
}

func formatHookFailureReason(outStr, errStr string, runErr error) string {
	if s := strings.TrimSpace(errStr); s != "" {
		return s
	}
	if s := strings.TrimSpace(outStr); s != "" {
		return s
	}
	if runErr != nil {
		return runErr.Error()
	}
	return "hook failed"
}

func appendBoundedHookContext(base string, hookOutputs []string) string {
	var nonEmpty []string
	for _, out := range hookOutputs {
		if trimmed := strings.TrimSpace(out); trimmed != "" {
			nonEmpty = append(nonEmpty, trimmed)
		}
	}
	if len(nonEmpty) == 0 {
		return base
	}
	joined := truncateUTF8(strings.Join(nonEmpty, "\n"), maxSessionStartHookBytes)
	if strings.TrimSpace(base) == "" {
		return joined
	}
	return strings.TrimSpace(base) + "\n\n" + joined
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	const suffix = "\n... [truncated]"
	if maxBytes <= len(suffix) {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut]
	}
	limit := maxBytes - len(suffix)
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return strings.TrimRight(s[:limit], "\n") + suffix
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.max > b.buf.Len() {
		rem := b.max - b.buf.Len()
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

// LoadRepoOpskitConfig loads <repo>/.opskit.yaml exactly as the hook runtime does when it builds repo policy
// (symlinks rejected, no overlay merge). present reports whether the file exists.
func LoadRepoOpskitConfig(repoRoot string) (formats.OpskitConfig, bool, error) {
	return (*hookConfigCache)(nil).getOpskit(repoRoot)
}
