package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/contextbundle"
	"github.com/hive-controls/ops-kit/internal/fleetindex"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/memory"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/proctree"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/secrets"
	"github.com/hive-controls/ops-kit/internal/store"
)

const fleetMemoryCacheCap = 256

// ServerDeps bundles all dependencies used by opskit's MCP tool handlers.
type ServerDeps struct {
	Version         string
	Commit          string
	CLISHA256Func   func() string
	LookPath        func(string) (string, error)
	RepoRoot        string
	Runtime         string
	MachineID       string
	Resolver        paths.Resolver
	Memory          *store.MemoryStore
	Messages        *store.MessageStore
	Cockpit         *cockpit.Client
	SecretRegistry  *secrets.Registry
	HTTPClient      *http.Client
	EnvLookup       func(string) (string, bool)
	Getwd           func() (string, error)
	InspectAncestry func() ([]proctree.Ancestor, error)
	GHRunner        func(ctx context.Context, dir string, args ...string) ([]byte, error)
	Now             func() time.Time
	HarnessIDs      []string

	mu                 sync.Mutex
	registeredAgent    string
	synthSessionID     string
	roomSeatHandle     string
	initRepoRoot       string
	cachedSlugRoot     string
	cachedSlugVal      string
	fleetMemCache      []cockpitapi.FleetMemoryHit
	cachedSecReg       *secrets.Registry
	cachedEquipCfg     *formats.EquipConfig
	cachedEquipPath    string
	cachedEquipExists  bool
	cachedEquipModTime time.Time
	cachedEquipSize    int64
}

// NewConfiguredServer constructs an MCP Server with all opskit Phase 2A tools registered.
func NewConfiguredServer(deps *ServerDeps) *Server {
	if deps.EnvLookup == nil {
		deps.EnvLookup = os.LookupEnv
	}
	if deps.Getwd == nil {
		deps.Getwd = os.Getwd
	}
	if deps.InspectAncestry == nil {
		deps.InspectAncestry = proctree.InspectAncestry
	}
	if deps.Now == nil {
		deps.Now = func() time.Time { return time.Now().UTC() }
	}
	deps.Runtime = strings.TrimSpace(deps.Runtime)
	if deps.Runtime == "" {
		if rt := detectEnvRuntime(deps.EnvLookup); rt != "" {
			deps.Runtime = rt
		} else if rt := detectProctreeRuntime(deps.InspectAncestry); rt != "" {
			deps.Runtime = rt
		} else {
			deps.Runtime = "unknown"
		}
	}
	if strings.TrimSpace(deps.MachineID) == "" {
		if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
			deps.MachineID = cockpit.OriginID(h)
		} else {
			deps.MachineID = cockpit.OriginID("")
		}
	} else {
		// The one function that names this machine's origin; the Cockpit client's
		// ownership check (OwnsOrigin) compares with the same one.
		deps.MachineID = cockpit.OriginID(deps.MachineID)
	}

	ver := strings.TrimSpace(deps.Version)
	if ver == "" {
		ver = "dev"
	}
	srv := NewServer("ops-kit", ver)
	srv.SetInitializeHook(func(_ context.Context, raw json.RawMessage) {
		deps.captureInitializeParams(raw)
	})
	registerContextAndMemoryTools(srv, deps)
	registerBusTools(srv, deps)
	if deps.Cockpit != nil && deps.Cockpit.Configured() && roomToolsServed(deps) {
		registerRoomTools(srv, deps)
	}
	registerOpsTools(srv, deps)
	registerProviderTools(srv, deps)
	return srv
}

// roomToolsServed reports whether the room tools belong in the tool list. It
// reads only the daemon's cached handshake (never the network): the tools are
// left out when that cache is a full-form meta, from a compatible server, that
// does not advertise rooms. With no usable cache, a short-form meta, a legacy
// server or an incompatible contract, the tools stay, as they always have.
func roomToolsServed(d *ServerDeps) bool {
	dataDir, err := d.effectiveResolver().DataDir()
	if err != nil {
		return true
	}
	return cockpit.ReadMetaCache(dataDir, d.Cockpit.Config().APIURL).Offers(cockpitapi.CapabilityRooms)
}

// terminalText makes text that came from a server, an agent or another machine
// safe for a terminal-rendering client, and alters nothing else: output with no
// control or format character is returned byte for byte (so the pinned tool
// output does not change), and anything else passes redact.Terminal with
// Multiline.
func terminalText(s string) string {
	if redact.IsTerminalSafe(s, true) {
		return s
	}
	return redact.Terminal(s, redact.TerminalOptions{Multiline: true})
}

func (d *ServerDeps) runtimeName() string {
	d.mu.Lock()
	rt := strings.TrimSpace(d.Runtime)
	d.mu.Unlock()
	if rt == "" {
		return "unknown"
	}
	return rt
}

func (d *ServerDeps) setRuntimeIfEmpty(candidate string) {
	c := strings.TrimSpace(candidate)
	if c == "" || strings.EqualFold(c, "unknown") {
		return
	}
	d.mu.Lock()
	cur := strings.TrimSpace(d.Runtime)
	if cur == "" || strings.EqualFold(cur, "unknown") {
		d.Runtime = c
	}
	d.mu.Unlock()
}

func detectEnvRuntime(env func(string) (string, bool)) string {
	for _, key := range []string{"OPSKIT_RUNTIME", "CLAUDE_OPS_RUNTIME"} {
		if v, ok := env(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	// Strictly process/session-scoped env vars (T3 first because T3 wraps Codex/Claude).
	envHints := []struct {
		key string
		rt  string
	}{
		{"T3CODE_THREAD_ID", "t3"},
		{"ANTIGRAVITY_AGENT", "antigravity"},
		{"CLAUDECODE", "claude"},
		{"CLAUDE_SESSION_ID", "claude"},
		{"CLAUDE_CODE_SESSION_ID", "claude"},
		{"CODEX_THREAD_ID", "codex"},
		{"GEMINI_CLI", "gemini"},
		{"OPENCODE", "opencode"},
		{"OPENCODE_SESSION_ID", "opencode"},
		{"KIMI_CODE", "kimi"},
		{"KIMI_SESSION_ID", "kimi"},
		{"HERMES_SESSION_ID", "hermes"},
	}
	for _, h := range envHints {
		if v, ok := env(h.key); ok && strings.TrimSpace(v) != "" {
			return h.rt
		}
	}
	return ""
}

func detectProctreeRuntime(inspect func() ([]proctree.Ancestor, error)) string {
	if inspect == nil {
		return ""
	}
	chain, err := inspect()
	if err != nil || len(chain) == 0 {
		return ""
	}
	ok, name := proctree.IsAgentAncestor(chain)
	if !ok {
		return ""
	}
	return normalizeProctreeRuntime(name)
}

func normalizeProctreeRuntime(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "claude", "claude-code":
		return "claude"
	case "antigravity", "agy":
		return "antigravity"
	case "kimi", "kimi-code":
		return "kimi"
	default:
		return strings.ToLower(strings.TrimSpace(name))
	}
}

func detectRuntimeFromClientInfo(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return ""
	}
	known := []struct {
		needle string
		rt     string
	}{
		{"t3code", "t3"},
		{"t3-code", "t3"},
		{"t3 code", "t3"},
		{"antigravity", "antigravity"},
		{"claude", "claude"},
		{"codex", "codex"},
		{"gemini", "gemini"},
		{"opencode", "opencode"},
		{"kimi", "kimi"},
		{"hermes", "hermes"},
		{"grok", "grok"},
	}
	for _, k := range known {
		if strings.Contains(lower, k.needle) {
			return k.rt
		}
	}
	switch lower {
	case "t3":
		return "t3"
	case "agy":
		return "antigravity"
	case "unknown", "mcp", "mcp-client", "client", "default":
		return ""
	}
	return SanitizeSafeID(lower, "")
}

func (d *ServerDeps) captureInitializeParams(raw json.RawMessage) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return
	}
	var params struct {
		ClientInfo struct {
			Name string `json:"name"`
		} `json:"clientInfo"`
		RootURI          string `json:"rootUri"`
		RootPath         string `json:"rootPath"`
		WorkspaceFolders []struct {
			URI string `json:"uri"`
		} `json:"workspaceFolders"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return
	}
	if rt := detectRuntimeFromClientInfo(params.ClientInfo.Name); rt != "" {
		d.setRuntimeIfEmpty(rt)
	}
	if strings.TrimSpace(d.RepoRoot) != "" {
		return
	}
	candidates := make([]string, 0, len(params.WorkspaceFolders)+2)
	for _, wf := range params.WorkspaceFolders {
		if wf.URI != "" {
			candidates = append(candidates, wf.URI)
		}
	}
	if params.RootURI != "" {
		candidates = append(candidates, params.RootURI)
	}
	if params.RootPath != "" {
		candidates = append(candidates, params.RootPath)
	}
	for _, c := range candidates {
		resolved := parseWorkspaceRootURI(c)
		if resolved == "" {
			continue
		}
		info, err := os.Stat(resolved)
		if err != nil || !info.IsDir() {
			continue
		}
		d.mu.Lock()
		if strings.TrimSpace(d.RepoRoot) == "" && d.initRepoRoot == "" {
			d.initRepoRoot = resolved
			d.cachedSlugRoot = ""
			d.cachedSlugVal = ""
		}
		d.mu.Unlock()
		return
	}
}

func parseWorkspaceRootURI(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "://") {
		u, err := url.Parse(trimmed)
		if err != nil || !strings.EqualFold(u.Scheme, "file") {
			return ""
		}
		p := u.Path
		if len(p) >= 3 && p[0] == '/' && ((p[1] >= 'A' && p[1] <= 'Z') || (p[1] >= 'a' && p[1] <= 'z')) && p[2] == ':' {
			p = p[1:]
		}
		if strings.TrimSpace(p) == "" {
			return ""
		}
		return filepath.Clean(filepath.FromSlash(p))
	}
	return filepath.Clean(trimmed)
}

func (d *ServerDeps) effectiveRepoRoot() string {
	if r := strings.TrimSpace(d.RepoRoot); r != "" {
		return r
	}
	d.mu.Lock()
	r := strings.TrimSpace(d.initRepoRoot)
	d.mu.Unlock()
	return r
}

// projectSlug names the project a tool call acts for. An error means git did not answer: the call
// must fail rather than file memory or messages under a guessed identity. Only a successful
// resolution is cached, so the next call asks git again.
func (d *ServerDeps) projectSlug(ctx context.Context, explicitRepo string) (string, error) {
	if override, ok := d.EnvLookup("OPSKIT_PROJECT_SLUG"); ok && strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override), nil
	}
	trimmedExplicit := strings.TrimSpace(explicitRepo)
	if trimmedExplicit != "" {
		return repos.ResolveProjectSlug(ctx, trimmedExplicit, "")
	}
	root := d.effectiveRepoRoot()
	fromCWD := false
	if root == "" {
		wdFn := d.Getwd
		if wdFn == nil {
			wdFn = os.Getwd
		}
		if wd, err := wdFn(); err == nil {
			root = strings.TrimSpace(wd)
			fromCWD = true
		}
	}
	d.mu.Lock()
	if root != "" && d.cachedSlugRoot == root && d.cachedSlugVal != "" {
		slug := d.cachedSlugVal
		d.mu.Unlock()
		return slug, nil
	}
	d.mu.Unlock()

	var slug string
	var err error
	if fromCWD {
		// Never leak non-git cwd directory basenames (e.g., $HOME username or "/") when RepoRoot/initialize are unset.
		slug, err = repos.ResolveGitProjectSlug(ctx, root)
	} else {
		slug, err = repos.ResolveProjectSlug(ctx, root, "")
	}
	if err != nil {
		return "", err
	}

	if root != "" && slug != "" {
		d.mu.Lock()
		d.cachedSlugRoot = root
		d.cachedSlugVal = slug
		d.mu.Unlock()
	}
	return slug, nil
}

func (d *ServerDeps) sessionID() string {
	for _, k := range []string{"CODEX_THREAD_ID", "T3CODE_THREAD_ID", "CLAUDE_SESSION_ID", "CLAUDE_CODE_SESSION_ID"} {
		if v, ok := d.EnvLookup(k); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.synthSessionID != "" {
		return d.synthSessionID
	}
	name := d.registeredAgent
	if name == "" {
		name = "agent"
	}
	d.synthSessionID = fmt.Sprintf("synth:%s@%s:%d", name, d.MachineID, os.Getpid())
	return d.synthSessionID
}

// project is the project a call acts for: a non-empty explicit project wins, otherwise the
// repository's identity (repoPath when given, else the server's repository).
func (d *ServerDeps) project(ctx context.Context, explicit, repoPath string) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return s, nil
	}
	return d.projectSlug(ctx, repoPath)
}

// busActor names who acts on a bus message (the registered agent, else the project) and the
// project its ids resolve against; the project is only looked up when one of the two needs it.
func (d *ServerDeps) busActor(ctx context.Context) (agent, project string, err error) {
	d.mu.Lock()
	agent = d.registeredAgent
	d.mu.Unlock()
	if agent == "" || (d.Cockpit != nil && d.Cockpit.Configured()) {
		if project, err = d.projectSlug(ctx, ""); err != nil {
			return "", "", err
		}
	}
	if agent == "" {
		agent = project
	}
	return agent, project, nil
}

func (d *ServerDeps) cacheFleetMemoryHit(hit cockpitapi.FleetMemoryHit) {
	id := strings.TrimSpace(hit.ID)
	originID := strings.TrimSpace(hit.OriginID)
	if id == "" && originID == "" {
		return
	}
	hit.ID = id
	hit.OriginID = originID

	key := nonEmptyOr(id, originID)

	d.mu.Lock()
	defer d.mu.Unlock()
	for i, existing := range d.fleetMemCache {
		if nonEmptyOr(existing.ID, existing.OriginID) == key {
			copy(d.fleetMemCache[i:], d.fleetMemCache[i+1:])
			d.fleetMemCache[len(d.fleetMemCache)-1] = hit
			return
		}
	}
	if len(d.fleetMemCache) >= fleetMemoryCacheCap {
		copy(d.fleetMemCache, d.fleetMemCache[1:])
		d.fleetMemCache[len(d.fleetMemCache)-1] = hit
		return
	}
	d.fleetMemCache = append(d.fleetMemCache, hit)
}

func (d *ServerDeps) lookupFleetMemoryHit(idOrPrefix string) (cockpitapi.FleetMemoryHit, error) {
	needle := strings.TrimSpace(idOrPrefix)
	if needle == "" {
		return cockpitapi.FleetMemoryHit{}, fmt.Errorf("%w: empty id", store.ErrNotFound)
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	touch := func(idx int) cockpitapi.FleetMemoryHit {
		hit := d.fleetMemCache[idx]
		if idx < len(d.fleetMemCache)-1 {
			copy(d.fleetMemCache[idx:], d.fleetMemCache[idx+1:])
			d.fleetMemCache[len(d.fleetMemCache)-1] = hit
		}
		return hit
	}

	// 1. Exact ID match.
	for i := len(d.fleetMemCache) - 1; i >= 0; i-- {
		if d.fleetMemCache[i].ID == needle {
			return touch(i), nil
		}
	}
	// 2. Exact OriginID match (prefer most recently cached / richest copy).
	bestOriginIdx := -1
	for i := len(d.fleetMemCache) - 1; i >= 0; i-- {
		if d.fleetMemCache[i].OriginID != "" && d.fleetMemCache[i].OriginID == needle {
			if bestOriginIdx == -1 || fleetHitRichness(d.fleetMemCache[i]) > fleetHitRichness(d.fleetMemCache[bestOriginIdx]) {
				bestOriginIdx = i
			}
		}
	}
	if bestOriginIdx >= 0 {
		return touch(bestOriginIdx), nil
	}

	// 3. Unique prefix match against ID or OriginID across distinct cached entries.
	var matchedIdxs []int
	var matchedIDs []string
	for i, h := range d.fleetMemCache {
		if (h.ID != "" && strings.HasPrefix(h.ID, needle)) ||
			(h.OriginID != "" && strings.HasPrefix(h.OriginID, needle)) {
			matchedIdxs = append(matchedIdxs, i)
			label := h.ID
			if label == "" {
				label = h.OriginID
			}
			matchedIDs = append(matchedIDs, label)
		}
	}
	if len(matchedIdxs) == 0 {
		return cockpitapi.FleetMemoryHit{}, fmt.Errorf("%w: %s", store.ErrNotFound, needle)
	}
	if len(matchedIdxs) > 1 {
		sort.Strings(matchedIDs)
		return cockpitapi.FleetMemoryHit{}, fmt.Errorf("%w: %q matched (%s)", store.ErrAmbiguousPrefix, needle, strings.Join(matchedIDs, ", "))
	}
	return touch(matchedIdxs[0]), nil
}

func fleetHitRichness(h cockpitapi.FleetMemoryHit) int {
	score := 0
	if strings.TrimSpace(h.Body) != "" {
		score += 4
	}
	if strings.TrimSpace(h.Narrative) != "" {
		score += 2
	}
	if strings.TrimSpace(h.Summary) != "" {
		score += 1
	}
	return score
}

func (d *ServerDeps) effectiveResolver() paths.Resolver {
	res := d.Resolver
	if res.GOOS == "" && res.HomeDir == nil && res.LookupEnv == nil {
		res = paths.Default()
	}
	if d.EnvLookup != nil && res.LookupEnv == nil {
		res.LookupEnv = d.EnvLookup
	}
	return res
}

// secretRegistryForEquip returns the active secret registry and (when loaded) parsed
// equip.yaml via the shared symlink-safe loader. A non-nil injected d.SecretRegistry
// always takes precedence over the memoized registry. When d.SecretRegistry is nil,
// the loaded *secrets.Registry (preserving d.EnvLookup and BWS_ACCESS_TOKEN bootstrap
// caching) is memoized under d.mu keyed on (equipPath, exists, modTime, size) and
// reloaded automatically when equip.yaml changes on disk.
func (d *ServerDeps) secretRegistryForEquip(needEquip bool) (*secrets.Registry, *formats.EquipConfig, error) {
	if d.SecretRegistry != nil && !needEquip {
		return d.SecretRegistry, nil, nil
	}
	res := d.effectiveResolver()
	equipPath, err := res.EquipPath()
	if err != nil {
		return nil, nil, fmt.Errorf("resolve equip.yaml path: %w", err)
	}
	equipPath = strings.TrimSpace(equipPath)

	var exists bool
	var modTime time.Time
	var size int64
	if equipPath != "" {
		info, lerr := os.Lstat(equipPath)
		if lerr == nil {
			exists = true
			modTime = info.ModTime()
			size = info.Size()
			if rerr := paths.RejectSymlinks(filepath.Dir(equipPath), equipPath); rerr != nil {
				d.mu.Lock()
				d.cachedSecReg = nil
				d.cachedEquipCfg = nil
				d.mu.Unlock()
				return nil, nil, fmt.Errorf("equip.yaml: %w", rerr)
			}
		} else if !errors.Is(lerr, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("stat %s: %w", equipPath, lerr)
		}
	}

	d.mu.Lock()
	if d.cachedSecReg != nil &&
		d.cachedEquipPath == equipPath &&
		d.cachedEquipExists == exists &&
		d.cachedEquipModTime.Equal(modTime) &&
		d.cachedEquipSize == size {
		reg := d.cachedSecReg
		eq := d.cachedEquipCfg
		d.mu.Unlock()
		if d.SecretRegistry != nil {
			reg = d.SecretRegistry
		}
		return reg, eq, nil
	}
	d.mu.Unlock()

	loadedReg, loadedEq, err := secrets.LoadRegistryFromPath(equipPath, d.EnvLookup)
	if err != nil {
		d.mu.Lock()
		d.cachedSecReg = nil
		d.cachedEquipCfg = nil
		d.mu.Unlock()
		return nil, nil, err
	}

	d.mu.Lock()
	if d.cachedSecReg != nil &&
		d.cachedEquipPath == equipPath &&
		d.cachedEquipExists == exists &&
		d.cachedEquipModTime.Equal(modTime) &&
		d.cachedEquipSize == size {
		loadedReg = d.cachedSecReg
		loadedEq = d.cachedEquipCfg
	} else {
		d.cachedSecReg = loadedReg
		d.cachedEquipCfg = loadedEq
		d.cachedEquipPath = equipPath
		d.cachedEquipExists = exists
		d.cachedEquipModTime = modTime
		d.cachedEquipSize = size
	}
	d.mu.Unlock()

	if d.SecretRegistry != nil {
		return d.SecretRegistry, loadedEq, nil
	}
	return loadedReg, loadedEq, nil
}

func decodeArgs[T any](raw json.RawMessage) (T, error) {
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("invalid arguments: %w", err)
	}
	return out, nil
}

func registerContextAndMemoryTools(srv *Server, d *ServerDeps) {
	srv.RegisterTool(ToolDef{
		Name:        "ops_context",
		Description: "Return deterministic repo, checkpoint, active thread, and unread bus context in one call.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"mode":         map[string]any{"type": "string", "enum": []string{"delta", "full"}},
				"repo_path":    map[string]any{"type": "string"},
				"commit_limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				Mode        string `json:"mode"`
				RepoPath    string `json:"repo_path"`
				CommitLimit int    `json:"commit_limit"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			repo := strings.TrimSpace(args.RepoPath)
			if repo == "" {
				repo = d.effectiveRepoRoot()
			}
			b, err := contextbundle.Build(ctx, contextbundle.Options{
				Version:       d.Version,
				Commit:        d.Commit,
				CLISHA256Func: d.CLISHA256Func,
				LookPath:      d.LookPath,
				RepoRoot:      repo,
				Mode:          args.Mode,
				CommitLimit:   args.CommitLimit,
				Resolver:      d.Resolver,
				Memory:        d.Memory,
				Messages:      d.Messages,
				Cockpit:       d.Cockpit,
			})
			if err != nil {
				return ErrorResult("ops_context: " + err.Error())
			}
			return TextResult(b.FormatText())
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "search_memory",
		Description: "Search curated memory index (use get_memory_entry for bodies; fleet=true adds Cockpit hits).",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"query"},
			"properties": map[string]any{
				"query":     map[string]any{"type": "string"},
				"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
				"fleet":     map[string]any{"type": "boolean"},
				"thread":    map[string]any{"type": "string"},
				"tag":       map[string]any{"type": "string"},
				"project":   map[string]any{"type": "string"},
				"max_chars": map[string]any{"type": "integer", "minimum": 1},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				Query    string `json:"query"`
				Limit    int    `json:"limit"`
				Fleet    *bool  `json:"fleet"`
				Thread   string `json:"thread"`
				Tag      string `json:"tag"`
				Project  string `json:"project"`
				MaxChars *int   `json:"max_chars"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			res, err := memory.Search(ctx, d.Memory, d.Cockpit, memory.SearchInput{
				Query:    args.Query,
				Limit:    args.Limit,
				Fleet:    args.Fleet,
				Thread:   args.Thread,
				Tag:      args.Tag,
				Project:  args.Project,
				MaxChars: args.MaxChars,
			})
			if err != nil {
				return ErrorResult("search_memory: " + err.Error())
			}
			for _, fh := range res.FleetHits {
				d.cacheFleetMemoryHit(fh)
			}
			return TextResult(terminalText(res.FormatText()))
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "get_memory_entry",
		Description: "Hydrate a curated memory entry's full body and metadata by exact ID or unique prefix.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"id"},
			"properties": map[string]any{
				"id": map[string]any{"type": "string"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				ID string `json:"id"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			res, err := memory.Show(ctx, memory.ShowInput{
				ID:     args.ID,
				Memory: d.Memory,
				Fleet: func(ctx context.Context, idOrPrefix string) (cockpitapi.MemoryEntry, error) {
					fh, err := d.lookupFleetMemoryHit(idOrPrefix)
					if err != nil || !fh.Truncated {
						return memory.EntryFromHit(fh), err
					}
					// The server shortened this hit: answer only with the whole entry, by id.
					dataDir, derr := d.effectiveResolver().DataDir()
					if derr != nil {
						return cockpitapi.MemoryEntry{}, fmt.Errorf("%w: %v", memory.ErrFleetIncomplete, derr)
					}
					full, ferr := memory.FleetSource(d.Cockpit, dataDir, false)(ctx, nonEmptyOr(fh.ID, fh.OriginID))
					if ferr != nil {
						return cockpitapi.MemoryEntry{}, fmt.Errorf("%w: %w", memory.ErrFleetIncomplete, ferr)
					}
					return full, nil
				},
			})
			if err != nil {
				return ErrorResult("get_memory_entry: " + err.Error())
			}
			return TextResult(terminalText(res.FormatText()))
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "get_memory_summary",
		Description: "Return top curated memory entries ranked by effective recency score.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"top_n":   map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
				"project": map[string]any{"type": "string"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			if d.Memory == nil {
				return ErrorResult("get_memory_summary: memory store unavailable")
			}
			args, err := decodeArgs[struct {
				TopN    int    `json:"top_n"`
				Project string `json:"project"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			hits, err := d.Memory.Summary(ctx, args.Project, args.TopN)
			if err != nil {
				return ErrorResult("get_memory_summary: " + err.Error())
			}
			if len(hits) == 0 {
				return TextResult("No curated memory entries recorded.")
			}
			var sb strings.Builder
			sb.WriteString("Top curated memory entries:\n")
			for _, h := range hits {
				shortID := h.ID
				if len(shortID) > 8 {
					shortID = shortID[:8]
				}
				fmt.Fprintf(&sb, "- %s [%.2f %s] %s\n", shortID, h.EffectiveScore, h.Kind, h.Title)
			}
			return TextResult(strings.TrimRight(sb.String(), "\n"))
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "write_memory",
		Description: "Write a curated decision, dead-end, or invariant to memory.db (and Cockpit when configured).",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"title", "body"},
			"properties": map[string]any{
				"title":     map[string]any{"type": "string"},
				"body":      map[string]any{"type": "string"},
				"summary":   map[string]any{"type": "string"},
				"kind":      map[string]any{"type": "string"},
				"scope":     map[string]any{"type": "string"},
				"project":   map[string]any{"type": "string"},
				"tags":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"thread_id": map[string]any{"type": "string"},
				"repo_path": map[string]any{"type": "string"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			if d.Memory == nil {
				return ErrorResult("write_memory: memory store unavailable")
			}
			args, err := decodeArgs[struct {
				Title    string   `json:"title"`
				Body     string   `json:"body"`
				Summary  string   `json:"summary"`
				Kind     string   `json:"kind"`
				Scope    string   `json:"scope"`
				Project  string   `json:"project"`
				Tags     []string `json:"tags"`
				ThreadID string   `json:"thread_id"`
				RepoPath string   `json:"repo_path"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			if strings.TrimSpace(args.Title) == "" || strings.TrimSpace(args.Body) == "" {
				return ErrorResult("write_memory: title and body are required")
			}
			if args.ThreadID != "" {
				if err := SafeID(args.ThreadID); err != nil {
					return ErrorResult("write_memory: " + err.Error())
				}
			}
			project, perr := d.project(ctx, args.Project, args.RepoPath)
			if perr != nil {
				return ErrorResult("write_memory: " + perr.Error())
			}
			entry, err := d.Memory.WriteEntry(ctx, store.Entry{
				Project:       project,
				Scope:         nonEmptyOr(args.Scope, "project"),
				Runtime:       d.runtimeName(),
				OriginMachine: d.MachineID,
				Kind:          nonEmptyOr(args.Kind, "note"),
				Title:         args.Title,
				Summary:       args.Summary,
				Body:          args.Body,
				Tags:          args.Tags,
				ThreadID:      args.ThreadID,
			})
			if err != nil {
				return ErrorResult("write_memory: " + err.Error())
			}
			status := "LOCAL-ONLY"
			if d.Cockpit != nil && d.Cockpit.Configured() {
				if err := d.Cockpit.PushMemory(ctx, entry); err == nil {
					_ = d.Memory.MarkEntrySynced(ctx, entry.ID, "")
					status = "FLEET-OK"
				} else {
					status = fmt.Sprintf("LOCAL-ONLY (fleet push failed: %v)", err)
				}
			}
			return TextResult(fmt.Sprintf("Saved memory %s [%s]: %s (%s)", entry.ID, entry.Kind, entry.Title, status))
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "promote_memory",
		Description: "Stamp a curated memory entry as promoted into a canonical doc path so it is not re-proposed.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"id", "target_doc"},
			"properties": map[string]any{
				"id":         map[string]any{"type": "string"},
				"target_doc": map[string]any{"type": "string"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			if d.Memory == nil {
				return ErrorResult("promote_memory: memory store unavailable")
			}
			args, err := decodeArgs[struct {
				ID        string `json:"id"`
				TargetDoc string `json:"target_doc"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			if err := SafeID(args.ID); err != nil {
				return ErrorResult("promote_memory: " + err.Error())
			}
			entry, err := d.Memory.PromoteEntry(ctx, args.ID, args.TargetDoc)
			if err != nil {
				return ErrorResult("promote_memory: " + err.Error())
			}
			return TextResult(fmt.Sprintf("Marked memory %s promoted -> %s (at %s)", entry.ID, entry.PromotedTo, entry.PromotedAt))
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "manage_thread",
		Description: "Start, close, reopen, or list lightweight multi-session work-arc threads in memory.db.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"action"},
			"properties": map[string]any{
				"action":  map[string]any{"type": "string", "enum": []string{"start", "close", "reopen", "list"}},
				"name":    map[string]any{"type": "string"},
				"id":      map[string]any{"type": "string"},
				"scope":   map[string]any{"type": "string"},
				"project": map[string]any{"type": "string"},
				"summary": map[string]any{"type": "string"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			if d.Memory == nil {
				return ErrorResult("manage_thread: memory store unavailable")
			}
			args, err := decodeArgs[struct {
				Action  string `json:"action"`
				Name    string `json:"name"`
				ID      string `json:"id"`
				Scope   string `json:"scope"`
				Project string `json:"project"`
				Summary string `json:"summary"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			switch args.Action {
			case "start":
				proj, perr := d.project(ctx, args.Project, "")
				if perr != nil {
					return ErrorResult("manage_thread: " + perr.Error())
				}
				th, err := d.Memory.StartThread(ctx, store.Thread{
					Name:    args.Name,
					Project: proj,
					Scope:   nonEmptyOr(args.Scope, "project"),
					Summary: args.Summary,
				})
				if err != nil {
					return ErrorResult("manage_thread: " + err.Error())
				}
				return TextResult(fmt.Sprintf("Started thread %s (%s): %s", th.ID, th.Scope, th.Name))
			case "close":
				if err := SafeID(args.ID); err != nil {
					return ErrorResult("manage_thread: " + err.Error())
				}
				th, err := d.Memory.CloseThread(ctx, args.ID)
				if err != nil {
					return ErrorResult("manage_thread: " + err.Error())
				}
				return TextResult(fmt.Sprintf("Closed thread %s: %s", th.ID, th.Name))
			case "reopen":
				if err := SafeID(args.ID); err != nil {
					return ErrorResult("manage_thread: " + err.Error())
				}
				th, err := d.Memory.ReopenThread(ctx, args.ID)
				if err != nil {
					return ErrorResult("manage_thread: " + err.Error())
				}
				return TextResult(fmt.Sprintf("Reopened thread %s: %s", th.ID, th.Name))
			case "list":
				items, err := d.Memory.ListThreads(ctx, "all", args.Project, 50)
				if err != nil {
					return ErrorResult("manage_thread: " + err.Error())
				}
				if len(items) == 0 {
					return TextResult("No threads recorded.")
				}
				var sb strings.Builder
				for _, th := range items {
					fmt.Fprintf(&sb, "- %s [%s/%s] %s\n", th.ID, th.Status, th.Scope, th.Name)
				}
				return TextResult(strings.TrimRight(sb.String(), "\n"))
			default:
				return ErrorResult(fmt.Sprintf("manage_thread: unknown action %q", args.Action))
			}
		},
	})
}

func registerOpsTools(srv *Server, d *ServerDeps) {
	srv.RegisterTool(ToolDef{
		Name:        "ops_tasks",
		Description: "Manage repository issues via GitHub Issues (gh CLI; replaces retired backlog.json).",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"action"},
			"properties": map[string]any{
				"action": map[string]any{"type": "string", "enum": []string{"list", "get", "create", "comment", "close"}},
				"repo":   map[string]any{"type": "string"},
				"state":  map[string]any{"type": "string"},
				"title":  map[string]any{"type": "string"},
				"body":   map[string]any{"type": "string"},
				"number": map[string]any{"type": "integer", "minimum": 1},
				"labels": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				Action string   `json:"action"`
				Repo   string   `json:"repo"`
				State  string   `json:"state"`
				Title  string   `json:"title"`
				Body   string   `json:"body"`
				Number int      `json:"number"`
				Labels []string `json:"labels"`
				Limit  int      `json:"limit"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			var ghArgs []string
			switch args.Action {
			case "list":
				st := nonEmptyOr(args.State, "open")
				switch st {
				case "open", "closed", "all":
				default:
					return ErrorResult(fmt.Sprintf("ops_tasks list: invalid state %q (expected open, closed, or all)", st))
				}
				lim := args.Limit
				if lim <= 0 {
					lim = 20
				}
				ghArgs = []string{"issue", "list", "--state", st, "--limit", strconv.Itoa(lim)}
			case "get":
				if args.Number <= 0 {
					return ErrorResult("ops_tasks get: positive issue number is required")
				}
				ghArgs = []string{"issue", "view", strconv.Itoa(args.Number)}
			case "create":
				if strings.TrimSpace(args.Title) == "" {
					return ErrorResult("ops_tasks create: title is required")
				}
				ghArgs = []string{"issue", "create", "--title", args.Title, "--body", args.Body}
				for _, lb := range args.Labels {
					if err := SafeID(lb); err != nil {
						return ErrorResult("ops_tasks create: invalid label " + err.Error())
					}
					ghArgs = append(ghArgs, "--label", lb)
				}
			case "comment":
				if args.Number <= 0 || strings.TrimSpace(args.Body) == "" {
					return ErrorResult("ops_tasks comment: positive number and body are required")
				}
				ghArgs = []string{"issue", "comment", strconv.Itoa(args.Number), "--body", args.Body}
			case "close":
				if args.Number <= 0 {
					return ErrorResult("ops_tasks close: positive issue number is required")
				}
				ghArgs = []string{"issue", "close", strconv.Itoa(args.Number)}
			default:
				return ErrorResult(fmt.Sprintf("ops_tasks: unknown action %q", args.Action))
			}
			if repo := strings.TrimSpace(args.Repo); repo != "" {
				if err := SafeOwnerRepo(repo); err != nil {
					return ErrorResult("ops_tasks: " + err.Error())
				}
				ghArgs = append(ghArgs, "--repo", repo)
			}
			runner := d.GHRunner
			if runner == nil {
				runner = defaultGHRunner
			}
			out, err := runner(ctx, d.effectiveRepoRoot(), ghArgs...)
			if err != nil {
				return ErrorResult(fmt.Sprintf("ops_tasks: %v\n%s", err, strings.TrimSpace(string(out))))
			}
			return TextResult(strings.TrimSpace(string(out)))
		},
	})

	srv.RegisterTool(ToolDef{
		Name:        "ops_fleet",
		Description: "Return machine identity, harnesses, MCP catalog, secret-ref states, Cockpit config, and Fleet Index.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"include_health": map[string]any{"type": "boolean"},
				"detail":         map[string]any{"type": "boolean"},
			},
		},
		Handler: func(ctx context.Context, raw json.RawMessage) CallResult {
			args, err := decodeArgs[struct {
				IncludeHealth bool `json:"include_health"`
				Detail        bool `json:"detail"`
			}](raw)
			if err != nil {
				return ErrorResult(err.Error())
			}
			var sb strings.Builder
			fmt.Fprintf(&sb, "Machine: %s | Runtime: %s\n", d.MachineID, d.runtimeName())
			if len(d.HarnessIDs) > 0 {
				fmt.Fprintf(&sb, "Supported harnesses: %s\n", strings.Join(d.HarnessIDs, ", "))
			}

			if pPath, err := d.Resolver.ProfilePath(); err == nil {
				if b, err := os.ReadFile(pPath); err == nil {
					if prof, err := formats.LoadProfileYAML(b); err == nil {
						fmt.Fprintf(&sb, "Default profile: %s\n", nonEmptyOr(prof.DefaultProfile, "standard"))
						mcpNames := make([]string, 0, len(prof.MCPs))
						for k := range prof.MCPs {
							mcpNames = append(mcpNames, k)
						}
						sort.Strings(mcpNames)
						if len(mcpNames) > 0 {
							fmt.Fprintf(&sb, "Profile MCPs: %s\n", strings.Join(mcpNames, ", "))
						}
					}
				}
			}

			if reg, eq, err := d.secretRegistryForEquip(true); err != nil {
				return ErrorResult("ops_fleet: " + RedactDLP(err.Error()))
			} else if eq != nil {
				checks := reg.CheckAll(ctx, eq.Secrets)
				sb.WriteString("Equip secret refs (status only, values never shown):\n")
				for _, ch := range checks {
					fmt.Fprintf(&sb, "  - %-20s [%s] (%s)\n", ch.Name, ch.State, ch.Ref)
				}
			}

			if d.Cockpit != nil && d.Cockpit.Configured() {
				cfg := d.Cockpit.Config()
				fmt.Fprintf(&sb, "Cockpit: api=%s ingest=%s\n", cfg.APIURL, cfg.IngestURL)
				if args.IncludeHealth {
					// Reachability, not rooms: the handshake route answers on every
					// server (a legacy one with a 404, which is still reachable), so a
					// Cockpit that does not offer rooms is not reported degraded.
					_, rerr := d.Cockpit.GetMeta(ctx)
					if errors.Is(rerr, cockpit.ErrLegacyServer) {
						rerr = nil
					}
					if rerr != nil {
						fmt.Fprintf(&sb, "Cockpit connectivity: degraded (%v)\n", rerr)
					} else {
						sb.WriteString("Cockpit connectivity: reachable\n")
					}
				}
			} else {
				sb.WriteString("Cockpit: unconfigured (standalone mode)\n")
			}
			if idx, _, ferr := fleetindex.Load(d.Resolver); ferr != nil {
				fmt.Fprintf(&sb, "Fleet Index warning: %v\n", ferr)
			} else if idx != nil {
				var rendered string
				if args.Detail {
					rendered = fleetindex.FormatFull(idx)
				} else {
					rendered = fleetindex.FormatCompact(idx)
				}
				if rendered != "" {
					sb.WriteByte('\n')
					sb.WriteString(rendered)
					sb.WriteByte('\n')
				}
			}
			return TextResult(strings.TrimRight(sb.String(), "\n"))
		},
	})
}

func nonEmptyOr(v, fallback string) string {
	if t := strings.TrimSpace(v); t != "" {
		return t
	}
	return fallback
}
