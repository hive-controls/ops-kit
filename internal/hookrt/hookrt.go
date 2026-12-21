// Package hookrt implements the cross-harness stdin/stdout protocol adapters
// for opskit hook <claude|gemini|antigravity> <event>.
package hookrt

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/contextbundle"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/gitgate"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/store"
)

// Options configures hookrt.Run behavior and test overrides.
type Options struct {
	Harness        string
	Event          string
	Version        string
	Commit         string
	CLISHA256Func  func() string
	HomeDir        string
	DataDir        string
	EquipPath      string
	Resolver       *paths.Resolver
	OverridesDir   string
	LookPath       func(string) (string, error)
	PolicyOverride *formats.PolicyConfig
	RTKOverride    *bool
	// HookTimeout overrides the harness hook timeout (profile hooks.timeout_seconds) from which the
	// lifecycle hook budget is derived, used as given (no minimum); zero means use the profile.
	HookTimeout time.Duration
	// Now returns the time this process began answering; nil means time.Now. Tests move it to
	// stand for time already spent before the lifecycle hooks start.
	Now                 func() time.Time
	SessionStartContext func(ctx context.Context, repoRoot string) string
	CockpitHTTPClient   *http.Client
	SelfHealStartFunc   func(bin string, args []string) error
	// ApprovalsInput lets a test change what the phone-approval checks see (for example force the state to armed,
	// which no shipped code path can reach yet). The opskit binary never sets it.
	ApprovalsInput func(*approvals.Input)
	// ApprovalsState replaces approvals.StateOf, for a test that arms phone approval end to end (the switch,
	// verifierBuilt, stays off in the binary). The opskit binary never sets it.
	ApprovalsState approvals.StateFunc
	// DialectGOOS is a test seam; the opskit binary never sets it. When set, it chooses which operating system's
	// row of the measured dialect table (DialectFor, ShellMeasured) the hook and its re-derivation for the daemon
	// (Rederive) read, in place of the resolver's GOOS. It changes nothing else: paths, the machine id, the trust
	// file and the state still come from the resolver. It exists because the only measured shell today is
	// Antigravity's run_command on Windows, so on Linux and macOS the armed path could not be exercised at all:
	// a resolver that plays Windows there also builds Windows paths, which do not exist on the host. It can only
	// select a row that is in the table; it can never make an unmeasured harness and shell count as measured.
	DialectGOOS string
}

// dialectOS is the operating system whose row of the measured dialect table the hook reads: the test seam
// DialectGOOS when set, else the resolver's GOOS, exactly as before the seam.
func dialectOS(opts Options, res paths.Resolver) string {
	if opts.DialectGOOS != "" {
		return opts.DialectGOOS
	}
	return res.GOOS
}

type parsedHookPayload struct {
	Event      string
	ToolName   string
	Command    string
	CommandKey string
	Paths      []string
	Cwd        string
	// SessionID is the harness session the call belongs to, read from the key that harness uses (sessionIDKeys).
	SessionID string
}

// sessionIDKeys is where each harness names its session in a hook payload (ADR-0008 amendment, A5). Only that key is
// read: a payload of one harness that carries another's key names no session.
//
//	claude:      session_id      documented (Claude Code hooks reference); the repository's fixtures carry it
//	gemini:      session_id      documented only, not observed
//	antigravity: conversationId  measured in a real Windows payload (CLI 1.5.32)
var sessionIDKeys = map[string]string{
	"claude":      "session_id",
	"gemini":      "session_id",
	"antigravity": "conversationId",
}

// Run evaluates one hook invocation from stdin against policy and writes the
// harness-native JSON decision to stdout, returning the process exit code.
//
// Every refusal of a PreToolUse call is spoken by emitDeny, the one place that knows how each
// harness hears a refusal (Antigravity honours a deny only as exit 0 with deny JSON; any other exit
// lets the call run). An internal panic during a PreToolUse call is turned into that same refusal.
func Run(opts Options, stdin io.Reader, stdout, stderr io.Writer) (code int) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	started := now()
	harnessName := strings.ToLower(strings.TrimSpace(opts.Harness))
	switch harnessName {
	case "claude", "gemini", "antigravity":
	default:
		fmt.Fprintf(stderr, "opskit hook: unsupported harness %q (verified: claude, gemini, antigravity)\n", opts.Harness)
		return 2
	}
	// eventName is refreshed once the payload names the event, so a panic is refused or re-raised by
	// the event actually being served.
	eventName := strings.TrimSpace(opts.Event)
	defer func() {
		if r := recover(); r != nil {
			if !isPreToolEvent(eventName) {
				panic(r)
			}
			fmt.Fprintf(stderr, "opskit hook: internal error: %v\n", r)
			code = emitDeny(harnessName, eventName, "opskit hook internal error; refusing the call", stdout)
		}
	}()

	raw, err := io.ReadAll(stdin)
	if err != nil {
		return emitDeny(harnessName, opts.Event, fmt.Sprintf("read hook stdin: %v", err), stdout)
	}

	payload, parseErr := parsePayload(harnessName, opts.Event, raw)
	if parseErr != nil {
		if isPreToolEvent(opts.Event) {
			return emitDeny(harnessName, opts.Event, fmt.Sprintf("invalid hook payload JSON: %v", parseErr), stdout)
		}
		_, _ = io.WriteString(stdout, "{}\n")
		return 0
	}

	eventName = payload.Event
	if strings.TrimSpace(opts.Event) != "" {
		eventName = strings.TrimSpace(opts.Event)
	}
	res := resolvePaths(opts)
	cwd := resolveCwd(payload.Cwd)
	repoRoot := findRepoRoot(cwd)
	cfgCache := &hookConfigCache{}
	clock, cancelClock := newEventClock(opts, res, cfgCache, started)
	defer cancelClock()

	if isSessionStartEvent(eventName) {
		text := buildSessionStartContext(opts, res, cfgCache, repoRoot, stderr)
		if hookOuts := runSessionStartLifecycleHooks(clock, opts, res, cfgCache, harnessName, repoRoot, cwd, stderr); len(hookOuts) > 0 {
			text = appendBoundedHookContext(text, hookOuts)
		}
		return emitSessionStart(harnessName, text, stdout)
	}
	if isPostToolEvent(eventName) {
		runPostOrStopLifecycleHooks(clock, opts, res, cfgCache, "PostToolUse", harnessName, repoRoot, cwd, payload, stderr)
		_, _ = io.WriteString(stdout, "{}\n")
		return 0
	}
	if isStopEvent(eventName) {
		runPostOrStopLifecycleHooks(clock, opts, res, cfgCache, "Stop", harnessName, repoRoot, cwd, payload, stderr)
		_, _ = io.WriteString(stdout, "{}\n")
		return 0
	}
	if !isPreToolEvent(eventName) {
		_, _ = io.WriteString(stdout, "{}\n")
		return 0
	}

	dataDir := resolveDataDir(opts, res)
	polCfg, approval, rtkEnabled := loadEffectivePolicy(opts, res, cfgCache, dataDir, repoRoot)
	overridesDir := strings.TrimSpace(opts.OverridesDir)
	if overridesDir == "" {
		home := resolveHome(opts.HomeDir, res)
		if home != "" {
			overridesDir = filepath.Join(home, ".opskit")
		}
	}

	// Decide consumes nothing; the overrides it relies on are consumed only after the lifecycle hooks pass, so a
	// call the hooks block never spends a token.
	dialect := DialectFor(harnessName, payload.ToolName, dialectOS(opts, res))
	decision := policy.Decide(policy.Request{
		ToolName:     payload.ToolName,
		Command:      payload.Command,
		Dialect:      dialect,
		Paths:        payload.Paths,
		Cwd:          cwd,
		RepoRoot:     repoRoot,
		Harness:      harnessName,
		Event:        eventName,
		Policy:       polCfg,
		RTKRewrite:   rtkEnabled,
		OverridesDir: overridesDir,
		LookPath:     opts.LookPath,
		DataDir:      dataDir,
		Unapproved:   approval.Unapproved,
		ApprovalRoot: approval.Root,
		ApprovalErr:  approval.Err,
	})

	if _, ok := decision.Denied(); ok {
		// A refusal a phone approval may cover: only then, and only with a trust file, is a remote token read
		// (Decide again with Request.Remote). Without a trust file nothing more is read and the refusal stays as is.
		if remote := remoteChecker(opts, res, cfgCache, dataDir, overridesDir, harnessName, payload, cwd, repoRoot); remote != nil {
			decision = policy.Decide(policy.Request{
				ToolName:     payload.ToolName,
				Command:      payload.Command,
				Dialect:      dialect,
				Paths:        payload.Paths,
				Cwd:          cwd,
				RepoRoot:     repoRoot,
				Harness:      harnessName,
				Event:        eventName,
				Policy:       polCfg,
				RTKRewrite:   rtkEnabled,
				OverridesDir: overridesDir,
				LookPath:     opts.LookPath,
				DataDir:      dataDir,
				Unapproved:   approval.Unapproved,
				ApprovalRoot: approval.Root,
				ApprovalErr:  approval.Err,
				Remote:       *remote,
			})
		}
	}
	if denied, ok := decision.Denied(); ok {
		line := phoneApprovalLine(opts, res, cfgCache, dataDir, overridesDir, harnessName, dialect, payload, cwd, repoRoot, decision, now)
		return emitDeny(harnessName, eventName, withLine(denied.Reason, line), stdout)
	}
	if blocked, reason := runPreToolLifecycleHooks(clock, opts, res, cfgCache, harnessName, repoRoot, cwd, payload, stderr); blocked {
		return emitDeny(harnessName, eventName, reason, stdout)
	}
	evalRes := decision.Commit()
	if evalRes.Decision == policy.DecisionDeny {
		return emitDeny(harnessName, eventName, evalRes.Reason, stdout)
	}
	return emitAllow(harnessName, eventName, payload.CommandKey, evalRes.RewrittenCommand, stdout)
}

func isPreToolEvent(ev string) bool {
	switch strings.ToLower(strings.TrimSpace(ev)) {
	case "", "pretooluse", "beforetool", "pre_tool_use", "before_tool":
		return true
	default:
		return false
	}
}

func isSessionStartEvent(ev string) bool {
	switch strings.ToLower(strings.TrimSpace(ev)) {
	case "sessionstart", "session_start":
		return true
	default:
		return false
	}
}

func isPostToolEvent(ev string) bool {
	switch strings.ToLower(strings.TrimSpace(ev)) {
	case "posttooluse", "aftertool", "post_tool_use", "after_tool":
		return true
	default:
		return false
	}
}

func isStopEvent(ev string) bool {
	return strings.ToLower(strings.TrimSpace(ev)) == "stop"
}

func buildSessionStartContext(opts Options, res paths.Resolver, cache *hookConfigCache, repoRoot string, stderr io.Writer) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if opts.SessionStartContext != nil {
		return strings.TrimSpace(opts.SessionStartContext(ctx, repoRoot))
	}

	var memStore *store.MemoryStore
	if memPath, err := res.MemoryDBPath(); err == nil {
		if _, serr := os.Stat(memPath); serr == nil {
			if st, oerr := store.OpenMemoryStore(memPath); oerr == nil {
				memStore = st
				defer func() { _ = memStore.Close() }()
			}
		}
	}
	var msgStore *store.MessageStore
	if msgPath, err := res.MessagesDBPath(); err == nil {
		if _, serr := os.Stat(msgPath); serr == nil {
			if st, oerr := store.OpenMessageStore(msgPath); oerr == nil {
				msgStore = st
				defer func() { _ = msgStore.Close() }()
			}
		}
	}

	var cpClient *cockpit.Client
	if prof, _, perr := cache.getProfile(res); perr != nil {
		if stderr != nil {
			fmt.Fprintf(stderr, "opskit hook: SessionStart profile load: %v\n", perr)
		}
	} else {
		var equipOverride string
		if strings.TrimSpace(opts.EquipPath) != "" {
			equipOverride = strings.TrimSpace(opts.EquipPath)
		}
		cp, _, cerr := cockpit.LoadClient(cockpit.LoadOptions{
			Resolver:   res,
			Profile:    &prof,
			EquipPath:  equipOverride,
			EnvLookup:  os.LookupEnv,
			HTTPClient: opts.CockpitHTTPClient,
		})
		if cerr != nil {
			if stderr != nil {
				fmt.Fprintf(stderr, "opskit hook: SessionStart cockpit load: %v\n", cerr)
			}
		} else if cp != nil {
			cpClient = cp
		}
	}

	bundle, err := contextbundle.Build(ctx, contextbundle.Options{
		Version:       opts.Version,
		Commit:        opts.Commit,
		CLISHA256Func: opts.CLISHA256Func,
		LookPath:      opts.LookPath,
		RepoRoot:      repoRoot,
		Mode:          "delta",
		CommitLimit:   5,
		FleetTimeout:  1200 * time.Millisecond,
		Resolver:      res,
		Memory:        memStore,
		Messages:      msgStore,
		Cockpit:       cpClient,
	})
	if err != nil {
		return ""
	}
	if bundle.Staleness != nil && (opts.SelfHealStartFunc != nil || !isHookTestMode(res)) {
		cfgDir, _ := res.ConfigDir()
		homeDir := resolveHome(opts.HomeDir, res)
		shRes := daemon.MaybeSelfHeal(daemon.SelfHealOptions{
			DataDir:   resolveDataDir(opts, res),
			ConfigDir: cfgDir,
			HomeDir:   homeDir,
			TargetOS:  res.GOOS,
			Staleness: bundle.Staleness,
			StartFunc: opts.SelfHealStartFunc,
		})
		if shRes.Triggered {
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("daemon self-heal: triggered background restart (%s)", shRes.Reason))
		}
		if shRes.Error != "" {
			cleanErr := redact.DLP(shRes.Error)
			bundle.Warnings = append(bundle.Warnings, fmt.Sprintf("daemon self-heal failed (%s): %s", shRes.Reason, cleanErr))
			if stderr != nil {
				fmt.Fprintf(stderr, "opskit hook: daemon self-heal failed (%s): %s\n", shRes.Reason, cleanErr)
			}
		}
	}
	return strings.TrimSpace(bundle.FormatText())
}

func isHookTestMode(res paths.Resolver) bool {
	lookup := res.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	v, ok := lookup("OPSKIT_TEST_MODE")
	if !ok {
		return false
	}
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "1" || v == "true" || v == "yes"
}

func emitSessionStart(harnessName, text string, stdout io.Writer) int {
	if strings.TrimSpace(text) == "" {
		_, _ = io.WriteString(stdout, "{}\n")
		return 0
	}
	switch harnessName {
	case "antigravity":
		writeJSON(stdout, map[string]any{
			"injectSteps": []any{
				map[string]any{
					"systemMessage": map[string]any{
						"systemMessage": text,
					},
				},
			},
		})
		return 0
	case "claude", "gemini":
		writeJSON(stdout, map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":     "SessionStart",
				"additionalContext": text,
			},
		})
		return 0
	default:
		_, _ = io.WriteString(stdout, "{}\n")
		return 0
	}
}

func parsePayload(harnessName, fallbackEvent string, raw []byte) (parsedHookPayload, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		if isPreToolEvent(fallbackEvent) {
			return parsedHookPayload{}, fmt.Errorf("empty stdin JSON")
		}
		return parsedHookPayload{Event: fallbackEvent}, nil
	}

	var doc map[string]any
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return parsedHookPayload{}, err
	}

	var out parsedHookPayload
	out.Event = firstString(doc, "hook_event_name", "hookEventName")
	if out.Event == "" {
		out.Event = fallbackEvent
	}
	if key := sessionIDKeys[harnessName]; key != "" {
		out.SessionID = firstString(doc, key)
	}
	out.Cwd = firstString(doc, "cwd")
	if out.Cwd == "" {
		if ws, ok := doc["workspacePaths"].([]any); ok && len(ws) > 0 {
			if s, ok := ws[0].(string); ok {
				out.Cwd = s
			}
		}
	}

	var argsMap map[string]any
	if harnessName == "antigravity" {
		if tc, ok := doc["toolCall"].(map[string]any); ok {
			out.ToolName = firstString(tc, "name")
			if a, ok := tc["args"].(map[string]any); ok {
				argsMap = a
			}
		}
	}
	if out.ToolName == "" {
		out.ToolName = firstString(doc, "tool_name", "toolName")
	}
	if argsMap == nil {
		if a, ok := doc["tool_input"].(map[string]any); ok {
			argsMap = a
		} else if a, ok := doc["toolInput"].(map[string]any); ok {
			argsMap = a
		}
	}

	if argsMap != nil {
		for _, k := range []string{"CommandLine", "command", "cmd"} {
			if s, ok := argsMap[k].(string); ok && strings.TrimSpace(s) != "" {
				out.Command = s
				out.CommandKey = k
				break
			}
		}
		for _, k := range []string{"file_path", "path", "TargetFile", "target_file", "Path", "AbsolutePath", "DirectoryPath", "notebook_path", "target", "source", "destination"} {
			if s, ok := argsMap[k].(string); ok && strings.TrimSpace(s) != "" {
				out.Paths = append(out.Paths, s)
			}
		}
		if arr, ok := argsMap["paths"].([]any); ok {
			for _, item := range arr {
				if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
					out.Paths = append(out.Paths, s)
				}
			}
		}
	}
	return out, nil
}

func emitDeny(harnessName, eventName, reason string, stdout io.Writer) int {
	switch harnessName {
	case "claude":
		ev := strings.TrimSpace(eventName)
		if ev == "" {
			ev = "PreToolUse"
		}
		writeJSON(stdout, map[string]any{
			"hookSpecificOutput": map[string]any{
				"hookEventName":            ev,
				"permissionDecision":       "deny",
				"permissionDecisionReason": reason,
			},
		})
		return 2
	case "gemini":
		writeJSON(stdout, map[string]any{
			"decision": "deny",
			"reason":   reason,
		})
		return 2
	case "antigravity":
		writeJSON(stdout, map[string]any{
			"decision": "deny",
			"reason":   reason,
		})
		return 0
	default:
		return 2
	}
}

func emitAllow(harnessName, eventName, cmdKey, rewritten string, stdout io.Writer) int {
	switch harnessName {
	case "claude":
		if rewritten != "" {
			if cmdKey == "" {
				cmdKey = "command"
			}
			ev := strings.TrimSpace(eventName)
			if ev == "" {
				ev = "PreToolUse"
			}
			writeJSON(stdout, map[string]any{
				"hookSpecificOutput": map[string]any{
					"hookEventName":      ev,
					"permissionDecision": "allow",
					"updatedInput": map[string]any{
						cmdKey: rewritten,
					},
				},
			})
			return 0
		}
		_, _ = io.WriteString(stdout, "{}\n")
		return 0
	case "gemini":
		writeJSON(stdout, map[string]any{"decision": "allow"})
		return 0
	case "antigravity":
		if rewritten != "" {
			if cmdKey == "" {
				cmdKey = "CommandLine"
			}
			writeJSON(stdout, map[string]any{
				"decision": "allow",
				"overwrite": map[string]any{
					cmdKey: rewritten,
				},
			})
			return 0
		}
		writeJSON(stdout, map[string]any{"decision": "allow"})
		return 0
	default:
		_, _ = io.WriteString(stdout, "{}\n")
		return 0
	}
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func findRepoRoot(start string) string {
	if strings.TrimSpace(start) == "" {
		return ""
	}
	cur := filepath.Clean(start)
	for {
		if _, err := os.Stat(filepath.Join(cur, ".opskit.yaml")); err == nil {
			return cur
		}
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

func resolveCwd(rawCwd string) string {
	cwd := strings.TrimSpace(rawCwd)
	if cwd == "" {
		if wd, err := os.Getwd(); err == nil {
			cwd = wd
		}
	}
	return cwd
}

func resolvePaths(opts Options) paths.Resolver {
	res := paths.Default()
	if opts.Resolver != nil {
		res = *opts.Resolver
	}
	if strings.TrimSpace(opts.HomeDir) != "" && (opts.Resolver == nil || opts.Resolver.HomeDir == nil) {
		home := opts.HomeDir
		res.HomeDir = func() (string, error) { return home, nil }
	}
	return res
}

func resolveDataDir(opts Options, res paths.Resolver) string {
	if strings.TrimSpace(opts.DataDir) != "" {
		return opts.DataDir
	}
	dir, err := res.DataDir()
	if err != nil {
		return ""
	}
	return dir
}

func resolveEquipPath(opts Options, res paths.Resolver) (string, error) {
	if strings.TrimSpace(opts.EquipPath) != "" {
		return strings.TrimSpace(opts.EquipPath), nil
	}
	p, err := res.EquipPath()
	if err != nil {
		return "", fmt.Errorf("resolve equip.yaml path: %w", err)
	}
	return p, nil
}

func resolveHome(override string, res paths.Resolver) string {
	if strings.TrimSpace(override) != "" {
		return override
	}
	home, err := res.Home()
	if err != nil {
		return ""
	}
	return home
}

// loadEffectivePolicy returns the policy the floor applies: the repository's .opskit.yaml without every weakening
// no human approved (gitgate.ApplyPolicyApproval), or opts.PolicyOverride as given.
func loadEffectivePolicy(opts Options, res paths.Resolver, cache *hookConfigCache, dataDir, repoRoot string) (formats.PolicyConfig, gitgate.PolicyApproval, bool) {
	var pol formats.PolicyConfig
	var approval gitgate.PolicyApproval
	if opts.PolicyOverride != nil {
		pol = *opts.PolicyOverride
	} else if repoRoot != "" {
		if cfg, present, err := cache.getOpskit(repoRoot); err == nil && present && cfg.Policy != nil {
			pol, approval = gitgate.ApplyPolicyApproval(dataDir, repoRoot, *cfg.Policy)
		}
	}

	rtk := false
	if opts.RTKOverride != nil {
		rtk = *opts.RTKOverride
	} else {
		if prof, present, perr := cache.getProfile(res); perr == nil && present && prof.Hooks != nil && prof.Hooks.RTKRewrite != nil {
			rtk = *prof.Hooks.RTKRewrite
		}
		if pol.RTKRewrite != nil {
			rtk = *pol.RTKRewrite
		}
	}
	return pol, approval, rtk
}

// withLine adds one line to a refusal; an empty line leaves it exactly as it was.
func withLine(reason, line string) string {
	if line == "" {
		return reason
	}
	return reason + "\n" + line
}

// phoneApprovalLine is the one line a policy refusal gains about phone approval, "" when this machine has no
// approvals trust file (the refusal then stays byte for byte what it was). It only reads, except when the state is
// armed and every check passes: then approvals.Offer writes the request to the local inbox. It never turns the
// refusal into anything else. The state also checks the overrides folder the hook reads tokens from (review S-5).
func phoneApprovalLine(opts Options, res paths.Resolver, cache *hookConfigCache, dataDir, overridesDir, harnessName string, dialect policy.Dialect, payload parsedHookPayload, cwd, repoRoot string, decision policy.Decision, now func() time.Time) string {
	trust, terr := approvals.LoadTrust(dataDir)
	state, why := approvals.StateOfMachineWith(dataDir, overridesDir, trust, terr, now(), opts.ApprovalsState)
	if state == approvals.StateAbsent && opts.ApprovalsInput == nil {
		return ""
	}
	in := approvals.Input{
		State: state, StateReason: why, Trust: trust, Findings: decision.Findings(), Dialect: dialect,
		Tool: payload.ToolName, Command: payload.Command, Paths: payload.Paths, Cwd: cwd, RepoRoot: repoRoot,
		Harness: harnessName, SessionID: payload.SessionID, Now: now(),
		ShellMeasured: ShellMeasured(harnessName, payload.ToolName, dialectOS(opts, res)),
	}
	if state == approvals.StateArmed || state == approvals.StateLive || opts.ApprovalsInput != nil {
		in.MachineID, in.DaemonSession = machineFacts(res, cache)
	}
	if opts.ApprovalsInput != nil {
		opts.ApprovalsInput(&in)
	}
	return approvals.Line(in, approvals.Offer(dataDir, in))
}

// machineFacts reads the machine id the Cockpit knows this machine by (profile.yaml and the environment), and
// whether this session was started by the opskit daemon: the daemon marks every harness session it launches (a
// session start or a relay turn) with approvals.DaemonSessionEnv in the session's environment. The mark is recorded
// in the request; it never stops an offer (owner decision O4).
func machineFacts(res paths.Resolver, cache *hookConfigCache) (machineID string, daemonSession bool) {
	lookup := res.LookupEnv
	if lookup == nil {
		lookup = os.LookupEnv
	}
	if v, ok := lookup(approvals.DaemonSessionEnv); ok && strings.TrimSpace(v) != "" {
		daemonSession = true
	}
	prof, _, err := cache.getProfile(res)
	if err != nil {
		return "", daemonSession
	}
	cfg := cockpit.ResolveConfig(prof, lookup)
	return strings.TrimSpace(cfg.MachineID), daemonSession
}

// hookState is the state function the hook uses: approvals.StateOf, or the test's, then the test's ApprovalsInput
// change of the state.
func hookState(opts Options) approvals.StateFunc {
	base := opts.ApprovalsState
	if base == nil {
		base = approvals.StateOf
	}
	if opts.ApprovalsInput == nil {
		return base
	}
	return func(t approvals.Trust, err error) (approvals.State, string) {
		st, why := base(t, err)
		in := approvals.Input{State: st, StateReason: why, Trust: t}
		opts.ApprovalsInput(&in)
		return in.State, in.StateReason
	}
}

// remoteChecker is the check of phone-approval tokens for this call, or nil when this machine has no trust file or
// phone approval is not armed: then no remote token is read. A token is checked against the trust file alone (not
// the daemon's report), so a moment without the Cockpit does not stop an approved retry.
func remoteChecker(opts Options, res paths.Resolver, cache *hookConfigCache, dataDir, overridesDir, harnessName string, payload parsedHookPayload, cwd, repoRoot string) *policy.RemoteTokens {
	trust, terr := approvals.LoadTrust(dataDir)
	if terr == nil && !trust.Present {
		return nil
	}
	state := hookState(opts)
	if st, _ := state(trust, terr); st != approvals.StateArmed && st != approvals.StateLive {
		return nil
	}
	machineID, _ := machineFacts(res, cache)
	var rt policy.RemoteTokens = approvals.RemoteChecker{
		DataDir: dataDir, MachineID: machineID, State: state, OverridesDir: overridesDir,
		Call: approvals.CommandInput{Tool: payload.ToolName, Command: payload.Command, Paths: payload.Paths, Cwd: cwd, RepoRoot: repoRoot, Harness: harnessName, SessionID: payload.SessionID},
	}
	return &rt
}

// Rederive is the hook's own reading of a call, for the daemon's intake of the inbox (approvals.DeriveFunc): the
// repository found from the call's folder, its effective policy, the dialect table and policy.Decide with no
// overrides folder, exactly as the hook runs them. A call the floor does not refuse is an error.
func Rederive(opts Options) approvals.DeriveFunc {
	return func(call approvals.CommandInput) (approvals.Derived, error) {
		res := resolvePaths(opts)
		dataDir := resolveDataDir(opts, res)
		cwd := strings.TrimSpace(call.Cwd)
		if cwd == "" || !filepath.IsAbs(cwd) {
			return approvals.Derived{}, fmt.Errorf("the call's folder is not an absolute path")
		}
		repoRoot := findRepoRoot(cwd)
		cache := &hookConfigCache{}
		polCfg, approval, _ := loadEffectivePolicy(opts, res, cache, dataDir, repoRoot)
		dialect := DialectFor(call.Harness, call.Tool, dialectOS(opts, res))
		decision := policy.Decide(policy.Request{
			ToolName:     call.Tool,
			Command:      call.Command,
			Dialect:      dialect,
			Paths:        call.Paths,
			Cwd:          cwd,
			RepoRoot:     repoRoot,
			Harness:      call.Harness,
			Event:        "PreToolUse",
			Policy:       polCfg,
			LookPath:     opts.LookPath,
			DataDir:      dataDir,
			Unapproved:   approval.Unapproved,
			ApprovalRoot: approval.Root,
			ApprovalErr:  approval.Err,
		})
		if _, denied := decision.Denied(); !denied {
			return approvals.Derived{}, fmt.Errorf("the policy floor does not refuse the call")
		}
		return approvals.Derived{Findings: decision.Findings(), Dialect: dialect, ShellMeasured: ShellMeasured(call.Harness, call.Tool, dialectOS(opts, res)), RepoRoot: repoRoot}, nil
	}
}
