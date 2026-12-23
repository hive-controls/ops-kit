package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/redact"
)

// envelopeVersion is the version of the `--json` envelope itself, independent of
// any payload's own `version` / `schema_version` (those stay inside `data`).
// Bump it when the envelope's own fields change; consumers fail loudly on a
// number they do not know (see decodeEnvelope).
const envelopeVersion = 1

// Envelope kinds: one `<verb>.<sub>` value per distinct payload a `--json`
// command can emit. jsonSurfaces below is the only table that assigns kinds to
// commands, and the tests enumerate it, so this block is the discoverable list.
const (
	kindAdoptPlan       = "adopt.plan"
	kindAdoptApply      = "adopt.apply"
	kindAdoptQuarantine = "adopt.quarantine"
	kindAdoptRestore    = "adopt.restore"
	kindBusSend         = "bus.send"
	kindBusGet          = "bus.get"
	kindBusInbox        = "bus.inbox"
	kindContextBundle   = "context.bundle"
	kindDaemonCheck     = "daemon.check"
	kindDaemonInstall   = "daemon.install"
	kindDaemonUninstall = "daemon.uninstall"
	kindDaemonRestart   = "daemon.restart"
	kindDaemonStatus    = "daemon.status"
	kindDocsLint        = "docs.lint"
	kindDocsLLMs        = "docs.llms"
	kindDocsScaffold    = "docs.scaffold"
	kindDocsCatchup     = "docs.catchup"
	kindDocsGraph       = "docs.graph"
	kindDocsScore       = "docs.score"
	kindDoctorReport    = "doctor.report"
	kindDoctorBoard     = "doctor.board"
	kindGateCommits     = "git-gate.scan-commits"
	kindGateText        = "git-gate.scan-text"
	kindFleetInit       = "fleet.init"
	kindFleetNodes      = "fleet.nodes"
	kindFleetStatus     = "fleet.status"
	kindFleetJoin       = "fleet.join"
	kindFleetUpdate     = "fleet.update"
	kindFleetTrust      = "fleet.trust"
	kindHookTrust       = "hook.trust"
	kindLocalAdd        = "local.add"
	kindMemorySearch    = "memory.search"
	kindMemoryShow      = "memory.show"
	kindOutboxList      = "outbox.list"
	kindOutboxPending   = "outbox.pending"
	kindOutboxRequeue   = "outbox.requeue"
	kindOverrideMint    = "override.mint"
	kindPackList        = "pack.list"
	kindPackShow        = "pack.show"
	kindProfileShow     = "profile.show"
	kindRoomList        = "room.list"
	kindRoomRead        = "room.read"
	kindRoomRequests    = "room.requests"
	kindRoomOwner       = "room.owner"
	kindSyncPlan        = "sync.plan"
	kindSyncApply       = "sync.apply"
	kindSyncAll         = "sync.all"
	kindUpgradeCheck    = "upgrade.check"
	kindUpgradePlan     = "upgrade.plan"
	kindUpgradeApply    = "upgrade.apply"
	kindWaitResult      = "wait.result"
)

// Error codes. `error.code` is the machine contract of a failed envelope:
// consumers branch on it. `error.message` and `error.hint` are human text, may
// contain local paths, and must not be parsed. Every code a command emits is
// declared here; a test fails when cmd/opskit uses any other.
const (
	errCodeUsage               = "usage"                 // rejected invocation (exit 2)
	errCodeCommandFailed       = "command_failed"        // no more specific code was given
	errCodeEncodeFailed        = "encode_failed"         // the payload could not be encoded
	errCodeInternalError       = "internal_error"        // the command panicked
	errCodeResolveFailed       = "resolve_failed"        // a path the command needs could not be resolved
	errCodeSyncDrift           = "sync_drift"            // sync --check found changes to apply
	errCodeSyncConflict        = "sync_conflict"         // a target changed during apply (CAS conflict)
	errCodeSyncFailed          = "sync_failed"           // sync --all: at least one repository failed
	errCodeSyncRefused         = "sync_refused"          // a target was refused: private text into a tracked file of a public repository
	errCodeAdoptStage2Failed   = "adopt_stage2_failed"   // adopt --apply Stage 2 step failed
	errCodeDocsLintFailed      = "docs_lint_failed"      // docs lint reported problems
	errCodeDocsLLMsStale       = "docs_llms_stale"       // docs llms --check: llms.txt would change
	errCodeCockpitAuth         = "cockpit_auth"          // the Cockpit refused the credential, or none resolved
	errCodeCockpitNotServed    = "cockpit_not_served"    // this Cockpit does not serve what the verb needs
	errCodeCockpitBusy         = "cockpit_busy"          // the Cockpit answered 503 or 429: busy, try again
	errCodeCockpitUnconfigured = "cockpit_unconfigured"  // no Cockpit is configured on this machine
	errCodeCockpitUnreachable  = "cockpit_unreachable"   // the Cockpit did not answer in time, or answered 5xx
	errCodeDoctorFailed        = "doctor_failed"         // doctor found failures (or skips under --ci)
	errCodeFleetDeliveryFailed = "fleet_delivery_failed" // bus send --require-fleet could not deliver
	errCodeMCPApprovalRequired = "mcp_approval_required" // fleet join/update needs --yes for executable MCPs
	errCodeGateFindings        = "gate_findings"         // git-gate scan found problems in commits or text
	errCodeGateRefused         = "gate_refused"          // git-gate could not complete a scan (fail closed)
	errCodeNotFound            = "not_found"             // the memory entry, message or machine does not exist
	errCodeUpgradeFailed       = "upgrade_failed"        // upgrade refused or failed
)

// jsonSurface binds one command function (the Go function that registers the
// `--json` flag) to the envelope kinds it may emit. The first kind is the
// default used for a failure that happens before the command knows its mode.
type jsonSurface struct {
	Func  string
	Kinds []string
}

// jsonSurfaces is the single table of `--json` command surfaces. A test derives
// the set of functions that register a `--json` flag by parsing this package's
// source and fails if the two sets differ, so a new `--json` command cannot be
// added without a row here (and a row without a kind constant is a compile error).
var jsonSurfaces = []jsonSurface{
	{"runAdopt", []string{kindAdoptPlan, kindAdoptApply, kindAdoptQuarantine, kindAdoptRestore}},
	{"runBusSend", []string{kindBusSend}},
	{"runBusGet", []string{kindBusGet}},
	{"runBusInbox", []string{kindBusInbox}},
	{"runContext", []string{kindContextBundle}},
	{"runDaemonRun", []string{kindDaemonCheck}},
	{"runDaemonInstall", []string{kindDaemonInstall}},
	{"runDaemonUninstall", []string{kindDaemonUninstall}},
	{"runDaemonRestart", []string{kindDaemonRestart}},
	{"runDaemonStatus", []string{kindDaemonStatus}},
	{"runDocsLint", []string{kindDocsLint}},
	{"runDocsLLMs", []string{kindDocsLLMs}},
	{"runDocsScaffold", []string{kindDocsScaffold}},
	{"runDocsCatchup", []string{kindDocsCatchup}},
	{"runDocsGraph", []string{kindDocsGraph}},
	{"runDocsScore", []string{kindDocsScore}},
	{"runDoctor", []string{kindDoctorReport, kindDoctorBoard}},
	{"runFleetInit", []string{kindFleetInit}},
	{"runFleetStatus", []string{kindFleetStatus}},
	{"runFleetJoin", []string{kindFleetJoin}},
	{"runFleetNodes", []string{kindFleetNodes}},
	{"runFleetUpdate", []string{kindFleetUpdate}},
	{"runFleetTrust", []string{kindFleetTrust}},
	{"runGitGateScanCommits", []string{kindGateCommits}},
	{"runGitGateScanText", []string{kindGateText}},
	{"runHookTrustWithDeps", []string{kindHookTrust}},
	{"runLocalAdd", []string{kindLocalAdd}},
	{"runMemorySearch", []string{kindMemorySearch}},
	{"runMemoryShow", []string{kindMemoryShow}},
	{"runOutboxList", []string{kindOutboxList, kindOutboxPending}},
	{"runOutboxRequeue", []string{kindOutboxRequeue}},
	{"runOverrideWithDeps", []string{kindOverrideMint}},
	{"runPackList", []string{kindPackList}},
	{"runPackShow", []string{kindPackShow}},
	{"runProfile", []string{kindProfileShow}},
	{"runRoomList", []string{kindRoomList}},
	{"runRoomRead", []string{kindRoomRead}},
	{"runRoomRequests", []string{kindRoomRequests}},
	{"runRoomOwnerWithDeps", []string{kindRoomOwner}},
	{"runSync", []string{kindSyncApply, kindSyncPlan, kindSyncAll}},
	{"runUpgradeWithDeps", []string{kindUpgradeApply, kindUpgradeCheck, kindUpgradePlan}},
	{"runWait", []string{kindWaitResult}},
}

// envelopeError is the failure half of the envelope. It mirrors the Cockpit
// server's `{error, hint}` body with a stable machine-readable code added.
// Only Code is a contract; Message and Hint are human text that may contain
// local paths and must not be parsed.
type envelopeError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// cliEnvelope is the one shape every `--json` command prints (described by
// schema/cli-envelope.schema.json). `data` is the command's payload, moved in
// unchanged: a payload's own `version` / `schema_version` stays inside it.
//
// Failure rule (also in the schema): ok is true exactly when the process exits
// 0. On failure `error` is populated and the exit code is non-zero. `data`
// carries the partial payload where the command already printed one on failure
// (for example a drift report, a failed lint report, a conflict result) and is
// null otherwise. `warnings` carries non-fatal conditions that are not part of
// the payload; it is always an array.
//
// Guarantee. Once a registered `--json` surface is reached and `--json` is given
// as a flag before any positional argument, exactly one envelope is printed. Not
// enveloped: a group command with no or an unknown subcommand (usage, exit 2), a
// malformed boolean value such as `--json=maybe` (usage, exit 2), `daemon run
// --json` without `--check`, and `--json` after a positional argument (the flag
// parser treats it as an ordinary argument, so the command runs in human mode).
// A `usage` failure that happens before the command knows its mode reports the
// surface's default kind (the first kind in its jsonSurfaces row).
type cliEnvelope struct {
	Envelope int             `json:"envelope"`
	Kind     string          `json:"kind"`
	OK       bool            `json:"ok"`
	Data     json.RawMessage `json:"data"`
	Warnings []string        `json:"warnings"`
	Error    *envelopeError  `json:"error"`
}

// envelopeRun owns one command invocation's `--json` output. It is the only
// code in cmd/opskit that encodes JSON to stdout: a command records its payload
// (payload), optionally a structured failure (fail) or warnings (warn), returns
// its exit code as usual, and the deferred finish prints exactly one envelope
// whose ok flag is derived from that exit code. A command never builds an
// envelope by hand and never writes JSON to stdout itself.
//
// Typical use:
//
//	func runX(args []string, stdout, stderr io.Writer) (code int) {
//		env, stderr := beginEnvelope(args, kindXDefault, stdout, stderr)
//		defer env.finish(&code)
//		...
//		if err := fs.Parse(args); err != nil { return env.usage(err) }
//		env.bind(*jsonOut)
//		...
//		env.payload(kindX, report) // when --json
//		return 0
//	}
//
// When --json is not active the run is inert and human output is unchanged.
type envelopeRun struct {
	stdout   io.Writer
	active   bool
	kind     string
	data     any
	hasData  bool
	failure  *envelopeError
	warnings []string
	tail     *tailWriter
}

// beginEnvelope starts a run. The returned writer replaces the command's stderr:
// it passes everything through and remembers the tail, so a failure that only
// printed a human line to stderr still yields a populated error. Whether --json
// was requested is scanned from args here (so a flag parse error is still
// reported as an envelope) and made authoritative by bind once flags are parsed.
func beginEnvelope(args []string, defaultKind string, stdout, stderr io.Writer) (*envelopeRun, io.Writer) {
	e := &envelopeRun{stdout: stdout, kind: defaultKind, active: argsRequestJSON(args)}
	e.tail = &tailWriter{dst: stderr}
	return e, e.tail
}

// setKind refines the kind used for a failure that occurs before any payload is
// recorded, once the command knows which mode it is running in.
func (e *envelopeRun) setKind(kind string) { e.kind = kind }

// bind makes the parsed `--json` flag authoritative.
func (e *envelopeRun) bind(jsonRequested bool) { e.active = jsonRequested }

// payload records the command's result payload and the kind that describes it.
// It does nothing when --json is not active.
func (e *envelopeRun) payload(kind string, data any) {
	if !e.active {
		return
	}
	e.kind, e.data, e.hasData = kind, data, true
}

// fail records a structured failure and returns exit so call sites can write
// `return env.fail(1, ...)`. Commands that do not call it still get a populated
// error derived from their stderr output and exit code.
func (e *envelopeRun) fail(exit int, code, message, hint string) int {
	e.failure = &envelopeError{Code: code, Message: message, Hint: hint}
	return exit
}

// usage reports a flag-parse failure (the flag package already printed it).
func (e *envelopeRun) usage(err error) int {
	return e.fail(2, errCodeUsage, err.Error(), "run the command with --help for its flags")
}

// warn records a non-fatal condition that is not part of the payload.
// A warning is human text, so it gets the filter error.message gets: no control
// or format character, one line, bounded. The payload (data) stays as stored.
func (e *envelopeRun) warn(message string) {
	if e.active {
		e.warnings = append(e.warnings, redact.Terminal(message, redact.TerminalOptions{MaxRunes: maxErrorMessageBytes, Ellipsis: true}))
	}
}

// finish prints the envelope. Defer it with a pointer to the named exit code.
// If the command is panicking it reports the run as failed (internal_error,
// exit 1) before re-panicking with the original value, so a crash never leaves a
// success envelope behind.
func (e *envelopeRun) finish(code *int) {
	if !e.active {
		return
	}
	crashed := recover()
	if crashed != nil {
		*code = 1
		e.hasData = false
		e.failure = &envelopeError{
			Code:    errCodeInternalError,
			Message: truncateUTF8(fmt.Sprintf("internal error: %v", crashed), maxErrorMessageBytes),
			Hint:    "this is a bug in opskit; report it with the command line that produced it",
		}
	}
	e.emit(code)
	if crashed != nil {
		panic(crashed)
	}
}

// emit builds and writes the envelope for the current state.
func (e *envelopeRun) emit(code *int) {
	if e.failure != nil && *code == 0 {
		*code = 1
	}
	env := cliEnvelope{
		Envelope: envelopeVersion,
		Kind:     e.kind,
		OK:       *code == 0,
		Data:     json.RawMessage("null"),
		Warnings: append([]string{}, e.warnings...),
	}
	if e.hasData {
		raw, err := marshalJSON(e.data, false)
		if err != nil {
			fmt.Fprintf(e.tail, "opskit: encode %s payload: %v\n", e.kind, err)
			env.OK = false
			*code = 1
			e.failure = &envelopeError{Code: errCodeEncodeFailed, Message: fmt.Sprintf("encode %s payload: %v", e.kind, err)}
		} else {
			env.Data = raw
		}
	}
	if !env.OK {
		env.Error = e.failure
		if env.Error == nil {
			env.Error = e.derivedError(*code)
		}
	}
	out, err := marshalJSON(env, true)
	if err != nil {
		fmt.Fprintf(e.tail, "opskit: encode envelope: %v\n", err)
		*code = 1
		return
	}
	if _, err := e.stdout.Write(append(out, '\n')); err != nil {
		fmt.Fprintf(e.tail, "opskit: write envelope: %v\n", err)
		*code = 1
	}
}

// failBeforeStart reports a failure in a thin wrapper that runs before the
// command's own function can begin a run (for example resolving the data
// directory a `...WithDeps` function needs). It prints msg to stderr as the
// human line and, under --json, emits the failure envelope.
func failBeforeStart(args []string, kind string, stdout, stderr io.Writer, exit int, code, msg string) int {
	env, stderr := beginEnvelope(args, kind, stdout, stderr)
	fmt.Fprintln(stderr, msg)
	exit = env.fail(exit, code, msg, "")
	env.finish(&exit)
	return exit
}

// derivedError builds the failure for a command that did not call fail: the
// last line it printed to stderr is the message, and the code is `usage` for
// exit 2 and `command_failed` otherwise.
func (e *envelopeRun) derivedError(exit int) *envelopeError {
	code := errCodeCommandFailed
	if exit == 2 {
		code = errCodeUsage
	}
	msg := e.tail.lastLine()
	if msg == "" {
		msg = fmt.Sprintf("%s failed with exit status %d", e.kind, exit)
	}
	return &envelopeError{Code: code, Message: msg}
}

// marshalJSON encodes v the way every `--json` payload has always been
// encoded: no HTML escaping, optionally two-space indented.
func marshalJSON(v any, indent bool) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// argsRequestJSON reports whether args carry a true `--json` flag. It stops at
// a `--` terminator and honours `--json=false`.
func argsRequestJSON(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		name := strings.TrimLeft(a, "-")
		if len(a)-len(name) == 0 || len(a)-len(name) > 2 {
			continue
		}
		if name == "json" {
			return true
		}
		if v, ok := strings.CutPrefix(name, "json="); ok {
			b, err := strconv.ParseBool(v)
			return err == nil && b
		}
	}
	return false
}

// decodeEnvelope is the strict consumer side. It requires the envelope version
// and kind this build understands, validates the whole document against
// cli-envelope.schema.json, surfaces a failed envelope's own error, and only then
// decodes `data` into out. An unknown shape is an error, never an empty result,
// so the next shape change cannot fail silently.
func decodeEnvelope(raw []byte, wantKind string, out any) error {
	// Probe case-sensitively: encoding/json would match "Envelope" to "envelope".
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err != nil {
		return fmt.Errorf("not a JSON envelope: %w", err)
	}
	versionRaw, ok := probe["envelope"]
	if !ok {
		return fmt.Errorf(`pre-envelope opskit output (no "envelope" key)`)
	}
	var version int
	if err := json.Unmarshal(versionRaw, &version); err != nil || version != envelopeVersion {
		return fmt.Errorf("unsupported envelope version %s (this build reads %d)", strings.TrimSpace(string(versionRaw)), envelopeVersion)
	}
	if err := formats.ValidateCLIEnvelopeJSON(raw); err != nil {
		return fmt.Errorf("malformed envelope: %w", err)
	}
	var env cliEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("not a JSON envelope: %w", err)
	}
	if env.Kind != wantKind {
		return fmt.Errorf("unexpected envelope kind %q (want %q)", env.Kind, wantKind)
	}
	if !env.OK {
		return fmt.Errorf("%s failed: %s (%s)", env.Kind, env.Error.Message, env.Error.Code)
	}
	if string(env.Data) == "null" {
		return fmt.Errorf("envelope %s carries no data", env.Kind)
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("decode %s data: %w", env.Kind, err)
	}
	return nil
}

// maxErrorMessageBytes bounds a derived error message.
const maxErrorMessageBytes = 500

// truncateUTF8 cuts s to at most n bytes without splitting a character.
func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// tailWriter forwards writes unchanged and keeps the last few KiB for
// lastLine.
type tailWriter struct {
	dst io.Writer
	buf []byte
}

const tailLimit = 4096

func (w *tailWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if len(w.buf) > tailLimit {
		w.buf = w.buf[len(w.buf)-tailLimit:]
	}
	return w.dst.Write(p)
}

func (w *tailWriter) lastLine() string {
	lines := strings.Split(strings.ReplaceAll(string(w.buf), "\r", ""), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if s := strings.TrimSpace(lines[i]); s != "" {
			return truncateUTF8(s, maxErrorMessageBytes)
		}
	}
	return ""
}
