package approvals

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/shells"
)

// The daemon's report of phone approval on this machine (ADR-0008 Decision 11): approvals/state.json, written by
// the daemon after each pull from the Cockpit and read by the hook, `status` and `doctor`. It turns the trust
// file's armed into the honest state: present-inert while the daemon has not reached the Cockpit lately or the
// Cockpit dropped the 1.10 fields of an upload; live once an answer was verified within LiveWindow.

// MachineStateFileName is the daemon's report, in the approvals folder.
const MachineStateFileName = "state.json"

// LiveWindow is how recent a verified answer must be for the state to be live.
const LiveWindow = 30 * 24 * time.Hour

// minStale is the shortest time after which a daemon that has not pulled counts as not reaching the Cockpit.
const minStale = 10 * time.Second

// MaxReportPollSeconds is the longest poll interval a report's staleness is judged by: the most profile.yaml's
// daemon.poll_seconds may be (schema/profile.schema.json, pinned by a test). A report that names a longer one is
// judged by this, so a forged or odd PollSeconds never keeps a report fresh for longer.
const MaxReportPollSeconds = 300

// Disagreement is the last status the Cockpit refused (a 409 or 403 on a status report).
type Disagreement struct {
	At        string `json:"at"`
	RequestID string `json:"request_id"`
	State     string `json:"state"`
	Check     string `json:"check,omitempty"`
	Status    int    `json:"status"`
}

// MachineState is approvals/state.json.
type MachineState struct {
	Version     int    `json:"version"`
	UpdatedAt   string `json:"updated_at"`
	PollSeconds int    `json:"poll_seconds"`
	// PulledAt is the daemon's last successful pull of decided requests.
	PulledAt string `json:"pulled_at,omitempty"`
	// Inert says why nothing is offered although the trust file is armed: the Cockpit answered an upload without
	// the 1.10 fields as sent (or does not serve the approvals routes). InertHandshakeAt is the handshake time the
	// daemon had then; the reason stays until a later handshake and a later upload show otherwise.
	Inert            string        `json:"inert,omitempty"`
	InertSince       string        `json:"inert_since,omitempty"`
	InertHandshakeAt string        `json:"inert_handshake_at,omitempty"`
	VerifiedAt       string        `json:"verified_at,omitempty"`
	LastDisagreement *Disagreement `json:"last_disagreement,omitempty"`
}

// MachineStatePath is the report's path.
func MachineStatePath(dataDir string) string {
	return filepath.Join(Dir(dataDir), MachineStateFileName)
}

const maxMachineStateBytes = 16 << 10

// LoadMachineState reads the daemon's report; ok is false when there is none.
func LoadMachineState(dataDir string) (MachineState, bool, error) {
	path := MachineStatePath(dataDir)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return MachineState{}, false, nil
	}
	data, _, exists, err := readRegular(path, maxMachineStateBytes)
	if err != nil {
		return MachineState{}, false, fmt.Errorf("%s cannot be read (%v)", MachineStateFileName, pathErrCause(err))
	}
	if !exists {
		return MachineState{}, false, nil
	}
	var ms MachineState
	if err := json.Unmarshal(data, &ms); err != nil {
		return MachineState{}, false, fmt.Errorf("%s does not parse", MachineStateFileName)
	}
	return ms, true, nil
}

// UpdateMachineState changes the daemon's report under the records lock.
func UpdateMachineState(dataDir string, now time.Time, change func(*MachineState)) error {
	return withRecords(dataDir, recordsLockWait, func() error {
		ms, _, err := LoadMachineState(dataDir)
		if err != nil {
			ms = MachineState{}
		}
		change(&ms)
		ms.Version = 1
		ms.UpdatedAt = now.UTC().Format(time.RFC3339)
		b, err := json.MarshalIndent(ms, "", "  ")
		if err != nil {
			return err
		}
		return writeFile(MachineStatePath(dataDir), append(b, '\n'), false, "")
	})
}

// MarkVerified records that an answer was verified now.
func MarkVerified(dataDir string, now time.Time) error {
	return UpdateMachineState(dataDir, now, func(ms *MachineState) { ms.VerifiedAt = now.UTC().Format(time.RFC3339) })
}

// StateOfMachine is the honest state: StateOf for the trust file, then, when that is armed, the host goos (on a
// host where no harness's shell is measured nothing can ever be offered, so it is present-inert, review M1), the
// approvals folders, the limits file and the daemon's report: present-inert while a folder is not a plain folder,
// while the limits file is missing or unusable, while there is no report, while it is stale, dated later than this
// machine's clock, or the Cockpit dropped the 1.10 fields; live when the report says an answer was verified within
// LiveWindow and not later than now. It checks the approvals folders only; the hook, which also reads the
// overrides folder, uses StateOfMachineWith.
//
// The host is the state's only: StateOf, which the daemon pass, the answer check and the retry read, never looks
// at it.
func StateOfMachine(dataDir string, t Trust, loadErr error, goos string, now time.Time) (State, string) {
	return StateOfMachineWith(dataDir, "", t, loadErr, goos, now)
}

// StateOfMachineWith is StateOfMachine that also checks the overrides folder overridesDir ("" for none) with
// FolderProblem (review S-5): while it is not a plain folder the state is present-inert, as the daemon's pass will
// make it, so the hook prints no offer in the meantime.
func StateOfMachineWith(dataDir, overridesDir string, t Trust, loadErr error, goos string, now time.Time) (State, string) {
	st, why := StateOf(t, loadErr)
	if st != StateArmed && st != StateLive {
		return st, why
	}
	if len(shells.MeasuredShells(goos)) == 0 {
		return StatePresentInert, shells.PhoneApprovalShellLine(goos)
	}
	if why := FolderProblem(dataDir, overridesDir); why != "" {
		return StatePresentInert, why
	}
	if why := LimitsProblem(dataDir, now); why != "" {
		return StatePresentInert, why + ": nothing is offered until " + LimitsClear
	}
	ms, ok, err := LoadMachineState(dataDir)
	switch {
	case err != nil:
		return StatePresentInert, "the daemon's report on phone approval cannot be read"
	case !ok || ms.PulledAt == "":
		return StatePresentInert, "the daemon has not reached the Cockpit for phone approval yet"
	case ms.Inert != "":
		return StatePresentInert, ms.Inert
	}
	pulled, perr := time.Parse(time.RFC3339, ms.PulledAt)
	if perr == nil && pulled.After(now.Add(maxCreatedSkew)) {
		return StatePresentInert, "the daemon's report is dated later than this machine's clock"
	}
	poll := ms.PollSeconds
	if poll > MaxReportPollSeconds {
		poll = MaxReportPollSeconds
	}
	stale := 2 * time.Duration(poll) * time.Second
	if stale < minStale {
		stale = minStale
	}
	if perr != nil || now.Sub(pulled) > stale {
		return StatePresentInert, "the daemon has not reached the Cockpit since " + strings.TrimSpace(ms.PulledAt)
	}
	if v, verr := time.Parse(time.RFC3339, ms.VerifiedAt); verr == nil && !v.After(now) && now.Sub(v) < LiveWindow {
		return StateLive, ""
	}
	return StateArmed, ""
}

// testRuleID is the one rule a test request covers (`opskit approvals test`): it is no rule of the policy floor.
const testRuleID = "approvals-test"

// The call a test request names: no repository, nothing runs there.
const (
	testHarness = "opskit"
	testSession = "terminal-test"
	testRoot    = "/opskit-approvals-test"
	testTool    = "test"
	testCommand = "opskit approvals test"
)

// testInput is the test request's call, as admit checks it.
func testInput(machineID string, t Trust, now time.Time) Input {
	return Input{Trust: t, Tool: testTool, Command: testCommand, Cwd: testRoot, RepoRoot: testRoot, Harness: testHarness, SessionID: testSession, MachineID: machineID, Now: now}
}

// NewTestRequest builds the record of a test request: no command runs and no token is minted, but the answer is
// checked in full (V1 to V10). It is built by this machine, with its own id, and written by the caller through
// Transition.
func NewTestRequest(machineID, harness, sessionID, repoRoot string, t Trust, now time.Time) (Request, error) {
	ttl := t.RequestTTL
	if ttl <= 0 {
		ttl = DefaultRequestTTL
	}
	sum := CooldownDigest(CommandInput{Tool: testTool, Command: testCommand})
	covers := []Covered{{RuleID: testRuleID, ActionKey: "test", ActionDigest: sum}}
	in := Input{MachineID: machineID, Harness: harness, SessionID: sessionID, Tool: testTool, Command: testCommand, Cwd: repoRoot, RepoRoot: repoRoot, Now: now}
	r, err := newRequest(in, covers, ttl)
	if err != nil {
		return Request{}, err
	}
	r.Test = true
	body, err := BuildUpload(r, t)
	if err != nil {
		return Request{}, err
	}
	r.Upload = body
	return r, nil
}

// Prune ages: a decided record older than this is removed; an inbox file older than the longest request lifetime
// is removed (it can no longer be taken).
const (
	PruneDecidedAfter = time.Hour
)

// Prune removes decided records older than PruneDecidedAfter (by their decision time), the remote token of every
// record no longer applied, and inbox files older than MaxRequestTTL (by modification time). It returns how many
// files it removed. It removes only names of the shapes this code writes (<request id>.json in the records folder
// and the inbox, override-remote.<request id>.json in the overrides folder), each in a folder checkFolder passed
// just before; a folder that does not pass is left alone and named in the error.
func Prune(dataDir, overridesDir string, now time.Time) (int, error) {
	n := 0
	recs, err := ListRequests(dataDir)
	if err != nil {
		return 0, err
	}
	err = withRecords(dataDir, recordsLockWait, func() error {
		for _, r := range recs {
			st := r.EffectiveState(now)
			final := st == StateDenied || st == StateConsumed || st == StateExpired || st == StateRejected
			if !final {
				continue
			}
			if r.State != StateApplied {
				RemoveRemoteToken(overridesDir, r.RequestID)
			}
			decided, derr := time.Parse(time.RFC3339, r.DecidedAt)
			if derr != nil {
				decided = r.Expiry()
			}
			if r.State != final2(r.State) || now.Sub(decided) < PruneDecidedAfter || !reportsDone(r.Request) {
				continue
			}
			removed, err := removeName(dataDir, RequestsDir(dataDir), requestsFolderName, r.RequestID+".json", requestFileName)
			if err != nil {
				return err
			}
			if removed {
				n++
			}
		}
		return nil
	})
	if err != nil {
		return n, err
	}
	dir := InboxDir(dataDir)
	entries, err := readFolder(dataDir, dir, inboxFolderName)
	if err != nil {
		return n, err
	}
	for _, e := range entries {
		if !requestFileName(e.Name()) {
			continue
		}
		info, ierr := e.Info()
		if ierr != nil || !info.Mode().IsRegular() || now.Sub(info.ModTime()) < MaxRequestTTL {
			continue
		}
		removed, err := removeName(dataDir, dir, inboxFolderName, e.Name(), requestFileName)
		if err != nil {
			return n, err
		}
		if removed {
			n++
		}
	}
	return n, nil
}

// final2 is s when s is a final stored state, else "".
func final2(s string) string {
	switch s {
	case StateDenied, StateConsumed, StateExpired, StateRejected:
		return s
	}
	return ""
}

// reportsDone says whether every status the Cockpit must hear of r was taken or refused (so its record may go).
func reportsDone(r Request) bool {
	if r.NoReport || r.UploadedAt == "" {
		return true
	}
	want := StatusChain(r)
	return len(r.Reported) >= len(want)
}

// StatusChain is the statuses the Cockpit hears of r, in order, for its stored state.
func StatusChain(r Request) []string {
	if r.NoReport || r.UploadedAt == "" {
		return nil
	}
	applied := r.TokenExpiresAt != ""
	switch r.State {
	case StateApplied:
		return []string{StateApplied}
	case StateConsumed:
		return []string{StateApplied, StateConsumed}
	case StateRejected:
		return []string{StateRejected}
	case StateExpired:
		if applied {
			return []string{StateApplied, StateExpired}
		}
		return []string{StateExpired}
	case StateDenied:
		if r.Source == "phone" {
			return nil // the Cockpit itself recorded the person's refusal
		}
		return []string{StateDenied}
	}
	return nil
}
