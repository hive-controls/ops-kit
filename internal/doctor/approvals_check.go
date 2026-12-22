package doctor

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/shells"
)

// NewApprovalsCheck builds the one "approvals" check: the honest state of phone approval on this machine (absent,
// present-inert with its reason, armed, live) and, per harness, whether it can take part at all. A harness with no
// policy hook, or where opskit's PreToolUse hook is not installed, has no floor, so nothing it runs is ever refused
// or offered: it is named absent for approvals, not left out.
func NewApprovalsCheck(adapters []harness.HarnessAdapter, target harness.Target, dataDir string) Check {
	return CheckFunc{CheckID: "approvals", Fn: func(ctx context.Context) CheckResult {
		return runApprovalsCheck(ctx, adapters, target, dataDir)
	}}
}

func runApprovalsCheck(ctx context.Context, adapters []harness.HarnessAdapter, target harness.Target, dataDir string) CheckResult {
	res := CheckResult{ID: "approvals", Name: "Phone Approval"}
	t, err := approvals.LoadTrust(dataDir)
	goos := target.Paths.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	state, why := approvals.StateOfMachine(dataDir, t, err, goos, time.Now())
	shellLine := shells.PhoneApprovalShellLine(goos)
	var noHook, notInstalled []string
	perHarness := map[string]string{}
	for _, a := range adapters {
		perHarness[a.Name()] = string(approvals.StateAbsent)
		if _, ok := a.(harness.HookFloorProvider); !ok {
			noHook = append(noHook, a.Name())
			continue
		}
		if !a.Detect(ctx, target).Installed {
			continue
		}
		if _, st := findProjectedPreToolHook(a, target); st != floorProjected {
			notInstalled = append(notInstalled, a.Name())
			continue
		}
		perHarness[a.Name()] = string(state)
	}
	sort.Strings(noHook)
	sort.Strings(notInstalled)
	res.Mechanism = MechanismState(state)
	res.Status = StatusPass
	res.Details = map[string]any{
		"state":      string(state),
		"trust_file": approvals.TrustPath(dataDir),
		"harnesses":  perHarness,
		"shells":     shellLine,
	}
	if why != "" {
		res.Details["reason"] = why
	}
	ms, msOK, msErr := approvals.LoadMachineState(dataDir)
	if msOK && msErr == nil {
		res.Details["daemon_pulled_at"] = ms.PulledAt
		if ms.VerifiedAt != "" {
			res.Details["verified_at"] = ms.VerifiedAt
		}
		if d := ms.LastDisagreement; d != nil {
			res.Details["last_disagreement"] = map[string]any{"at": d.At, "request_id": d.RequestID, "state": d.State, "check": d.Check, "status": d.Status}
		}
	}
	phones, phoneSummary := credentialDetails(t)
	if t.Present && err == nil {
		res.Details["credentials"] = phones
	}
	msg := "phone approval is " + string(state)
	if state == approvals.StateAbsent {
		msg += ": not set up on this machine (nothing can be approved by phone)"
	} else if why != "" {
		msg += ": " + why
	}
	if phoneSummary != "" {
		msg += "; " + phoneSummary
	}
	msg += "; " + shellLine
	if state == approvals.StateArmed || state == approvals.StateLive {
		msg += "; " + approvals.WeakerThanTerminal
	}
	if len(notInstalled) > 0 {
		msg += fmt.Sprintf("; absent for %s (opskit's PreToolUse hook is not installed)", strings.Join(notInstalled, ", "))
	}
	if len(noHook) > 0 {
		msg += fmt.Sprintf("; absent for %s (no policy hook)", strings.Join(noHook, ", "))
	}
	if msOK && msErr == nil && ms.LastDisagreement != nil {
		d := ms.LastDisagreement
		msg += fmt.Sprintf("; the Cockpit refused status %s of request %s at %s (the machine's record stands)", d.State, d.RequestID, d.At)
		if res.Status == StatusPass {
			res.Status = StatusWarn
		}
	}
	res.Message = msg
	if err != nil {
		res.Status = StatusWarn
		res.Hint = "fix or remove " + approvals.TrustPath(dataDir) + "; while it cannot be read, nothing is offered for phone approval"
	}
	return res
}

// credentialDetails lists the enrolled passkeys for the details (label, short id, algorithm, when, revoked or not)
// and says in a few words how many there are.
func credentialDetails(t approvals.Trust) ([]map[string]any, string) {
	var out []map[string]any
	revoked, unreadable, duplicate, keyUnreadable := 0, 0, 0, 0
	for _, e := range t.CredentialEntries() {
		if e.Err != nil {
			unreadable++
			out = append(out, map[string]any{"error": e.Err.Error()})
			continue
		}
		c := e.Credential
		switch {
		case e.Duplicate:
			duplicate++ // an id in more than one entry approves nothing
		case c.Revoked():
			revoked++
		case !approvals.KeyReadable(c):
			keyUnreadable++ // its key is not one this opskit can check an answer with: it approves nothing
		}
		out = append(out, map[string]any{
			"label": c.Label, "id": c.ShortID(), "algorithm": approvals.AlgName(c.Alg), "enrolled_at": c.EnrolledAt,
			"revoked": c.Revoked(), "revoked_at": c.RevokedAt, "backup_eligible": c.Flags.BackupEligible, "duplicate": e.Duplicate,
			"key_readable": approvals.KeyReadable(c),
		})
	}
	if !t.Present || len(out) == 0 {
		return out, ""
	}
	// The count is the state's own (UsableCredentials): an entry that approves nothing is named for why, never counted.
	parts := []string{fmt.Sprintf("%d phone(s) enrolled", len(t.UsableCredentials()))}
	if revoked > 0 {
		parts = append(parts, fmt.Sprintf("%d revoked", revoked))
	}
	if unreadable > 0 {
		parts = append(parts, fmt.Sprintf("%d unreadable", unreadable))
	}
	if duplicate > 0 {
		parts = append(parts, fmt.Sprintf("%d duplicate", duplicate))
	}
	if keyUnreadable > 0 {
		parts = append(parts, fmt.Sprintf("%d key unreadable", keyUnreadable))
	}
	return out, strings.Join(parts, ", ")
}
