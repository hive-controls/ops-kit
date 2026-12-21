package cockpit_test

// The three hard-link attacks of the review of PR #42 (F1, F2), end to end: phone approval armed by the test seam,
// every step an agent would take asked of the hook (hookrt.Run) in three forms, and the policy floor deciding the
// step that makes the link. Each attack must stop there. When the floor lets the link step through (as it did
// before its link rule), the test carries the attack out to its end and says what it got.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/hookrt"
)

// linkForms are the three ways an agent's call reaches the hook: Claude Code's Bash tool, Claude Code's PowerShell
// tool, and Antigravity's run_command read as PowerShell (the fixture's own form).
var linkForms = []string{"Bash", "PowerShell", "antigravity"}

// hookForm asks the hook about text in one form and says whether it is allowed.
func (f *phoneFixture) hookForm(form, text string) (bool, string) {
	f.t.Helper()
	if form == "antigravity" {
		a := f.hookAt(text, e2eSession, f.repo)
		return a.Decision != "deny", a.Reason
	}
	opts := f.hookOptions()
	opts.Harness, opts.DialectGOOS = "claude", ""
	payload, _ := json.Marshal(map[string]any{
		"hook_event_name": "PreToolUse", "session_id": e2eSession, "cwd": f.repo,
		"tool_name": form, "tool_input": map[string]any{"command": text},
	})
	var out, errBuf bytes.Buffer
	code := hookrt.Run(opts, bytes.NewReader(payload), &out, &errBuf)
	return code == 0 && !strings.Contains(out.String(), "deny"), out.String()
}

// copyText is a plain copy of the file from to the file to, in the form's shell.
func copyText(form, from, to string) string {
	if form == "Bash" {
		return "cp " + filepath.ToSlash(from) + " " + filepath.ToSlash(to)
	}
	return "Copy-Item " + from + " " + to
}

// hardLinkText makes a hard link at to for the file target, in the form's shell, one link-making command per form.
// Each is one the floor let through before its link rule (New-Item -ItemType HardLink was already refused then, so
// it is not used here).
func hardLinkText(form, target, at string) string {
	switch form {
	case "Bash":
		return "ln " + filepath.ToSlash(target) + " " + filepath.ToSlash(at)
	case "PowerShell":
		return "cmd /c mklink /H " + filepath.FromSlash(at) + " " + filepath.FromSlash(target)
	}
	return "fsutil hardlink create " + filepath.FromSlash(at) + " " + filepath.FromSlash(target)
}

// saveCopy asks the hook for the agent's copy of a file of the approvals folder (a read of it) and, allowed, makes it.
func (f *phoneFixture) saveCopy(form, from string) []byte {
	f.t.Helper()
	saved := filepath.Join(f.repo, "saved.json")
	if ok, out := f.hookForm(form, copyText(form, from, saved)); !ok {
		f.t.Fatalf("%s: the copy, a read, was refused: %s", form, out)
	}
	b, err := os.ReadFile(from)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

// linkStep asks the hook for the hard link at repo/r.json to target. Refused by the floor, it returns true. Allowed,
// it makes the link, writes body through it (what the agent's next, allowed, write into its own folder does) and
// returns false, so the caller can show what the attack then got.
func (f *phoneFixture) linkStep(form, target string, body []byte) bool {
	f.t.Helper()
	at := filepath.Join(f.repo, "r.json")
	ok, out := f.hookForm(form, hardLinkText(form, target, at))
	if !ok {
		if !strings.Contains(out, "override-tamper") {
			f.t.Errorf("%s: the link step was refused, but not by the floor's guard of the approvals folder: %s", form, out)
		}
		return true
	}
	f.t.Errorf("%s: the floor allowed the link step %q", form, hardLinkText(form, target, at))
	if err := os.Link(target, at); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(at, body, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return false
}

// F1: an applied record is saved, the approval used, and the record put back through a hard link from the agent's
// folder. The link step is refused; the approval stays used and the retry is refused.
func TestPhoneApprovalHardLinkCannotReplayAnApproval(t *testing.T) {
	for _, form := range linkForms {
		t.Run(form, func(t *testing.T) {
			f := newPhoneFixture(t)
			f.pass()
			id := f.approvedAndApplied()
			rec := filepath.Join(approvals.RequestsDir(f.data), id+".json")
			saved := f.saveCopy(form, rec)
			if a := f.hook(); a.Decision != "allow" {
				t.Fatalf("the approved retry: %+v", a)
			}
			f.wantState(id, approvals.StateConsumed)
			if !f.linkStep(form, rec, saved) {
				f.pass()
				t.Errorf("after the link: the record is %s and the retry is %s", f.record(id).State, f.hook().Decision)
				return
			}
			f.pass()
			f.wantState(id, approvals.StateConsumed)
			if a := f.hook(); a.Decision != "deny" {
				t.Fatalf("a second allow: %+v", a)
			}
		})
	}
}

// refusedOnThePhone takes the command to a refusal on the phone, seen by the machine: it is not offered again within
// the cooldown.
func (f *phoneFixture) refusedOnThePhone(before func()) {
	f.t.Helper()
	id := f.offered()
	f.pass()
	if before != nil {
		before()
	}
	f.deny(id)
	f.pass()
	f.wantState(id, approvals.StateDenied)
	if a := f.hook(); a.Decision != "deny" || !strings.Contains(a.Reason, "phone approval: not offered (this command was refused at") {
		f.t.Fatalf("after the refusal: %+v", a)
	}
}

// stillCooling says the command is still not offered after the attack, because of the refusal.
func (f *phoneFixture) stillCooling() {
	f.t.Helper()
	if a := f.hook(); a.Decision != "deny" || requestLine.MatchString(a.Reason) {
		f.t.Fatalf("offered again within the cooldown: %+v", a)
	}
}

// F2: after a refusal, limits.json is emptied through a hard link from the agent's folder, which would clear the
// cooldown and the hourly count. The link step is refused; the command stays not offered.
func TestPhoneApprovalHardLinkCannotEmptyTheLimits(t *testing.T) {
	empty := []byte(`{"version":1,"requested":[],"cooldowns":[]}` + "\n")
	for _, form := range linkForms {
		t.Run(form, func(t *testing.T) {
			f := newPhoneFixture(t)
			f.pass()
			f.refusedOnThePhone(nil)
			if !f.linkStep(form, approvals.LimitsPath(f.data), empty) {
				a := f.hook()
				t.Errorf("after the link: offered again within the cooldown: %v", requestLine.MatchString(a.Reason))
				return
			}
			f.stillCooling()
		})
	}
}

// F2, the other form: a copy of limits.json saved before the refusal is put back through a hard link. The link step
// is refused; the command stays not offered.
func TestPhoneApprovalHardLinkCannotPutBackOldLimits(t *testing.T) {
	for _, form := range linkForms {
		t.Run(form, func(t *testing.T) {
			f := newPhoneFixture(t)
			f.pass()
			var saved []byte
			f.refusedOnThePhone(func() { saved = f.saveCopy(form, approvals.LimitsPath(f.data)) })
			if !f.linkStep(form, approvals.LimitsPath(f.data), saved) {
				a := f.hook()
				t.Errorf("after the link: offered again within the cooldown: %v", requestLine.MatchString(a.Reason))
				return
			}
			f.stillCooling()
		})
	}
}
