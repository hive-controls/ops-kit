package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
)

// runApprovalsOn is `opskit approvals on`: phone approval switched on in one command. It is a wrapper that runs the
// two steps a person ran by hand, in order and unchanged: `approvals trust` (the rules a phone may approve, chosen
// by the person, never by default) and then `approvals enroll`. Each step keeps its own human gate and its own typed
// confirmation of what it pins (ADR-0008 A2); none is merged or skipped while it is still needed. A step already in
// place is not run again, and the person is told. When a step is refused, or answered with anything but yes, it
// stops there, exits non-zero and says what is in place and what is not. The policy floor refuses it in an agent's
// tool call, as it refuses trust and enroll.
func runApprovalsOn(args []string, dataDir string, gate humanGate, now func() time.Time, poll time.Duration, load enrolCockpitFunc, qrCode linkCode, stdout, stderr io.Writer) int {
	fs := approvalsFlags("on", stderr)
	var rules stringSliceFlag
	fs.Var(&rules, "rule", "a rule a phone may approve (repeat for more); without it, on asks")
	label := fs.String("label", "phone", fmt.Sprintf("the passkey's name on this machine (plain text, at most %d characters)", cockpitapi.ApprovalMaxLabelBytes))
	noQR := fs.Bool("no-qr", false, "do not show the enrolment link as a QR code as well")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: opskit approvals on [--rule <id>]... [--label <name>] [--no-qr]")
		return 2
	}
	picked := trimmedRules(rules)
	if len(rules) > 0 && len(picked) == 0 {
		fmt.Fprintln(stderr, "opskit approvals on: --rule needs a rule's name")
		return 2
	}
	if err := approvals.ValidateRules(picked); err != nil {
		fmt.Fprintf(stderr, "opskit approvals on: %v\n", err)
		return 2
	}
	// Checked here as well as in enroll, so a label enroll would refuse stops before trust is written.
	if !enrolLabelOK("approvals on", *label, stderr) {
		return 2
	}
	// The gate comes before any question, so an agent is never shown one.
	if !gate.admit("approvals on", stderr) {
		return 1
	}
	cur, err := approvals.LoadTrust(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "opskit approvals on: %v; nothing was changed (fix or remove it first)\n", err)
		return 1
	}
	trustOn := cur.Present && cur.Enabled && len(cur.Rules) > 0
	phones := cur.UsableCredentials()
	if trustOn && len(picked) > 0 && !sameRules(picked, cur.Rules) {
		fmt.Fprintf(stderr, "opskit approvals on: phone approval is already on with the rules %s; nothing was changed. To change the rules, run opskit approvals trust.\n", strings.Join(cur.Rules, ", "))
		return 2
	}
	if trustOn && len(phones) > 0 {
		fmt.Fprintf(stdout, "Phone approval is already on (rules: %s) and %s enrolled; nothing was changed.\n", strings.Join(cur.Rules, ", "), phoneCount(len(phones)))
		onFinished(dataDir, now, stdout)
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var ck enrolCockpit
	if len(phones) == 0 {
		// The Cockpit is checked before anything is written, so a machine that cannot enrol is not left half set up.
		var why string
		if ck, why = enrolTarget(ctx, dataDir, load); why != "" {
			fmt.Fprintf(stderr, "opskit approvals on: %s; nothing was changed\n", why)
			onStopped(dataDir, now, stderr)
			return 1
		}
	}

	if trustOn {
		fmt.Fprintf(stderr, "Step 1 of 2: phone approval is already switched on (rules: %s).\n", strings.Join(cur.Rules, ", "))
	} else {
		fmt.Fprintln(stderr, "Step 1 of 2: choose the rules a phone may approve, and switch phone approval on.")
		if len(picked) == 0 {
			var rc int
			if picked, rc = askPhoneRules(gate, cur, stderr); rc != 0 {
				onStopped(dataDir, now, stderr)
				return rc
			}
		}
		trustArgs := make([]string, 0, 2*len(picked))
		for _, r := range picked {
			trustArgs = append(trustArgs, "--rule", r)
		}
		if rc := runApprovalsTrust(trustArgs, dataDir, gate, now, stdout, stderr); rc != 0 {
			onStopped(dataDir, now, stderr)
			return rc
		}
	}

	if len(phones) > 0 {
		fmt.Fprintf(stderr, "Step 2 of 2: %s already enrolled (%s), so no new one is enrolled. To add another phone, run opskit approvals enroll.\n", phoneCount(len(phones)), phones[0].ShortID())
	} else {
		fmt.Fprintln(stderr, "Step 2 of 2: enrol the phone that will approve.")
		enrollArgs := []string{"--label", *label}
		if *noQR {
			enrollArgs = append(enrollArgs, "--no-qr")
		}
		loaded := func(context.Context, string) (enrolCockpit, error) { return ck, nil }
		if rc := runApprovalsEnroll(enrollArgs, dataDir, gate, now, poll, loaded, qrCode, stdout, stderr); rc != 0 {
			onStopped(dataDir, now, stderr)
			return rc
		}
	}
	onFinished(dataDir, now, stdout)
	return 0
}

// askPhoneRules asks at the terminal which rules a phone may approve, listing each with what it lets a phone
// approve. There is no default and no "all": the answer is rule names, and an empty answer chooses nothing, which
// stops (exit 1). A name that is not a rule a phone may approve is refused (exit 2).
func askPhoneRules(gate humanGate, cur approvals.Trust, stderr io.Writer) ([]string, int) {
	var sb strings.Builder // one write: a terminal-safe stream trims each write, which would drop the indents
	sb.WriteString("Which rules may a phone approve? For each rule you choose, a phone may approve one exact command at a time that would:\n")
	for _, r := range approvals.PhoneRules() {
		fmt.Fprintf(&sb, "  %-26s %s\n", r, approvals.RuleWords(r))
	}
	if cur.Present && len(cur.Rules) > 0 {
		fmt.Fprintf(&sb, "Chosen before: %s\n", strings.Join(cur.Rules, " "))
	}
	fmt.Fprint(stderr, sb.String())
	answer := gate.typed("Type the names you choose, separated by spaces (there is no \"all\"; press Enter alone to stop): ", stderr)
	words := strings.FieldsFunc(answer, func(r rune) bool { return unicode.IsSpace(r) || r == ',' })
	if len(words) == 0 {
		fmt.Fprintln(stderr, "opskit approvals on: no rule chosen; nothing was written")
		return nil, 1
	}
	for _, w := range words {
		if approvals.ValidateRules([]string{w}) != nil {
			fmt.Fprintf(stderr, "opskit approvals on: %q is not one of the rules listed; type their names exactly. Nothing was written\n", field(w))
			return nil, 2
		}
	}
	return words, 0
}

// sameRules is true when a and b list the same rules, in any order.
func sameRules(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

func phoneCount(n int) string {
	if n == 1 {
		return "1 phone is"
	}
	return fmt.Sprintf("%d phones are", n)
}

// onFinished is how `approvals on` ends: the state line status prints, and the one next step.
func onFinished(dataDir string, now func() time.Time, stdout io.Writer) {
	t, terr := approvals.LoadTrust(dataDir)
	_, line := stateLine(dataDir, t, terr, now())
	fmt.Fprintln(stdout, line)
	fmt.Fprintln(stdout, "Next: run opskit approvals test. It sends the phone a request that runs nothing and checks the answer.")
}

// onStopped is what `approvals on` says when it stops before the end: what is in place now and what is not, so no
// half state goes unreported, then the state line status prints.
func onStopped(dataDir string, now func() time.Time, stderr io.Writer) {
	t, terr := approvals.LoadTrust(dataDir)
	var sb strings.Builder // one write: a terminal-safe stream trims each write, which would drop the indents
	sb.WriteString("opskit approvals on stopped. In place now:\n")
	switch {
	case terr != nil:
		fmt.Fprintf(&sb, "  the trust file cannot be read: %s\n", field(terr.Error()))
	case !t.Present:
		sb.WriteString("  phone approval: off (there is no trust file)\n")
	case !t.Enabled:
		fmt.Fprintf(&sb, "  phone approval: switched off (rules listed: %s)\n", rulesOrNone(t.Rules))
	default:
		fmt.Fprintf(&sb, "  phone approval: switched on (rules: %s)\n", rulesOrNone(t.Rules))
	}
	n := len(t.UsableCredentials())
	if n == 0 {
		sb.WriteString("  enrolled phones: none\n")
	} else {
		fmt.Fprintf(&sb, "  enrolled phones: %d\n", n)
	}
	if terr == nil && t.Present && t.Enabled && n == 0 {
		sb.WriteString("Phone approval is switched on, but no phone is enrolled, so a phone can approve nothing yet (present-inert). Run opskit approvals on again to enrol one, or opskit approvals off to switch it off.\n")
	}
	_, line := stateLine(dataDir, t, terr, now())
	sb.WriteString(line + "\n")
	fmt.Fprint(stderr, sb.String())
}

func rulesOrNone(rules []string) string {
	if len(rules) == 0 {
		return "none"
	}
	return strings.Join(rules, ", ")
}

// runApprovalsOff is `opskit approvals off`: exactly `approvals trust --off` (the same function and gate), which
// switches phone approval off and keeps the rules and the enrolled phones, so a later `approvals on` needs no new
// enrolment. The policy floor refuses it in an agent's tool call.
func runApprovalsOff(args []string, dataDir string, gate humanGate, now func() time.Time, stdout, stderr io.Writer) int {
	fs := approvalsFlags("off", stderr)
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: opskit approvals off")
		return 2
	}
	if code := runApprovalsTrustOff("approvals off", dataDir, gate, now, stdout, stderr); code != 0 {
		return code
	}
	if t, err := approvals.LoadTrust(dataDir); err == nil && t.Present {
		if n := len(t.UsableCredentials()); n > 0 {
			fmt.Fprintf(stdout, "The enrolled phones stay (%d), so opskit approvals on switches it back on without a new enrolment. To remove a phone, run opskit approvals revoke <phone>.\n", n)
		}
	}
	return 0
}
