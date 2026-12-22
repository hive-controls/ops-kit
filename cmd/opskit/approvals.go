package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/shells"
)

const approvalsUsage = `usage: opskit approvals <on|off|status|list|show|deny|wait|test|trust|enroll|revoke>

Phone approval lets a person approve one exact refused command from a phone (ADR-0008). It is off until a
person switches it on with rules and enrolls a phone (on does both), and the daemon reaches a Cockpit, and even
then only on a host where a harness's shell was measured (today Antigravity's run_command on Windows); status says
which part is missing and where it can be offered.

  on [--rule <id>]...        set it up in one command: asks which rules a phone may approve (type their numbers or
     [--label <name>]        names; there is no default), then enrolls a phone; it runs trust and enroll, and each
     [--no-qr]               shows what it pins and needs a typed yes; a step already done is skipped, and a
                             refused step stops it
  off                        switch phone approval off (the same as trust --off); the enrolled phones stay, so a
                             later on needs no new enrollment; revoke removes a phone
  status                     the state on this machine and why, the trust file, the rules, the limits, the phones
  list                       the requests this machine has, newest first
  show <id>                  one request in full
  deny <id>                  refuse a request here; it is never sent, and its command cools down for 15 minutes
  wait <id> [--timeout 120]  read the request once a second until it is decided (at most 600 seconds)
  test [--timeout 120]       send a request that runs nothing to the phone; the answer is checked in full
                             (V1 to V10) and mints no token; a verified answer makes the state live
  trust [--rule <id>]...     a person at the terminal switches phone approval on and lists the rules a phone
                             may approve (none by default; allowed: %s); a missing or unusable limits
                             file (approvals/limits.json) is written fresh, which is how it is cleared
  trust --off                a person at the terminal switches phone approval off (the rules stay listed); this
                             is the "disable" of ADR-0008
  enroll [--label <name>]    a person at the terminal registers a passkey on the Cockpit's page and pins it here,
         [--no-qr]           after typing the page's code and confirming the key's fingerprint; on a terminal
                             the page's link is also shown as a QR code for the phone's camera; the link
                             works for %d minutes, and when it runs out, Enter at the terminal makes a new one
  revoke <phone> | --all     revoke an enrolled passkey (its short id from status, or its full id); it can never
                             approve again, and it stays listed as revoked

The policy floor refuses "approvals on", "approvals off", "approvals trust", "approvals enroll" and "approvals
revoke" in an agent's tool call, run directly or through a wrapper it sees through.`

// approvalsUsageText is approvalsUsage with the rules a phone may approve and the length of an enrollment link.
func approvalsUsageText() string {
	return fmt.Sprintf(approvalsUsage, strings.Join(approvals.PhoneRules(), ", "), int(approvals.EnrolmentTTL/time.Minute))
}

func runApprovals(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, approvalsUsageText()+"\n")
		return 2
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprint(stdout, approvalsUsageText()+"\n")
		return 0
	}
	dataDir, err := paths.Default().DataDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit approvals: resolve data dir: %v\n", err)
		return 1
	}
	return runApprovalsWithDeps(args, dataDir, stdinGate(stdin), time.Now, time.Second, terminalSafe(stdout), terminalSafe(stderr))
}

func runApprovalsWithDeps(args []string, dataDir string, gate humanGate, now func() time.Time, poll time.Duration, stdout, stderr io.Writer) int {
	switch args[0] {
	case "status":
		return runApprovalsStatus(args[1:], dataDir, now, stdout, stderr)
	case "list":
		return runApprovalsList(args[1:], dataDir, now, stdout, stderr)
	case "show":
		return runApprovalsShow(args[1:], dataDir, now, stdout, stderr)
	case "deny":
		return runApprovalsDeny(args[1:], dataDir, now, stdout, stderr)
	case "wait":
		return runApprovalsWait(args[1:], dataDir, now, poll, stdout, stderr)
	case "test":
		return runApprovalsTest(args[1:], dataDir, runtime.GOOS, now, poll, loadApprovalsMachineID, stdout, stderr)
	case "trust":
		return runApprovalsTrust(args[1:], dataDir, gate, now, stdout, stderr)
	case "enroll":
		return runApprovalsEnroll(args[1:], dataDir, gate, now, 2*poll, loadEnrolCockpit, linkCodeOn(stderr), stdout, stderr)
	case "revoke":
		return runApprovalsRevoke(args[1:], dataDir, now, stdout, stderr)
	case "on":
		return runApprovalsOn(args[1:], dataDir, gate, now, 2*poll, loadEnrolCockpit, linkCodeOn(stderr), stdout, stderr)
	case "off":
		return runApprovalsOff(args[1:], dataDir, gate, now, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "opskit approvals: unknown command %q\n", args[0])
		fmt.Fprint(stderr, approvalsUsageText()+"\n")
		return 2
	}
}

// field is a value read from a request file, made safe to print on one line: a file in the approvals folder may
// hold any text, so no control character or line break in it reaches the terminal.
func field(s string) string { return redact.OneLine(s) }

// reasonSuffix is " (<why>)" for a state's reason, or "" when there is none (armed and live give none).
func reasonSuffix(why string) string {
	if why == "" {
		return ""
	}
	return " (" + field(why) + ")"
}

func approvalsFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("approvals "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func runApprovalsStatus(args []string, dataDir string, now func() time.Time, stdout, stderr io.Writer) int {
	fs := approvalsFlags("status", stderr)
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: opskit approvals status")
		return 2
	}
	t, terr := approvals.LoadTrust(dataDir)
	state, line := stateLine(dataDir, t, terr, now())
	// One write per line: the terminal-safe writer trims each write.
	fmt.Fprintln(stdout, line)
	fmt.Fprintf(stdout, "Shells: %s\n", shells.PhoneApprovalShellLine(runtime.GOOS))
	if state == approvals.StateArmed || state == approvals.StateLive {
		fmt.Fprintf(stdout, "Note: %s\n", approvals.WeakerThanTerminal)
	}
	fmt.Fprintf(stdout, "Trust file: %s\n", approvals.TrustPath(dataDir))
	if t.Present && terr == nil {
		rules := "none"
		if len(t.Rules) > 0 {
			rules = strings.Join(t.Rules, ", ")
		}
		fmt.Fprintf(stdout, "Enabled: %t\nRules a phone may approve: %s\nEnrolled phones: %d\n", t.Enabled, rules, len(t.UsableCredentials()))
		fmt.Fprintf(stdout, "Limits: a request lasts %s; %d requests an hour; one request at a time; %s cooldown after a refusal\n",
			t.RequestTTL, t.MaxPerHour, approvals.RefusalCooldown)
		for _, line := range credentialLines(t) {
			fmt.Fprintln(stdout, line)
		}
	}
	fmt.Fprintf(stdout, "Never approved by phone: every permanent rule, %s\n", strings.Join(approvals.NeverRules(), ", "))
	recs, err := approvals.ListRecords(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "opskit approvals status: the requests cannot be read: %v\n", err)
		return 1
	}
	for _, r := range recs {
		switch st := r.EffectiveState(now()); st {
		case approvals.StatePending:
			fmt.Fprintf(stdout, "Waiting: request %s (expires %s)\n", r.RequestID, field(r.ExpiresAt))
		case approvals.StateApproved, approvals.StateApplied:
			fmt.Fprintf(stdout, "Approved, not yet used: request %s (%s; expires %s)\n", r.RequestID, st, field(r.ExpiresAt))
		}
	}
	for _, line := range machineStateLines(dataDir) {
		fmt.Fprintln(stdout, line)
	}
	return 0
}

// stateLine is the state on this machine and its line in status ("Phone approval: <state> (<why>)").
func stateLine(dataDir string, t approvals.Trust, terr error, now time.Time) (approvals.State, string) {
	state, why := approvals.StateOfMachine(dataDir, t, terr, runtime.GOOS, now)
	line := "Phone approval: " + string(state)
	if why != "" {
		line += " (" + why + ")"
	}
	return state, line
}

// machineStateLines is the daemon's report on phone approval (approvals/state.json), for status and show.
func machineStateLines(dataDir string) []string {
	ms, ok, err := approvals.LoadMachineState(dataDir)
	if err != nil {
		return []string{"Daemon report: cannot be read (" + field(err.Error()) + ")"}
	}
	if !ok {
		return nil
	}
	var out []string
	if ms.PulledAt != "" {
		out = append(out, "Daemon last reached the Cockpit: "+field(ms.PulledAt))
	}
	if ms.Inert != "" {
		out = append(out, "Present-inert since "+field(ms.InertSince)+": "+field(ms.Inert))
	}
	if ms.VerifiedAt != "" {
		out = append(out, "Last verified answer: "+field(ms.VerifiedAt))
	}
	if d := ms.LastDisagreement; d != nil {
		line := fmt.Sprintf("Last disagreement: at %s the Cockpit refused status %s of request %s (%d)", field(d.At), field(d.State), field(d.RequestID), d.Status)
		if d.Check != "" {
			line += " (check " + field(d.Check) + ")"
		}
		out = append(out, line)
	}
	return out
}

func runApprovalsList(args []string, dataDir string, now func() time.Time, stdout, stderr io.Writer) int {
	fs := approvalsFlags("list", stderr)
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: opskit approvals list")
		return 2
	}
	recs, err := approvals.ListRecords(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "opskit approvals list: %v\n", err)
		return 1
	}
	if len(recs) == 0 {
		fmt.Fprintln(stdout, "no requests on this machine")
		return 0
	}
	for _, r := range recs {
		rules := make([]string, 0, len(r.Covers))
		for _, c := range r.Covers {
			rules = append(rules, field(c.RuleID))
		}
		fmt.Fprintf(stdout, "%s  %-8s  %s  %s  %s\n", r.RequestID, field(r.EffectiveState(now())), field(r.CreatedAt), strings.Join(rules, ","), shortCommand(field(r.Command)))
	}
	return 0
}

func shortCommand(s string) string {
	if len(s) <= 60 {
		return s
	}
	return s[:57] + "..."
}

func requestIDArg(verb string, fs *flag.FlagSet, args []string, stderr io.Writer, usage string) (string, bool) {
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, usage)
		return "", false
	}
	id := strings.TrimSpace(fs.Arg(0))
	if !approvals.ValidRequestID(id) {
		fmt.Fprintf(stderr, "opskit approvals %s: %q is not a request id (32 lowercase hex characters)\n", verb, id)
		return "", false
	}
	return id, true
}

func runApprovalsShow(args []string, dataDir string, now func() time.Time, stdout, stderr io.Writer) int {
	id, ok := requestIDArg("show", approvalsFlags("show", stderr), args, stderr, "usage: opskit approvals show <id>")
	if !ok {
		return 2
	}
	r, err := approvals.LoadRecord(dataDir, id)
	if err != nil {
		fmt.Fprintf(stderr, "opskit approvals show: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Request: %s\nState: %s\nCreated: %s\nExpires: %s\n", r.RequestID, field(r.EffectiveState(now())), field(r.CreatedAt), field(r.ExpiresAt))
	if r.DecidedAt != "" {
		fmt.Fprintf(stdout, "Decided: %s (%s)\n", field(r.DecidedAt), field(r.Source))
	}
	if r.Check != "" {
		fmt.Fprintf(stdout, "Failed check: %s\n", field(r.Check))
	}
	if r.Reason != "" {
		fmt.Fprintf(stdout, "Why: %s\n", field(r.Reason))
	}
	if r.Test {
		fmt.Fprintln(stdout, "A test request: it runs nothing and mints no token")
	}
	if r.UploadedAt != "" {
		fmt.Fprintf(stdout, "Uploaded: %s\n", field(r.UploadedAt))
	}
	if r.Credential != "" {
		fmt.Fprintf(stdout, "Approved with passkey: %s\n", field(r.Credential))
	}
	if r.TokenExpiresAt != "" {
		fmt.Fprintf(stdout, "Token expires: %s\n", field(r.TokenExpiresAt))
	}
	if len(r.Reported) > 0 {
		reported := make([]string, 0, len(r.Reported))
		for _, x := range r.Reported {
			reported = append(reported, field(x))
		}
		fmt.Fprintf(stdout, "Reported to the Cockpit: %s\n", strings.Join(reported, ", "))
	}
	fmt.Fprintf(stdout, "Approval code: %s\nHarness: %s (session %s)\nTool: %s (%s)\nFolder: %s\nRepository: %s\n",
		field(r.ApprovalCode), field(r.Harness), field(r.SessionID), field(r.Tool), field(r.Dialect), field(r.Cwd), field(r.RepoRoot))
	for _, c := range r.Covers {
		fmt.Fprintf(stdout, "Rule: %s (%s)\n", field(c.RuleID), field(c.ActionKey))
	}
	fmt.Fprintf(stdout, "Command (%d characters):\n  %s\n", len(r.Command), field(r.Command))
	return 0
}

func runApprovalsDeny(args []string, dataDir string, now func() time.Time, stdout, stderr io.Writer) int {
	id, ok := requestIDArg("deny", approvalsFlags("deny", stderr), args, stderr, "usage: opskit approvals deny <id>")
	if !ok {
		return 2
	}
	rec, changed, err := approvals.DenyLocal(dataDir, id, now())
	if err != nil {
		fmt.Fprintf(stderr, "opskit approvals deny: %v\n", err)
		return 1
	}
	if !changed {
		fmt.Fprintf(stdout, "request %s was already %s; nothing changed\n", id, field(rec.EffectiveState(now())))
		return 0
	}
	fmt.Fprintf(stdout, "refused request %s; it will not be sent, and its command cannot be asked for again for %s\n", id, approvals.RefusalCooldown)
	return 0
}

const (
	defaultApprovalsWait = 120
	maxApprovalsWait     = 600
)

func runApprovalsWait(args []string, dataDir string, now func() time.Time, poll time.Duration, stdout, stderr io.Writer) int {
	fs := approvalsFlags("wait", stderr)
	timeout := fs.Int("timeout", defaultApprovalsWait, fmt.Sprintf("seconds to wait (at most %d)", maxApprovalsWait))
	// The id may come before or after --timeout.
	var id string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		id, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if id == "" && fs.NArg() == 1 {
		id = fs.Arg(0)
	} else if fs.NArg() > 0 || id == "" {
		fmt.Fprintln(stderr, "usage: opskit approvals wait <id> [--timeout 120]")
		return 2
	}
	if !approvals.ValidRequestID(id) {
		fmt.Fprintf(stderr, "opskit approvals wait: %q is not a request id (32 lowercase hex characters)\n", id)
		return 2
	}
	if *timeout < 0 || *timeout > maxApprovalsWait {
		fmt.Fprintf(stderr, "opskit approvals wait: --timeout must be 0 to %d seconds\n", maxApprovalsWait)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	deadline := now().Add(time.Duration(*timeout) * time.Second)
	for {
		out, done, err := approvals.WaitOnce(dataDir, id, now())
		if err != nil {
			fmt.Fprintf(stderr, "opskit approvals wait: %v\n", err)
			return 1
		}
		if done || !now().Before(deadline) {
			fmt.Fprintln(stdout, field(out.Line))
			if out.State == approvals.StateApproved || out.State == approvals.StateApplied {
				return 0
			}
			return 1
		}
		select {
		case <-ctx.Done():
			fmt.Fprintln(stdout, field(out.Line))
			return 1
		case <-time.After(poll):
		}
	}
}

func runApprovalsTrust(args []string, dataDir string, gate humanGate, now func() time.Time, stdout, stderr io.Writer) int {
	fs := approvalsFlags("trust", stderr)
	var rules stringSliceFlag
	fs.Var(&rules, "rule", "a rule a phone may approve (repeat for more; none by default)")
	off := fs.Bool("off", false, "switch phone approval off (the rules stay listed)")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *off && len(rules) > 0 {
		fmt.Fprintln(stderr, "usage: opskit approvals trust [--rule <id>]... | --off")
		return 2
	}
	if *off {
		return runApprovalsTrustOff("approvals trust", dataDir, gate, now, stdout, stderr)
	}
	picked := trimmedRules(rules)
	if err := approvals.ValidateRules(picked); err != nil {
		fmt.Fprintf(stderr, "opskit approvals trust: %v\n", err)
		return 2
	}
	if !gate.admit("approvals trust", stderr) {
		return 1
	}
	cur, err := approvals.LoadTrust(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "opskit approvals trust: %v; it was not changed (fix or remove it first)\n", err)
		return 1
	}
	listed := "none"
	if len(picked) > 0 {
		listed = strings.Join(picked, ", ")
	}
	grant := []string{
		"phone approval switched on for this machine (" + approvals.TrustPath(dataDir) + ")",
		"rules a phone may approve, each for one exact command at a time: " + listed,
		"once a phone is enrolled and the daemon reaches the Cockpit, a refused command of a listed rule may be sent to the phone; a phone's signed approval lets that one command run once",
		"where: " + shells.PhoneApprovalShellLine(runtime.GOOS),
	}
	if !gate.confirm("approvals trust", grant, stderr) {
		return 1
	}
	limitsWas := approvals.LimitsProblem(dataDir, now())
	t, err := approvals.WriteTrust(dataDir, approvals.TrustEdit{Enabled: true, Rules: picked}, cur.SHA256, now())
	if err != nil {
		if errors.Is(err, atomicfile.ErrConcurrentModification) {
			fmt.Fprintln(stderr, "opskit approvals trust: the trust file changed while you were confirming; nothing was written, run it again")
			return 1
		}
		fmt.Fprintf(stderr, "opskit approvals trust: %v\n", err)
		return 1
	}
	state, why := approvals.StateOfMachine(dataDir, t, nil, runtime.GOOS, now())
	fmt.Fprintf(stdout, "phone approval is on; rules: %s; state: %s%s\n", listed, state, reasonSuffix(why))
	if limitsWas != "" && approvals.LimitsProblem(dataDir, now()) == "" {
		// The person is told when the limits start again (the hourly count and every cooldown), never silently.
		fmt.Fprintf(stdout, "limits: a fresh limits file was written (%s); the hourly count and every cooldown start again\n", limitsWas)
	}
	return 0
}

// trimmedRules are the --rule values given, trimmed, without the empty ones.
func trimmedRules(rules []string) []string {
	picked := make([]string, 0, len(rules))
	for _, r := range rules {
		if r = strings.TrimSpace(r); r != "" {
			picked = append(picked, r)
		}
	}
	return picked
}

// runApprovalsTrustOff switches phone approval off and keeps the listed rules. It only lowers what can happen, but
// it is the same human-only command as switching it on (the floor refuses every form of "approvals trust" and
// "approvals off" from an agent), so it passes the same gate. cmdName is the command the person typed ("approvals
// trust" for trust --off, "approvals off"), which its messages name.
func runApprovalsTrustOff(cmdName, dataDir string, gate humanGate, now func() time.Time, stdout, stderr io.Writer) int {
	if !gate.admit(cmdName, stderr) {
		return 1
	}
	msgName := cmdName
	if cmdName == "approvals trust" {
		msgName += " --off"
	}
	cur, err := approvals.LoadTrust(dataDir)
	if err != nil {
		fmt.Fprintf(stderr, "opskit %s: %v; it was not changed (fix or remove it first; removing it also switches phone approval off)\n", msgName, err)
		return 1
	}
	if !cur.Present {
		fmt.Fprintln(stdout, "phone approval is already off: there is no trust file")
		return 0
	}
	// It only lowers what can happen, so it says what it will do rather than what it grants.
	does := []string{"switch phone approval off for this machine (" + approvals.TrustPath(dataDir) + "); the listed rules and the enrolled phones stay in the file"}
	if !gate.ask(cmdName, "will", does, "switch it off", "nothing was changed", stderr) {
		return 1
	}
	if _, err := approvals.WriteTrust(dataDir, approvals.TrustEdit{Enabled: false, Rules: cur.Rules}, cur.SHA256, now()); err != nil {
		if errors.Is(err, atomicfile.ErrConcurrentModification) {
			fmt.Fprintf(stderr, "opskit %s: the trust file changed while you were confirming; nothing was written, run it again\n", msgName)
			return 1
		}
		fmt.Fprintf(stderr, "opskit %s: %v\n", msgName, err)
		return 1
	}
	fmt.Fprintln(stdout, "phone approval is off")
	return 0
}
