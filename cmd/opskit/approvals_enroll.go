package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// enrolCockpit is the Cockpit an enrolment talks to, and this machine's identity on it.
type enrolCockpit struct {
	server       approvals.EnrolmentServer
	machineID    string
	machineLabel string
	url          string // the Cockpit's address, which the passkey is pinned to
}

// enrolCockpitFunc loads the Cockpit for an enrolment and refuses one that does not offer phone approval.
type enrolCockpitFunc func(ctx context.Context, dataDir string) (enrolCockpit, error)

var errNoCockpit = errors.New("no Cockpit is configured on this machine (run opskit cockpit connect first)")

// loadEnrolCockpit is the shipped enrolCockpitFunc: the configured Cockpit client, gated on the approvals
// capability by the client's own handshake check (cockpit.Advertises), which fetches the handshake when its cache is
// missing or old.
func loadEnrolCockpit(ctx context.Context, dataDir string) (enrolCockpit, error) {
	client, cfg, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: paths.Default()})
	if err != nil {
		return enrolCockpit{}, fmt.Errorf("load cockpit client: %w", err)
	}
	if client == nil || !client.Configured() {
		return enrolCockpit{}, errNoCockpit
	}
	if err := cockpit.Advertises(ctx, client, dataDir, cockpitapi.CapabilityApprovals); err != nil {
		if errors.Is(err, cockpit.ErrUnconfigured) {
			return enrolCockpit{}, errNoCockpit
		}
		return enrolCockpit{}, err
	}
	return enrolCockpit{server: client, machineID: cfg.MachineID, machineLabel: machineLabelFor(cfg), url: cfg.APIURL}, nil
}

// machineLabelFor is the machine's name on the enrolment page: its configured label, else its id, when that is
// plain text the contract allows.
func machineLabelFor(cfg cockpit.Config) string {
	for _, s := range []string{strings.TrimSpace(cfg.Label), strings.TrimSpace(cfg.MachineID)} {
		if cockpitapi.PlainASCII(s, cockpitapi.ApprovalMaxLabelBytes) {
			return s
		}
	}
	return "opskit machine"
}

// runApprovalsEnroll is `opskit approvals enroll`: only a person at the terminal (the human gate: a terminal, no
// agent parent), and the passkey is pinned only after that person types the page's code and "yes" to the key's
// fingerprint (approvals.Enrol). The policy floor also refuses it in an agent's tool call. On a terminal the link is
// also shown as a QR code (code), unless --no-qr is given.
func runApprovalsEnroll(args []string, dataDir string, gate humanGate, now func() time.Time, poll time.Duration, load enrolCockpitFunc, code linkCode, stdout, stderr io.Writer) int {
	fs := approvalsFlags("enroll", stderr)
	label := fs.String("label", "phone", fmt.Sprintf("the passkey's name on this machine (plain text, at most %d characters)", cockpitapi.ApprovalMaxLabelBytes))
	noQR := fs.Bool("no-qr", false, "do not show the link as a QR code as well")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: opskit approvals enroll [--label <name>] [--no-qr]")
		return 2
	}
	if *noQR {
		code = linkCode{}
	}
	if !cockpitapi.PlainASCII(*label, cockpitapi.ApprovalMaxLabelBytes) {
		fmt.Fprintf(stderr, "opskit approvals enroll: --label must be plain text of 1 to %d characters\n", cockpitapi.ApprovalMaxLabelBytes)
		return 2
	}
	if !gate.admit("approvals enroll", stderr) {
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ck, err := load(ctx, dataDir)
	if err != nil {
		var ns *cockpit.NotServedError
		if errors.As(err, &ns) {
			fmt.Fprintf(stderr, "opskit approvals enroll: this Cockpit does not offer phone approval (%s)\n", ns.Reason)
			return 1
		}
		fmt.Fprintf(stderr, "opskit approvals enroll: %v\n", err)
		return 1
	}
	if strings.TrimSpace(ck.machineID) == "" {
		fmt.Fprintln(stderr, "opskit approvals enroll: no machine id is configured (cockpit.machine_id in profile.yaml)")
		return 1
	}
	cred, err := approvals.Enrol(ctx, approvals.EnrolOptions{
		DataDir: dataDir, MachineID: ck.machineID, MachineLabel: ck.machineLabel, DeviceLabel: *label, CockpitURL: ck.url,
		Server: ck.server, Terminal: gate.answers, Out: stderr, Now: now, Poll: poll, ShowLink: code.show,
	})
	if err != nil {
		fmt.Fprintf(stderr, "\nopskit approvals enroll: %v\n", oneLineErr(err))
		return 1
	}
	t, terr := approvals.LoadTrust(dataDir)
	state, why := approvals.StateOfMachine(dataDir, t, terr, runtime.GOOS, now())
	fmt.Fprintf(stdout, "\npinned passkey %q (%s, %s); phone approval is %s%s\n", cred.Label, cred.ShortID(), approvals.AlgName(cred.Alg), state, reasonSuffix(why))
	return 0
}

func oneLineErr(err error) string { return field(err.Error()) }

// runApprovalsRevoke is `opskit approvals revoke <phone>|--all`. It only lowers what can be approved, so it needs no
// human gate here (ADR-0008 Decision 10); the policy floor still refuses it in an agent's tool call.
func runApprovalsRevoke(args []string, dataDir string, now func() time.Time, stdout, stderr io.Writer) int {
	fs := approvalsFlags("revoke", stderr)
	all := fs.Bool("all", false, "revoke every enrolled passkey")
	var sel string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sel, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if sel == "" && fs.NArg() == 1 {
		sel = fs.Arg(0)
	} else if fs.NArg() > 0 || (sel == "") == !*all {
		fmt.Fprintln(stderr, "usage: opskit approvals revoke <phone> | --all")
		return 2
	}
	revoked, err := approvals.Revoke(dataDir, sel, *all, now())
	switch {
	case errors.Is(err, approvals.ErrNoCredential):
		fmt.Fprintf(stderr, "opskit approvals revoke: no enrolled passkey matches %q (see opskit approvals status)\n", field(sel))
		return 1
	case err != nil:
		fmt.Fprintf(stderr, "opskit approvals revoke: %v\n", oneLineErr(err))
		return 1
	case len(revoked) == 0:
		fmt.Fprintln(stdout, "already revoked; nothing changed")
		return 0
	}
	for _, c := range revoked {
		fmt.Fprintf(stdout, "revoked passkey %q (%s); it can never approve again\n", field(c.Label), c.ShortID())
	}
	return 0
}

// credentialLines are the status lines of the enrolled passkeys: label, short id, algorithm, when, and whether
// revoked. An entry this opskit cannot read is shown as such.
func credentialLines(t approvals.Trust) []string {
	entries := t.CredentialEntries()
	if len(entries) == 0 {
		return []string{"Phones: none enrolled"}
	}
	out := []string{"Phones:"}
	for _, e := range entries {
		if e.Err != nil {
			out = append(out, "  (an entry this opskit cannot read: "+e.Err.Error()+"; it approves nothing)")
			continue
		}
		c := e.Credential
		st := "active"
		if c.Revoked() {
			st = "revoked " + field(c.RevokedAt)
		}
		synced := ""
		if c.Flags.BackupEligible {
			synced = ", synced passkey"
		}
		if e.Duplicate {
			st = "duplicate id in the trust file; it approves nothing (" + st + ")"
		} else if !c.Revoked() && !approvals.KeyReadable(c) {
			st = "key cannot be read; approves nothing"
		}
		out = append(out, fmt.Sprintf("  %s  %s  %s  enrolled %s  %s%s", c.ShortID(), field(c.Label), approvals.AlgName(c.Alg), field(c.EnrolledAt), st, synced))
	}
	return out
}
