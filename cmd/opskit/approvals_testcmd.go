package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// testRequestRoot is the folder a test request names: no repository, nothing runs there.
const testRequestRoot = "/opskit-approvals-test"

// loadApprovalsMachineID is this machine's id as the Cockpit knows it, from profile.yaml and the environment.
func loadApprovalsMachineID() (string, error) {
	_, cfg, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: paths.Default()})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(cfg.MachineID), nil
}

// runApprovalsTest is `opskit approvals test` (ADR-0008, the command table): a request that runs nothing goes to
// the phone through the daemon like any other; the person's answer is checked in full (V1 to V10), the passkey's
// counter is written back, and no token is minted. A verified answer makes the state live. It sends nothing unless
// the state is armed or live.
func runApprovalsTest(args []string, dataDir string, now func() time.Time, poll time.Duration, machineID func() (string, error), stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("approvals test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Int("timeout", defaultApprovalsWait, fmt.Sprintf("seconds to wait for the answer (at most %d)", maxApprovalsWait))
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "usage: opskit approvals test [--timeout 120]")
		return 2
	}
	if *timeout < 0 || *timeout > maxApprovalsWait {
		fmt.Fprintf(stderr, "opskit approvals test: --timeout must be 0 to %d seconds\n", maxApprovalsWait)
		return 2
	}
	t, terr := approvals.LoadTrust(dataDir)
	state, why := approvals.StateOfMachine(dataDir, t, terr, now(), nil)
	if state != approvals.StateArmed && state != approvals.StateLive {
		fmt.Fprintf(stdout, "phone approval is %s (%s); nothing was sent\n", state, field(why))
		return 1
	}
	id, err := machineID()
	if err != nil || id == "" {
		fmt.Fprintln(stderr, "opskit approvals test: no machine id is configured (cockpit.machine_id)")
		return 1
	}
	req, err := approvals.NewTestRequest(id, "opskit", "terminal-test", testRequestRoot, t, now())
	if err != nil {
		fmt.Fprintf(stderr, "opskit approvals test: %v\n", err)
		return 1
	}
	if _, err := approvals.Transition(dataDir, req.RequestID, "", approvals.StatePending, now(), func(r *approvals.Request) error { *r = req; return nil }); err != nil {
		fmt.Fprintf(stderr, "opskit approvals test: %v\n", err)
		return 1
	}
	_ = approvals.Audit(dataDir, approvals.AuditEvent{At: req.CreatedAt, Event: "requested", RequestID: req.RequestID, Source: "cli", Reason: "a test of phone approval"})
	fmt.Fprintf(stdout, "test request %s, approval code %s, expires %s: approve it on the phone (nothing runs)\n", req.RequestID, req.ApprovalCode, req.ExpiresAt)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	deadline := now().Add(time.Duration(*timeout) * time.Second)
	for {
		rec, err := approvals.LoadRequest(dataDir, req.RequestID)
		if err != nil {
			fmt.Fprintf(stderr, "opskit approvals test: %v\n", err)
			return 1
		}
		switch st := rec.EffectiveState(now()); st {
		case approvals.StateConsumed:
			fmt.Fprintf(stdout, "verified: passkey %s answered, every check passed; phone approval works on this machine\n", field(rec.Credential))
			return 0
		case approvals.StateRejected:
			fmt.Fprintf(stdout, "the answer failed check %s: %s\n", field(rec.Check), field(rec.Reason))
			return 1
		case approvals.StateDenied:
			fmt.Fprintln(stdout, "refused on the phone")
			return 1
		case approvals.StateExpired:
			fmt.Fprintln(stdout, "expired: no answer came in time")
			return 1
		}
		if !now().Before(deadline) {
			fmt.Fprintln(stdout, "still waiting for an answer; `opskit approvals show "+req.RequestID+"` reads it later")
			return 1
		}
		select {
		case <-ctx.Done():
			return 1
		case <-time.After(poll):
		}
	}
}
