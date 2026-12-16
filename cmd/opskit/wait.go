package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/paths"
)

type waitOutcome struct {
	Source   string   `json:"source"`
	Woken    bool     `json:"woken"`
	Seat     string   `json:"seat"`
	Seq      uint64   `json:"seq,omitempty"`
	Room     string   `json:"room,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Waiting  []string `json:"waiting,omitempty"`
	TimedOut bool     `json:"timed_out"`
}

func runWait(args []string, stdout, stderr io.Writer) (code int) {
	env, stderr := beginEnvelope(args, kindWaitResult, stdout, stderr)
	defer env.finish(&code)
	fs := flag.NewFlagSet("wait", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seat := fs.String("seat", "", "room seat handle to wait for")
	since := fs.Uint64("since", 0, "monotonic local wake sequence cursor")
	timeoutSec := fs.Int("timeout", 25, "wait timeout in seconds")
	jsonOut := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return env.usage(err)
	}
	env.bind(*jsonOut)

	seatTrimmed := strings.TrimSpace(*seat)
	if seatTrimmed == "" {
		fmt.Fprintln(stderr, "opskit wait: --seat is required")
		return 2
	}
	if *timeoutSec < 0 {
		fmt.Fprintln(stderr, "opskit wait: --timeout must be >= 0")
		return 2
	}

	resolver := paths.Default()
	dataDir, err := resolver.DataDir()
	if err != nil {
		fmt.Fprintf(stderr, "opskit wait: %v\n", err)
		return 1
	}
	cpClient, _, err := cockpit.LoadClient(cockpit.LoadOptions{Resolver: resolver, EnvLookup: os.LookupEnv})
	if err != nil {
		fmt.Fprintf(stderr, "opskit wait: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := waitForSeat(ctx, dataDir, cpClient, seatTrimmed, *since, *timeoutSec, nil)
	if err != nil {
		fmt.Fprintf(stderr, "opskit wait: %v\n", err)
		return 1
	}

	if *jsonOut {
		env.payload(kindWaitResult, res)
		return 0
	}

	if res.Woken {
		if len(res.Waiting) > 0 {
			fmt.Fprintf(stdout, "Woken (%s): seat=%s waiting=%s\n", res.Source, res.Seat, strings.Join(res.Waiting, ","))
			return 0
		}
		fmt.Fprintf(stdout, "Woken (%s): seat=%s seq=%d room=%s reason=%s\n", res.Source, res.Seat, res.Seq, res.Room, res.Reason)
		return 0
	}
	fmt.Fprintf(stdout, "No wake (%s): seat=%s seq=%d timed_out=%t\n", res.Source, res.Seat, res.Seq, res.TimedOut)
	return 0
}

func waitForSeat(
	ctx context.Context,
	dataDir string,
	cpClient *cockpit.Client,
	seat string,
	since uint64,
	timeoutSec int,
	rt http.RoundTripper,
) (waitOutcome, error) {
	timeout := time.Duration(timeoutSec) * time.Second
	localRes, err := daemon.WaitForLocalSeat(ctx, dataDir, seat, since, timeout, rt)
	if err == nil {
		return waitOutcome{
			Source:   "daemon",
			Woken:    localRes.Woken,
			Seat:     localRes.Seat,
			Seq:      localRes.Seq,
			Room:     localRes.Room,
			Reason:   localRes.Reason,
			TimedOut: localRes.TimedOut,
		}, nil
	}
	if !errors.Is(err, daemon.ErrDaemonNotRunning) {
		return waitOutcome{}, err
	}

	if cpClient != nil && cpClient.Configured() {
		info, cerr := cpClient.WaitRoom(ctx, seat, timeoutSec)
		if cerr != nil {
			return waitOutcome{}, cerr
		}
		woken := len(info.Waiting) > 0 || info.PollState == "woken"
		return waitOutcome{
			Source:   "cockpit",
			Woken:    woken,
			Seat:     seat,
			Waiting:  info.Waiting,
			TimedOut: !woken,
		}, nil
	}

	return waitOutcome{}, fmt.Errorf("%w and Cockpit is not configured (run `opskit daemon run`)", daemon.ErrDaemonNotRunning)
}
