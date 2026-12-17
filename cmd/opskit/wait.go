package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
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

	res, err := waitForSeat(ctx, dataDir, cpClient, seatTrimmed, *since, *timeoutSec, nil, stderr)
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

// waitForSeat waits for a wake of the seat. A Cockpit that advertises rooms is
// asked first: it knows every turn, the turns of poll seats included, which no
// daemon is told about. The daemon is asked otherwise, and when that Cockpit
// does not answer, for the time that is left (said on stderr). Without a
// daemon, a Cockpit that has not said it serves rooms is asked once, as before.
func waitForSeat(
	ctx context.Context,
	dataDir string,
	cpClient *cockpit.Client,
	seat string,
	since uint64,
	timeoutSec int,
	rt http.RoundTripper,
	stderr io.Writer,
) (waitOutcome, error) {
	timeout := time.Duration(timeoutSec) * time.Second
	var cockpitErr error
	if cpClient != nil && cpClient.Configured() {
		if offered, _ := cockpit.Advertises(ctx, cpClient, dataDir, cockpitapi.CapabilityRooms); offered {
			deadline := time.Now().Add(timeout)
			res, err := waitOnCockpit(ctx, cpClient, seat, deadline)
			if err == nil || !cockpitUnavailable(ctx, err) {
				return res, err
			}
			cockpitErr = err
			timeout = max(time.Until(deadline), 0)
			if stderr != nil {
				fmt.Fprintf(stderr, "opskit wait: the Cockpit did not answer (%s); asking the local daemon\n", redact.Terminal(err.Error(), redact.TerminalOptions{MaxRunes: 200, Ellipsis: true}))
			}
		}
	}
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
	if cockpitErr != nil {
		return waitOutcome{}, fmt.Errorf("the Cockpit did not answer (%v) and %w", cockpitErr, daemon.ErrDaemonNotRunning)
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

// waitMinRound is the shortest a round of the Cockpit wait loop may take: a
// server that answers at once with nothing is asked again only after it, so the
// loop never spins.
var waitMinRound = time.Second

// waitOnCockpit asks POST /v1/rooms/wait until the seat has a turn waiting or the
// deadline passes. The server holds one call for at most RoomWaitMaxSeconds, so
// a longer wait is several calls, each asking for what is left (at least one
// second, the least the request can say).
func waitOnCockpit(ctx context.Context, c *cockpit.Client, seat string, deadline time.Time) (waitOutcome, error) {
	for {
		secs := int(math.Ceil(time.Until(deadline).Seconds()))
		secs = min(max(secs, 1), cockpitapi.RoomWaitMaxSeconds)
		start := time.Now()
		info, err := c.WaitRoom(ctx, seat, secs)
		if err != nil {
			return waitOutcome{}, err
		}
		if len(info.Waiting) > 0 || info.PollState == "woken" {
			return waitOutcome{Source: "cockpit", Woken: true, Seat: seat, Waiting: info.Waiting}, nil
		}
		left := time.Until(deadline)
		if spent := time.Since(start); left > 0 && spent < waitMinRound {
			select {
			case <-ctx.Done():
				return waitOutcome{}, ctx.Err()
			case <-time.After(min(waitMinRound-spent, left)):
			}
			left = time.Until(deadline)
		}
		if left <= 0 {
			return waitOutcome{Source: "cockpit", Seat: seat, TimedOut: true}, nil
		}
	}
}

// cockpitUnavailable reports whether a failed Cockpit wait means the Cockpit is
// not there to ask (no answer, a broken answer, 5xx, 408, 429, or a route it
// turned out not to serve), so the daemon is asked instead. A refusal (403, an
// unknown seat) and the caller's own cancellation are not: they are reported.
func cockpitUnavailable(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	var apiErr *cockpit.APIError
	if errors.As(err, &apiErr) {
		s := apiErr.StatusCode
		return s >= 500 || s == http.StatusRequestTimeout || s == http.StatusTooManyRequests
	}
	if errors.Is(err, cockpit.ErrNotServed) {
		return true
	}
	return !errors.Is(err, cockpit.ErrUnconfigured) && !errors.Is(err, cockpit.ErrNoToken)
}
