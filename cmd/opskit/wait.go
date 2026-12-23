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

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/daemon"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

// waitAgainLine is what a wait that woke nothing tells the agent. A request to the
// owner is answered without a wake when it is denied, so the line says where to look.
const waitAgainLine = "NEXT: nothing needs you yet; " + rooms.KeepSeat + ` If you asked for a room, room_manage(action="list_requests") shows the owner's answer: a denied request wakes nobody.`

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
	env, stderr := beginEnvelope(args, kindWaitResult, stdout, terminalSafe(stderr))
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
		fmt.Fprintf(stderr, "opskit wait: %s\n", redact.OneLine(err.Error()))
		return 1
	}

	if *jsonOut {
		env.payload(kindWaitResult, res)
		return 0
	}
	writeWaitText(stdout, res)
	return 0
}

// writeWaitText is the text answer of a wait: one line with what happened, then
// the NEXT line an agent acts on. A wake names the room to read, the first one
// waiting, and only when it is a safe id (it came from a server).
func writeWaitText(stdout io.Writer, res waitOutcome) {
	if !res.Woken {
		fmt.Fprintln(stdout, redact.OneLine(fmt.Sprintf("No wake (%s): seat=%s seq=%d timed_out=%t", res.Source, res.Seat, res.Seq, res.TimedOut)))
		fmt.Fprintln(stdout, waitAgainLine)
		return
	}
	room := res.Room
	if len(res.Waiting) > 0 {
		room = res.Waiting[0]
		fmt.Fprintln(stdout, redact.OneLine(fmt.Sprintf("Woken (%s): seat=%s waiting=%s", res.Source, res.Seat, strings.Join(res.Waiting, ","))))
	} else {
		fmt.Fprintln(stdout, redact.OneLine(fmt.Sprintf("Woken (%s): seat=%s seq=%d room=%s reason=%s", res.Source, res.Seat, res.Seq, res.Room, res.Reason)))
	}
	if formats.SafeID(room) == nil {
		fmt.Fprintf(stdout, "NEXT: room_read(room=%q)\n", room)
	}
}

// waitForSeat waits for a wake of the seat, for at most timeoutSec from its
// start. A Cockpit that advertises rooms is asked first: it knows every turn,
// the turns of poll seats included, which no daemon is told about. The daemon is
// asked otherwise, and for the time that is left when that Cockpit does not
// answer, answers 5xx, 408 or 429, or does not serve the wait (404; the cached
// handshake is then refreshed), said on stderr. Until the Cockpit has answered
// once, part of the time is kept for the daemon (waitDaemonShare). Without a
// daemon, a Cockpit that has not said it serves rooms is still asked.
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
	deadline := waitClock.now().Add(timeout)
	share := waitDaemonShare(timeout)
	configured := cpClient != nil && cpClient.Configured()
	var cockpitErr error
	if configured {
		pctx, cancel := context.WithDeadline(ctx, deadline.Add(-share))
		served := cockpit.Advertises(pctx, cpClient, dataDir, cockpitapi.CapabilityRooms) == nil
		cancel()
		if served {
			res, err := waitOnCockpit(ctx, cpClient, seat, deadline, share)
			if err == nil || !cockpitUnavailable(ctx, err) {
				return res, err
			}
			cockpitErr = err
			if isNotFound(err) {
				rctx, cancel := context.WithDeadline(ctx, earlier(deadline, waitClock.now().Add(cockpit.HandshakeProbeTimeout)))
				_, _, _ = cockpit.FetchHandshake(rctx, cpClient, dataDir, time.Now())
				cancel()
			}
			if stderr != nil {
				fmt.Fprintf(stderr, "opskit wait: the Cockpit did not answer the wait (%s); asking the local daemon\n", redact.Terminal(err.Error(), redact.TerminalOptions{MaxRunes: 200, Ellipsis: true}))
			}
		}
	}
	localRes, err := daemon.WaitForLocalSeat(ctx, dataDir, seat, since, max(deadline.Sub(waitClock.now()), 0), rt)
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
		return waitOutcome{}, fmt.Errorf("the Cockpit did not answer the wait (%v) and %w", cockpitErr, daemon.ErrDaemonNotRunning)
	}
	if configured {
		return waitOnCockpit(ctx, cpClient, seat, deadline, 0)
	}
	return waitOutcome{}, fmt.Errorf("%w and Cockpit is not configured (run `opskit daemon run`)", daemon.ErrDaemonNotRunning)
}

// waitDaemonShare is the part of a wait kept for the daemon until the Cockpit
// has answered once: a Cockpit that takes the connection and never answers then
// still leaves the daemon time to be asked. A wait under two seconds keeps none.
func waitDaemonShare(timeout time.Duration) time.Duration {
	if timeout < 2*time.Second {
		return 0
	}
	return min(timeout/4, 2*time.Second)
}

// waitMinRound is the shortest a round of the Cockpit wait loop may take: a
// server that answers at once with nothing is asked again only after it, so the
// loop never spins.
var waitMinRound = time.Second

// waitClock is the clock a wait keeps its deadline and its rounds by: time.Now and time.After. A test in this
// package gives it a clock of its own, to read the rounds and the end the code decides instead of timing the wait
// on the wall clock, which the machine decides.
var waitClock = struct {
	now   func() time.Time
	after func(time.Duration) <-chan time.Time
}{time.Now, time.After}

// waitCallGrace is how long after the hold it asked for a wait call may take to
// be answered before it is given up.
const waitCallGrace = 500 * time.Millisecond

// waitOnCockpit asks POST /v1/rooms/wait until the seat has a turn waiting or the
// deadline passes. The server holds one call for at most RoomWaitMaxSeconds, so
// a longer wait is several calls. Each asks for a hold that ends, with
// waitCallGrace, before the deadline, less share until the Cockpit has answered
// once, and is given up at that point: a call cut there is an error (the
// Cockpit did not answer), one cut at the deadline itself is a timeout. A wait
// with no time left still asks once, for the shortest hold a request can name
// (one second).
func waitOnCockpit(ctx context.Context, c *cockpit.Client, seat string, deadline time.Time, share time.Duration) (waitOutcome, error) {
	answered := false
	for first := true; ; first = false {
		now := waitClock.now()
		end := deadline
		if !answered {
			end = deadline.Add(-share)
		}
		secs := min(max(int(end.Sub(now.Add(waitCallGrace)).Seconds()), 1), cockpitapi.RoomWaitMaxSeconds)
		cut := earlier(now.Add(time.Duration(secs)*time.Second+waitCallGrace), end)
		if first && !cut.After(now) {
			cut = now.Add(time.Second + waitCallGrace)
		}
		cctx, cancel := context.WithDeadline(ctx, cut)
		info, err := c.WaitRoom(cctx, seat, secs)
		cancel()
		if err != nil {
			if ctx.Err() == nil && !waitClock.now().Before(deadline) {
				return waitOutcome{Source: "cockpit", Seat: seat, TimedOut: true}, nil
			}
			return waitOutcome{}, err
		}
		answered = true
		if len(info.Waiting) > 0 || info.PollState == "woken" {
			return waitOutcome{Source: "cockpit", Woken: true, Seat: seat, Waiting: info.Waiting}, nil
		}
		left := deadline.Sub(waitClock.now())
		if spent := waitClock.now().Sub(now); left > 0 && spent < waitMinRound {
			select {
			case <-ctx.Done():
				return waitOutcome{}, ctx.Err()
			case <-waitClock.after(min(waitMinRound-spent, left)):
			}
			left = deadline.Sub(waitClock.now())
		}
		if left <= 0 {
			return waitOutcome{Source: "cockpit", Seat: seat, TimedOut: true}, nil
		}
	}
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func isNotFound(err error) bool {
	var apiErr *cockpit.APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// cockpitUnavailable reports whether a failed Cockpit wait means the Cockpit is
// not there to ask (no answer in time, a broken answer, 5xx, 408, 429, or a
// route it does not serve: 404), so the daemon is asked instead. A refusal (401,
// 403) and the caller's own cancellation are not: they are reported.
func cockpitUnavailable(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	var apiErr *cockpit.APIError
	if errors.As(err, &apiErr) {
		s := apiErr.StatusCode
		return s >= 500 || s == http.StatusRequestTimeout || s == http.StatusTooManyRequests || s == http.StatusNotFound
	}
	if errors.Is(err, cockpit.ErrNotServed) {
		return true
	}
	return !errors.Is(err, cockpit.ErrUnconfigured) && !errors.Is(err, cockpit.ErrNoToken)
}
