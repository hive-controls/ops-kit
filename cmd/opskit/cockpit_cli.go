package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/redact"
	"github.com/hive-controls/ops-kit/internal/store"
)

// termText makes a whole text output (which may span lines) safe to print: it
// is redact.Terminal, the one filter for text that came from a server, an
// agent or another machine. JSON output does not use it.
func termText(s string) string {
	return redact.Terminal(s, redact.TerminalOptions{Multiline: true})
}

// terminalSafe wraps a human-output stream so nothing written to it can carry a
// control or format character. Each write is filtered whole and keeps its
// trailing newline.
func terminalSafe(w io.Writer) io.Writer { return terminalWriter{w} }

type terminalWriter struct{ w io.Writer }

func (t terminalWriter) Write(p []byte) (int, error) {
	out := termText(string(p))
	if bytes.HasSuffix(p, []byte("\n")) {
		out += "\n"
	}
	if _, err := io.WriteString(t.w, out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// flagLikeValue returns the first of the named string flags, among those given,
// whose value looks like another flag (`--cursor --json`): the parser swallowed
// that flag as a value, which is an invocation error, not a value.
func flagLikeValue(fs *flag.FlagSet, names ...string) (name, value string, found bool) {
	fs.Visit(func(f *flag.Flag) {
		if found {
			return
		}
		for _, n := range names {
			if f.Name == n && strings.HasPrefix(f.Value.String(), "-") {
				name, value, found = n, f.Value.String(), true
			}
		}
	})
	return name, value, found
}

// readFailure reports the failure of a Cockpit-backed verb: one line on
// stderr and a structured envelope error with a stable code and a hint. It
// returns the exit code (1).
func readFailure(env *envelopeRun, stderr io.Writer, verb string, err error) int {
	code, hint := classifyCockpitError(err)
	// The text of an error can carry what a server or an agent wrote.
	text := fmt.Sprintf("%v", err)
	if ra, busy := cockpit.IsBusy(err); busy {
		text = cockpit.BusyText(ra)
	}
	msg := redact.Terminal(fmt.Sprintf("%s: %s", verb, text), redact.TerminalOptions{MaxRunes: maxErrorMessageBytes, Ellipsis: true})
	fmt.Fprintln(stderr, msg)
	if hint != "" {
		fmt.Fprintf(stderr, "hint: %s\n", hint)
	}
	return env.fail(1, code, msg, hint)
}

func isBusy(err error) bool { _, busy := cockpit.IsBusy(err); return busy }

// classifyCockpitError maps a Cockpit-backed verb's error to a stable
// error.code and a hint naming the next step.
func classifyCockpitError(err error) (code, hint string) {
	var apiErr *cockpit.APIError
	var urlErr *url.Error
	var decErr *cockpit.DecodeError
	// A bus get whose id is not local and whose Cockpit failed: whichever way it
	// failed is classified below, and an unclassified failure still means the
	// Cockpit did not answer usefully.
	unanswered := errors.Is(err, bus.ErrFleetUnanswered)
	switch {
	case isBusy(err):
		// Whatever the verb was reading, a busy Cockpit says nothing about what it
		// serves: retry, never "not served" or "not found".
		ra, _ := cockpit.IsBusy(err)
		return errCodeCockpitBusy, cockpit.BusyText(ra)
	case errors.Is(err, cockpit.ErrUnconfigured):
		return errCodeCockpitUnconfigured, "configure a Cockpit with cockpit_url in profile.yaml (or OPSKIT_COCKPIT_API_URL); the other verbs keep working without one"
	case errors.Is(err, cockpit.ErrNotServed):
		return errCodeCockpitNotServed, "run `opskit doctor`: it says whether the cached handshake is out of date (the daemon, or a later refused call, refreshes it) or the Cockpit really lacks this; then upgrade the Cockpit server"
	case errors.Is(err, store.ErrNotFound):
		return errCodeNotFound, ""
	case errors.Is(err, cockpit.ErrNoToken):
		return errCodeCockpitAuth, "no token is available for reads: this machine's token also reads only when reads and writes use the same address, which `opskit cockpit connect` sets up, or set a read token (cockpit.read_token_ref); `opskit cockpit status` says what reads use"
	case errors.As(err, &apiErr):
		switch {
		case apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden:
			return errCodeCockpitAuth, "the Cockpit refused the token sent for reads; the `reads use:` line of `opskit cockpit status` says which one that is"
		case apiErr.StatusCode >= 500 || apiErr.StatusCode == http.StatusRequestTimeout || apiErr.StatusCode == http.StatusTooManyRequests:
			return errCodeCockpitUnreachable, "the Cockpit did not answer usefully; retry, or check it with `opskit doctor`"
		}
		if unanswered {
			return errCodeCockpitUnreachable, "the id is not in the local store and the Cockpit answered with an error; retry, or check it with `opskit doctor`"
		}
		return errCodeCommandFailed, ""
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled), errors.As(err, &urlErr), errors.As(err, &decErr):
		return errCodeCockpitUnreachable, "the Cockpit did not answer in time; check the network and the configured URL with `opskit doctor`"
	}
	if unanswered {
		return errCodeCockpitUnreachable, "the id is not in the local store and the Cockpit did not answer; retry, or check it with `opskit doctor`"
	}
	return errCodeCommandFailed, ""
}

// cockpitSaid says in a few words what the Cockpit did, for a note that shows
// a local answer in place of its own: it refused the token, answered with an
// error status, or did not answer at all.
func cockpitSaid(err error) string {
	var apiErr *cockpit.APIError
	switch {
	case errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden):
		return fmt.Sprintf("refused the token (HTTP %d)", apiErr.StatusCode)
	case errors.As(err, &apiErr):
		return fmt.Sprintf("answered HTTP %d", apiErr.StatusCode)
	}
	return "did not answer"
}
