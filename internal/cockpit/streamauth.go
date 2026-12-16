package cockpit

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// StreamAuthAction is what follows a stream request the server refused.
type StreamAuthAction int

const (
	// StreamAuthRetry: the credential to send changed; retry at once.
	StreamAuthRetry StreamAuthAction = iota
	// StreamAuthGiveUp: no credential is left to try; stop streaming for this run.
	StreamAuthGiveUp
)

// StreamAuth picks the one credential each wake stream request carries and
// decides what a refusal means. A request carries exactly one credential.
type StreamAuth interface {
	// Current resolves the credential for the next request, locally. kind is the
	// credential kind (recorded in the stream state); tok is never logged.
	Current(ctx context.Context) (kind, tok string, err error)
	// Rejected is called when the server answered 401 or 403 to the credential
	// Current last returned.
	Rejected(ctx context.Context, status int) StreamAuthAction
	// Accepted is called when a request was accepted.
	Accepted()
	// Configured reports whether a credential reference is configured, so a
	// failure to resolve it may be transient rather than a missing setup.
	Configured() bool
	// Notice returns, and clears, a line the caller should log about the choice
	// it just made ("info: ..." or "warn: ..."), or "". It never holds a token.
	Notice() string
}

// NewStreamAuth returns the credential selection for c's wake stream: the
// machine token (ADR-0007 Decision 5.3), with the side-by-side admin fallback
// wrapped around it until production cutover.
//
// Removing the side-by-side fallback at production cutover: delete
// streamfallback.go and streamfallback_test.go here, stream_fallback_test.go in
// internal/daemon and stream_fallback_check_test.go in internal/doctor, and
// replace the return below with `return newMachineStreamAuth(c)` and delete this
// paragraph. Nothing else refers to the fallback. Afterwards StreamAuth.Notice,
// machineStreamAuth.Notice and Daemon.logNotice (with its two calls in
// runStreamLoop) can only ever return or log nothing: delete them too.
func NewStreamAuth(c *Client) StreamAuth {
	return withAdminFallback(newMachineStreamAuth(c), c)
}

// StreamCredential reports which credential the wake stream would use now. It
// resolves the credential references as the stream would (a bws: reference runs
// the bws command, a keychain reference reads the OS store) but sends no request
// to Cockpit, and it never returns a token.
func StreamCredential(ctx context.Context, c *Client) (kind string, ok bool) {
	kind, _, err := NewStreamAuth(c).Current(ctx)
	return kind, err == nil
}

var errNoStreamCredential = errors.New("no stream credential resolves")

// machineStreamAuth authenticates the stream with the machine token alone. A 401
// refreshes it once; any other refusal, or a refresh that changes nothing, ends it.
type machineStreamAuth struct {
	c         *Client
	tok       string
	refreshed bool
}

func newMachineStreamAuth(c *Client) *machineStreamAuth { return &machineStreamAuth{c: c} }

func (a *machineStreamAuth) Current(ctx context.Context) (string, string, error) {
	t, err := a.c.MachineToken(ctx)
	if err != nil {
		return "", "", err
	}
	if t = strings.TrimSpace(t); t == "" {
		return "", "", errNoStreamCredential
	}
	a.tok = t
	return StreamCredentialMachine, t, nil
}

func (a *machineStreamAuth) Rejected(ctx context.Context, status int) StreamAuthAction {
	if !a.refreshed && status == http.StatusUnauthorized {
		a.refreshed = true
		if nt, _ := a.c.RefreshMachineToken(ctx); strings.TrimSpace(nt) != "" && strings.TrimSpace(nt) != a.tok {
			a.tok = strings.TrimSpace(nt)
			return StreamAuthRetry
		}
	}
	return StreamAuthGiveUp
}

func (a *machineStreamAuth) Accepted() { a.refreshed = false }

func (a *machineStreamAuth) Notice() string { return "" }

func (a *machineStreamAuth) Configured() bool {
	cfg := a.c.Config()
	return strings.TrimSpace(cfg.IngestTokenRef) != "" ||
		strings.TrimSpace(cfg.EquipSecrets[directIngestTokenEnvVar]) != ""
}
