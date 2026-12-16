package cockpit

import (
	"context"
	"net/http"
	"strings"
)

// The side-by-side admin fallback for the wake stream (ADR-0007 Decision 5.3).
//
// A Cockpit that predates the machine tier on the stream refuses the machine
// token. Until production cutover the daemon then authenticates the stream with
// the admin token, if one is configured. A machine without one streams on its
// machine token alone and never resolves the admin token.
//
// DELETE THIS FILE AT PRODUCTION CUTOVER, with streamfallback_test.go and, in
// internal/daemon, stream_fallback_test.go; then make NewStreamAuth return
// newMachineStreamAuth(c) (see streamauth.go). Nothing else refers to it: the
// credential kind it registers, the label doctor shows for it and the logging
// it does all live here.

// StreamCredentialAdmin is the credential kind recorded while the fallback is in use.
const StreamCredentialAdmin = "admin"

func init() {
	streamCredentialLabels[StreamCredentialAdmin] = "side-by-side admin credential"
}

// adminFallbackAuth wraps a machine StreamAuth. It uses the admin token when the
// machine token does not resolve, or when the server refused it, and then stays
// on the admin token for the rest of the run.
type adminFallbackAuth struct {
	base StreamAuth
	c    *Client

	onAdmin       bool   // the machine credential was refused: stay on admin this run
	using         string // kind of the last Current
	tok           string // admin token of the last Current; never logged
	refreshed     bool   // the admin token was refreshed once since the last accepted request
	announced     bool   // the switch to admin was logged
	warnedMachine bool   // the unresolved machine reference was reported
	notice        []string
}

func withAdminFallback(base StreamAuth, c *Client) StreamAuth {
	return &adminFallbackAuth{base: base, c: c}
}

func (a *adminFallbackAuth) Notice() string {
	n := strings.Join(a.notice, "\n")
	a.notice = nil
	return n
}

func (a *adminFallbackAuth) adminToken(ctx context.Context, refresh bool) (string, bool) {
	var (
		tok string
		err error
	)
	if refresh {
		tok, err = a.c.RefreshAdminToken(ctx)
	} else {
		tok, err = a.c.AdminToken(ctx)
	}
	tok = strings.TrimSpace(tok)
	return tok, err == nil && tok != ""
}

func (a *adminFallbackAuth) Current(ctx context.Context) (string, string, error) {
	var machErr error
	if !a.onAdmin {
		kind, tok, err := a.base.Current(ctx)
		if err == nil {
			a.using, a.announced = kind, false
			return kind, tok, nil
		}
		machErr = err
	}
	tok, ok := a.adminToken(ctx, false)
	if !ok {
		if machErr != nil {
			return "", "", machErr
		}
		return "", "", errNoStreamCredential
	}
	a.using, a.tok = StreamCredentialAdmin, tok
	if !a.announced {
		a.announced = true
		a.notice = append(a.notice, "info: SSE wake stream is using the admin credential (side-by-side fallback)")
	}
	if machErr != nil && a.base.Configured() && !a.warnedMachine {
		a.warnedMachine = true
		a.notice = append(a.notice, "warn: cockpit.ingest_token_ref is configured but does not resolve; the stream is authenticated with the admin credential")
	}
	return StreamCredentialAdmin, tok, nil
}

func (a *adminFallbackAuth) Rejected(ctx context.Context, status int) StreamAuthAction {
	if a.using != StreamCredentialAdmin {
		if a.base.Rejected(ctx, status) == StreamAuthRetry {
			return StreamAuthRetry
		}
		if _, ok := a.adminToken(ctx, false); ok {
			a.onAdmin, a.refreshed = true, false
			return StreamAuthRetry
		}
		return StreamAuthGiveUp
	}
	if !a.refreshed && status == http.StatusUnauthorized {
		a.refreshed = true
		if nt, ok := a.adminToken(ctx, true); ok && nt != a.tok {
			a.tok = nt
			return StreamAuthRetry
		}
	}
	return StreamAuthGiveUp
}

func (a *adminFallbackAuth) Accepted() {
	a.base.Accepted()
	a.refreshed = false
}

func (a *adminFallbackAuth) Configured() bool {
	cfg := a.c.Config()
	return a.base.Configured() ||
		strings.TrimSpace(cfg.AdminTokenRef) != "" ||
		strings.TrimSpace(cfg.EquipSecrets[directAdminTokenEnvVar]) != ""
}
