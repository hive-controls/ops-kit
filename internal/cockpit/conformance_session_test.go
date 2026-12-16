package cockpit_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// foreignOrigin is an Origin no server has as its public origin. The reserved
// .invalid top-level domain never resolves (RFC 2606).
const foreignOrigin = "https://conformance.invalid"

// sessionFamily is the human sign-in route (Decision 7.3; routes.go
// RouteSession, session.go). No client method calls it: the browser does, so
// every request here is raw, built from cockpitapi.SessionRequest.
func (s *suite) sessionFamily(t *testing.T) {
	signIn := func(t *testing.T, secret string, hdr map[string]string) rawResp {
		t.Helper()
		return s.doRaw(t, "", http.MethodPost, cockpitapi.RouteSession, mustJSON(t, cockpitapi.SessionRequest{LoginSecret: secret}), hdr)
	}
	// rateLimited reads a 429 for what the contract says of it and fails the case:
	// a rate-limited sign-in means the cases behind it did not run, which is not a
	// pass (see rateLimitedMessage).
	rateLimited := func(t *testing.T, r rawResp) {
		t.Helper()
		if r.Status != http.StatusTooManyRequests {
			return
		}
		s.checkRateLimited(t, r)
		t.Fatal(rateLimitedMessage(r))
	}
	wrong := "conf-" + s.run + "-not-the-login-secret"

	// The one real sign-in of the run comes first, before any refused attempt: the
	// route is rate limited (Decision 7.3), so the run signs in once and every case
	// that needs a session shares it.
	s.sub(t, "sign-in", func(t *testing.T) {
		s.signedIn(t)
	})

	s.sub(t, "wrong-secret", func(t *testing.T) {
		r := signIn(t, wrong, nil)
		rateLimited(t, r)
		switch {
		case s.login != "" && r.Status != http.StatusUnauthorized:
			t.Errorf("status = %d, want 401", r.Status)
		case s.login == "" && r.Status != http.StatusUnauthorized && r.Status != http.StatusNotImplemented:
			t.Errorf("status = %d, want 401, or 501 from a server with no login secret", r.Status)
		}
		s.errorBody(t, r, wrong)
		if c := (&http.Response{Header: r.Header}).Cookies(); len(c) != 0 {
			t.Errorf("a refused sign-in set a cookie")
		}
	})

	s.sub(t, "empty-secret", func(t *testing.T) {
		// "the zero value serializes as an empty string (which a server answers with
		// 401 like any other wrong secret)": session.go.
		r := signIn(t, "", nil)
		rateLimited(t, r)
		if r.Status != http.StatusUnauthorized && !(s.login == "" && r.Status == http.StatusNotImplemented) {
			t.Errorf("status = %d, want 401", r.Status)
		}
		s.errorBody(t, r)
	})

	s.sub(t, "malformed-body", func(t *testing.T) {
		if s.login == "" {
			s.skip(t, skipNoLoginSecret)
		}
		r := s.doRaw(t, "", http.MethodPost, cockpitapi.RouteSession, []byte(`{"login_secret":`), nil)
		rateLimited(t, r)
		if r.Status != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", r.Status)
		}
		s.errorBody(t, r)
	})

	s.sub(t, "cross-origin-is-403", func(t *testing.T) {
		secret := s.login
		if secret == "" {
			secret = wrong
		}
		r := signIn(t, secret, map[string]string{"Origin": foreignOrigin})
		rateLimited(t, r)
		if s.login != "" && r.Status != http.StatusForbidden {
			t.Errorf("sign-in with a foreign Origin: status %d, want 403", r.Status)
		}
		if c := (&http.Response{Header: r.Header}).Cookies(); len(c) != 0 {
			t.Errorf("a cross-origin sign-in set a cookie")
		}
		if r.Status == http.StatusForbidden {
			s.errorBody(t, r)
		}

	})

	s.sub(t, "cross-origin-sign-out-is-403", func(t *testing.T) {
		// DELETE answers 403 under the same rule (routes.go RouteSession), whether or
		// not a session cookie came with it, and needs no secret.
		d := s.doRaw(t, "", http.MethodDelete, cockpitapi.RouteSession, nil, map[string]string{"Origin": foreignOrigin})
		if d.Status != http.StatusForbidden {
			t.Errorf("sign-out with a foreign Origin and no session: status %d, want 403", d.Status)
		}
		if d.Status >= 400 {
			s.errorBody(t, d)
		}
	})

	s.sub(t, "sign-out-without-a-session", func(t *testing.T) {
		d := s.doRaw(t, "", http.MethodDelete, cockpitapi.RouteSession, nil, nil)
		if d.Status != http.StatusNoContent {
			t.Errorf("status = %d, want 204 (no body)", d.Status)
		}
		if len(d.Body) != 0 {
			t.Errorf("a 204 carried a body: %q", clip(d.Body))
		}
	})

	s.sub(t, "signed-in-meta-full-form", func(t *testing.T) {
		cookieOnly, cookie := s.signedIn(t)
		// A client learns whether it is signed in from the full form of Meta.
		meta := s.doRaw(t, "", http.MethodGet, cockpitapi.RouteMeta, nil, cookieOnly)
		var m cockpitapi.Meta
		if err := json.Unmarshal(meta.Body, &m); err != nil || meta.Status != http.StatusOK {
			t.Fatalf("meta with the session: %d %v", meta.Status, err)
		}
		checkFullForm(t, m)

		// A human session satisfies the read tier on a GET route (Decision 7.1).
		if s.has(cockpitapi.CapabilityFleetNodes) {
			g := s.doRaw(t, "", http.MethodGet, cockpitapi.RouteFleetNodes, nil, cookieOnly)
			if g.Status != http.StatusOK {
				t.Errorf("GET %s with a session: status %d, want 200", cockpitapi.RouteFleetNodes, g.Status)
			}
		}
		// It does not satisfy a machine-tier write: a session is not a machine.
		if s.has(cockpitapi.CapabilityBus) {
			env := cockpitapi.BusEnvelope{ID: s.uniq("session-write"), ToProject: s.uniq("proj"), Subject: "s"}
			w := s.doRaw(t, "", http.MethodPost, cockpitapi.RouteBusMessages, mustJSON(t, []cockpitapi.BusEnvelope{env}), cookie)
			if w.Status != http.StatusUnauthorized && w.Status != http.StatusForbidden {
				t.Errorf("a bus send with only a session cookie: status %d, want 401 or 403", w.Status)
			}
			s.errorBody(t, w)
		}

		// A foreign origin cannot sign the session out.
		foreign := s.doRaw(t, "", http.MethodDelete, cockpitapi.RouteSession, nil, map[string]string{"Cookie": cookie["Cookie"], "Origin": foreignOrigin})
		if foreign.Status != http.StatusForbidden {
			t.Errorf("sign-out with a foreign Origin and a session: status %d, want 403", foreign.Status)
		}
		still := s.doRaw(t, "", http.MethodGet, cockpitapi.RouteMeta, nil, cookieOnly)
		var stillMeta cockpitapi.Meta
		mustUnmarshal(t, still.Body, &stillMeta)
		if stillMeta.ServerVersion == "" {
			t.Errorf("a cross-origin sign-out ended the session")
		}

		// A cookie-authenticated state-changing request must carry the public origin
		// (Decision 7.3): without an Origin it is refused too, and the session stays.
		noOrigin := s.doRaw(t, "", http.MethodDelete, cockpitapi.RouteSession, nil, cookieOnly)
		if noOrigin.Status != http.StatusForbidden {
			t.Errorf("sign-out with a session and no Origin: status %d, want 403", noOrigin.Status)
		}
		still = s.doRaw(t, "", http.MethodGet, cockpitapi.RouteMeta, nil, cookieOnly)
		stillMeta = cockpitapi.Meta{}
		mustUnmarshal(t, still.Body, &stillMeta)
		if stillMeta.ServerVersion == "" {
			t.Errorf("a sign-out with no Origin ended the session")
		}
	})

	s.sub(t, "rate-limit", func(t *testing.T) {
		s.skip(t, skipSignInRateLimit)
	})
}

func joinCookies(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += "; "
		}
		out += p
	}
	return out
}

// sessionState is the run's one sign-in.
type sessionState struct {
	status  int
	limited string // the failure to report when the sign-in was rate limited
	cookie  string // the Cookie header value; empty when no session was opened
}

// signedIn opens the run's session on first use and returns the headers a
// browser would send with it: the cookie alone (a GET), and the cookie with the
// server's own origin (a state-changing request). The first caller makes the
// assertions about the sign-in itself. A run with no login secret skips; a rate
// limited sign-in skips (the contract fixes no threshold).
func (s *suite) signedIn(t *testing.T) (cookieOnly, withOrigin map[string]string) {
	t.Helper()
	if s.login == "" {
		s.skip(t, skipNoLoginSecret)
	}
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if !s.sessDone {
		s.sessDone = true
		// A browser sends its own origin on every POST; it is the server's public
		// origin (ADR-0007 Decision 7.3).
		r := s.doRaw(t, "", http.MethodPost, cockpitapi.RouteSession,
			mustJSON(t, cockpitapi.SessionRequest{LoginSecret: s.login}), map[string]string{"Origin": s.origin})
		s.sess.status = r.Status
		switch {
		case r.Status == http.StatusTooManyRequests:
			s.sess.limited = rateLimitedMessage(r)
			s.checkRateLimited(t, r)
		case r.Status != http.StatusNoContent:
			t.Errorf("sign-in: status %d, want 204: %s", r.Status, clip(r.Body))
		default:
			if len(r.Body) != 0 {
				t.Errorf("a 204 carried a body")
			}
			var parts []string
			for _, c := range (&http.Response{Header: r.Header}).Cookies() {
				parts = append(parts, c.Name+"="+c.Value)
			}
			if len(parts) == 0 {
				t.Errorf("sign-in answered 204 with no session cookie")
			}
			s.sess.cookie = joinCookies(parts)
		}
	}
	if s.sess.limited != "" {
		t.Fatal(s.sess.limited)
	}
	if s.sess.cookie == "" {
		t.Fatalf("no session: the sign-in answered %d", s.sess.status)
	}
	return map[string]string{"Cookie": s.sess.cookie}, map[string]string{"Cookie": s.sess.cookie, "Origin": s.origin}
}

// sessionEndFamily runs last (nothing after it needs the session): sign-out
// revokes it, so the same cookie no longer opens the full form of meta.
func (s *suite) sessionEndFamily(t *testing.T) {
	s.sub(t, "sign-out-revokes-the-session", func(t *testing.T) {
		cookieOnly, withOrigin := s.signedIn(t)
		d := s.doRaw(t, "", http.MethodDelete, cockpitapi.RouteSession, nil, withOrigin)
		if d.Status != http.StatusNoContent {
			t.Errorf("sign-out: status %d, want 204", d.Status)
		}
		after := s.doRaw(t, "", http.MethodGet, cockpitapi.RouteMeta, nil, cookieOnly)
		var short cockpitapi.Meta
		if err := json.Unmarshal(after.Body, &short); err != nil {
			t.Fatal(err)
		}
		if short.ServerVersion != "" {
			t.Errorf("a revoked session still reads the full form of meta")
		}
	})
}

// checkRateLimited holds a 429 to the contract: Retry-After in seconds and an
// error body.
func (s *suite) checkRateLimited(t *testing.T, r rawResp) {
	t.Helper()
	ra := r.Header.Get("Retry-After")
	if n, err := strconv.Atoi(ra); err != nil || n <= 0 {
		t.Errorf("429 without a Retry-After in seconds: %q", ra)
	}
	s.errorBody(t, r)
}

// rateLimitedMessage is the failure of a rate-limited sign-in. It is a failure,
// not a skip: the cases that need the session, and the two 1.4 sentences only
// they check, would otherwise not run and the run would still be green.
func rateLimitedMessage(r rawResp) string {
	return "sign-in is rate limited (Retry-After " + r.Header.Get("Retry-After") +
		"s): this server has had a sign-in in the last minute. Use a fresh server or wait a minute, then rerun; the cases that need a session did not run"
}
