package cockpit_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// A redirect to another port of the same host keeps the Authorization header in
// Go's default client. No Cockpit client may follow one with credentials.
func TestCockpitClientsNeverFollowRedirectsWithCredentials(t *testing.T) {
	var hitsOnTarget atomic.Int32
	var sawAuth atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsOnTarget.Add(1)
		sawAuth.Store(r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"messages":[]}`))
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path+"?leak=SECRETQUERY", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	env := func(k string) (string, bool) {
		switch k {
		case "OPSKIT_COCKPIT_READ_TOKEN", "OPSKIT_COCKPIT_INGEST_TOKEN":
			return "tok-redirect-test", true
		}
		return "", false
	}
	// The default client, and a caller-supplied one that would follow redirects.
	for name, hc := range map[string]*http.Client{"default": nil, "supplied": {Timeout: 5 * time.Second}} {
		t.Run(name, func(t *testing.T) {
			hitsOnTarget.Store(0)
			c := cockpit.NewClient(cockpit.Config{APIURL: redirector.URL, IngestURL: redirector.URL, MachineID: "test-machine", HTTPClient: hc, EnvLookup: env, TestMode: true})

			_, err := c.ListBusMessages(context.Background(), cockpitapi.BusListParams{})
			assertRedirectRefused(t, "read", err)
			err = c.SendBusMessages(context.Background(), []cockpitapi.BusEnvelope{{ID: "m1", ToProject: "p", Subject: "s"}})
			assertRedirectRefused(t, "write", err)

			if n := hitsOnTarget.Load(); n != 0 {
				t.Fatalf("%d request(s) reached the redirect target (Authorization %q)", n, sawAuth.Load())
			}
			// The shared stream client is derived from this one.
			if got := c.HTTPClient().CheckRedirect; got == nil || got(nil, nil) != http.ErrUseLastResponse {
				t.Fatal("HTTPClient() does not refuse redirects")
			}
		})
	}
	if cockpit.NewClient(cockpit.Config{}).HTTPClient().CheckRedirect == nil {
		t.Fatal("an unconfigured client's HTTPClient() follows redirects")
	}
}

func assertRedirectRefused(t *testing.T, what string, err error) {
	t.Helper()
	var apiErr *cockpit.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("%s: err = %v, want *APIError(307)", what, err)
	}
	if strings.Contains(err.Error(), "SECRETQUERY") || strings.Contains(err.Error(), "leak=") || strings.Contains(apiErr.Hint, "SECRETQUERY") {
		t.Fatalf("%s: error names the redirect target's query: %v", what, err)
	}
	if !strings.Contains(err.Error(), "(307)") || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("%s: error does not name the status and the redirect: %v", what, err)
	}
	if cockpit.IsClientError(err) {
		t.Fatalf("%s: a redirect must not look like a permanent client refusal: %v", what, err)
	}
}
