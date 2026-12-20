package cockpit_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
)

func TestCredentialHintsAreDistinctAndActionable(t *testing.T) {
	h401 := cockpit.CredentialHint(cockpit.Config{MachineID: "ws-example-01"}, 401, "")
	h403 := cockpit.CredentialHint(cockpit.Config{MachineID: "ws-example-01"}, 403, "ws-example-02")
	h403plain := cockpit.CredentialHint(cockpit.Config{MachineID: "ws-example-01"}, 403, "")
	h0 := cockpit.CredentialHint(cockpit.Config{MachineID: "ws-example-01"}, 0, "")
	for name, h := range map[string]string{"401": h401, "403": h403, "403 unnamed": h403plain, "no token": h0} {
		// The documented way: equip.yaml, then a daemon restart. Not the profile key alone.
		if !strings.Contains(h, "opskit equip secret OPSKIT_COCKPIT_INGEST_TOKEN <ref>") || !strings.Contains(h, "opskit daemon restart") {
			t.Errorf("%s hint does not name the equip.yaml setting and the restart: %q", name, h)
		}
		if strings.Index(h, "cockpit.ingest_token_ref") >= 0 && strings.Index(h, "cockpit.ingest_token_ref") < strings.Index(h, "OPSKIT_COCKPIT_INGEST_TOKEN") {
			t.Errorf("%s hint leads with the profile key instead of the equip.yaml setting: %q", name, h)
		}
	}
	if !strings.Contains(h401, "does not know this machine's token") || !strings.Contains(h401, "revoked") {
		t.Errorf("401 = %q", h401)
	}
	if !strings.Contains(h403, `"ws-example-01"`) || !strings.Contains(h403, `"ws-example-02"`) || !strings.Contains(h403, "another machine") {
		t.Errorf("403 must say both machine ids: %q", h403)
	}
	hints := map[string]bool{h401: true, h403: true, h403plain: true, h0: true}
	if len(hints) != 4 {
		t.Errorf("hints for 401, 403 (named), 403 and no token must all differ: %v", hints)
	}
	// An id the kit would not accept is not echoed.
	if h := cockpit.CredentialHint(cockpit.Config{MachineID: "bad id\x1b[31m"}, 403, "ws-example-02"); strings.Contains(h, "\x1b") {
		t.Errorf("configured id echoed raw: %q", h)
	}
}

func TestRefusalOfReadsStatusAndTheBoundMachineFromTheServersMessage(t *testing.T) {
	api := func(status int, msg string) error {
		return &cockpit.APIError{StatusCode: status, Method: "POST", Path: "/v1/bus/messages", ErrMsg: msg}
	}
	if r := cockpit.RefusalOf(api(403, `machine_id "ws-example-01" does not match the token's machine "ws-example-02"`)); r.Status != 403 || r.BoundMachine != "ws-example-02" {
		t.Errorf("403 mismatch = %+v", r)
	}
	if r := cockpit.RefusalOf(api(401, "invalid token")); r.Status != 401 || r.BoundMachine != "" {
		t.Errorf("401 = %+v", r)
	}
	// A bound id that is not a valid machine id is dropped, never recorded.
	if r := cockpit.RefusalOf(api(403, `the token's machine "bad id\u001b"`)); r.BoundMachine != "" {
		t.Errorf("invalid bound id kept: %+v", r)
	}
	if r := cockpit.RefusalOf(api(500, "boom")); r != (cockpit.CredentialRefusal{}) {
		t.Errorf("500 = %+v", r)
	}
	if r := cockpit.RefusalOf(errors.New("dial tcp: refused")); r != (cockpit.CredentialRefusal{}) {
		t.Errorf("transport error = %+v", r)
	}
}

func TestNoTokenStopsARowQueueAsACredentialStopNotAnUnreachableOne(t *testing.T) {
	err := &cockpit.APIError{StatusCode: http.StatusForbidden}
	if got := cockpit.StopClass(err); got != cockpit.StopCredential {
		t.Fatalf("403 stop = %q", got)
	}
	if got := cockpit.StopClass(cockpit.ErrNoToken); got != cockpit.StopCredential {
		t.Fatalf("no token resolves must stop as %q, not as an unreachable Cockpit; got %q", cockpit.StopCredential, got)
	}
	_ = context.Background()
}

func TestCredentialRefusalSurvivesTheStateFilesWithoutServerText(t *testing.T) {
	dir := t.TempDir()
	url := "http://127.0.0.1:19999"
	ref := cockpit.CredentialRefusal{Status: 403, BoundMachine: "ws-example-02"}

	if err := cockpit.WriteDeliveryState(dir, cockpit.DeliveryState{ServerURL: url,
		Outbox: cockpit.QueueState{StopClass: cockpit.StopCredential, Refusal: ref}}); err != nil {
		t.Fatal(err)
	}
	st, ok := cockpit.ReadDeliveryState(dir, url)
	if !ok || st.Outbox.Refusal != ref {
		t.Fatalf("delivery state refusal = %+v ok=%t", st.Outbox.Refusal, ok)
	}
	// A refusal is kept only for a credential stop.
	if err := cockpit.WriteDeliveryState(dir, cockpit.DeliveryState{ServerURL: url,
		Outbox: cockpit.QueueState{StopClass: cockpit.StopUnreachable, Refusal: ref}}); err != nil {
		t.Fatal(err)
	}
	if st, _ = cockpit.ReadDeliveryState(dir, url); st.Outbox.Refusal != (cockpit.CredentialRefusal{}) {
		t.Fatalf("refusal kept for a non-credential stop: %+v", st.Outbox.Refusal)
	}

	at := time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC)
	if err := cockpit.WritePushAttempt(dir, url, cockpit.PushRefusedAuth, at, ref); err != nil {
		t.Fatal(err)
	}
	if ps, ok := cockpit.ReadPushState(dir, url); !ok || ps.Refusal != ref {
		t.Fatalf("push state refusal = %+v ok=%t", ps.Refusal, ok)
	}
	// ...and only for a refused-auth attempt.
	if err := cockpit.WritePushAttempt(dir, url, cockpit.PushUnreachable, at, ref); err != nil {
		t.Fatal(err)
	}
	if ps, _ := cockpit.ReadPushState(dir, url); ps.Refusal != (cockpit.CredentialRefusal{}) {
		t.Fatalf("refusal kept for a non-auth outcome: %+v", ps.Refusal)
	}

	if err := cockpit.WriteStreamState(dir, cockpit.StreamState{ServerURL: url, Outcome: cockpit.StreamRefusedAuth, Refusal: cockpit.CredentialRefusal{Status: 401}}); err != nil {
		t.Fatal(err)
	}
	ss, err := cockpit.ReadStreamState(dir, url)
	if err != nil || ss.Refusal.Status != 401 {
		t.Fatalf("stream refusal = %+v, %v", ss.Refusal, err)
	}
}

// TestCredentialHintNamesThePlaceInForce: the hint tells the operator to change
// the reference where it is in force (cockpit.TokenRefPlace), not a place a
// stronger one hides.
func TestCredentialHintNamesThePlaceInForce(t *testing.T) {
	noEnv := func(string) (string, bool) { return "", false }
	withEnv := func(k string) (string, bool) {
		if k == "OPSKIT_COCKPIT_INGEST_TOKEN_REF" {
			return "env.SOME_TOKEN", true
		}
		return "", false
	}
	equip := map[string]string{cockpit.MachineTokenSetting: "env.EQUIP_TOKEN"}
	cases := []struct {
		name      string
		cfg       cockpit.Config
		want, not string
	}{
		{name: "environment", cfg: cockpit.Config{IngestTokenRef: "env.SOME_TOKEN", EquipSecrets: equip, EnvLookup: withEnv},
			want: "environment variable OPSKIT_COCKPIT_INGEST_TOKEN_REF", not: "opskit equip secret"},
		{name: "profile", cfg: cockpit.Config{IngestTokenRef: "env.SOME_TOKEN", EquipSecrets: equip, EnvLookup: noEnv},
			want: "opskit cockpit connect --machine-token-ref", not: "opskit equip secret"},
		{name: "equip", cfg: cockpit.Config{EquipSecrets: equip, EnvLookup: noEnv},
			want: "opskit equip secret OPSKIT_COCKPIT_INGEST_TOKEN", not: "environment variable"},
		{name: "none", cfg: cockpit.Config{EnvLookup: noEnv},
			want: "opskit equip secret OPSKIT_COCKPIT_INGEST_TOKEN", not: "environment variable"},
	}
	for _, tc := range cases {
		tc.cfg.MachineID = "ws-example-01"
		for _, status := range []int{0, 401, 403} {
			got := cockpit.CredentialHint(tc.cfg, status, "")
			if !strings.Contains(got, tc.want) || strings.Contains(got, tc.not) {
				t.Errorf("%s, status %d: hint lacks %q or has %q:\n%s", tc.name, status, tc.want, tc.not, got)
			}
		}
	}
}
