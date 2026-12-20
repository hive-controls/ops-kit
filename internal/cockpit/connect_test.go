package cockpit_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// TestCheckMachineTokenSendsAContractInvalidDocument: both probes carry a
// document the contract says a server refuses with 400 (version 1, one repo
// whose slug breaks the inventory name rule), first for this machine's id and
// then for another id; the answers map to the outcomes.
func TestCheckMachineTokenSendsAContractInvalidDocument(t *testing.T) {
	cases := []struct {
		name       string
		own, other int
		want       string
		stored     []string
	}{
		{name: "bound", own: 400, other: 403, want: cockpit.TokenAccepted},
		{name: "bound, lenient server", own: 204, other: 403, want: cockpit.TokenAcceptedStored, stored: []string{"ws-example-01"}},
		{name: "not bound", own: 400, other: 400, want: cockpit.TokenUnbound},
		{name: "not bound, lenient server", own: 204, other: 204, want: cockpit.TokenUnbound, stored: []string{"ws-example-01", "ws-example-01.probe"}},
		{name: "refused", own: 403, want: cockpit.TokenRefused},
		{name: "no route", own: 404, want: cockpit.TokenNotChecked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []cockpitapi.NodePushRequest
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req cockpitapi.NodePushRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				got = append(got, req)
				status := tc.own
				if len(got) == 2 {
					status = tc.other
				}
				w.WriteHeader(status)
				if status >= 400 {
					_, _ = w.Write([]byte(`{"error":"no"}`))
				}
			}))
			defer srv.Close()
			c := metaClient(t, srv.URL, map[string]string{"OPSKIT_COCKPIT_INGEST_TOKEN": "machine-tok-1"}, nil)
			check, err := c.CheckMachineToken(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if check.Outcome != tc.want || !reflect.DeepEqual(check.Stored, tc.stored) {
				t.Fatalf("outcome %q stored %q, want %q stored %q", check.Outcome, check.Stored, tc.want, tc.stored)
			}
			wantIDs := []string{"ws-example-01", "ws-example-01.probe"}
			if tc.other == 0 {
				wantIDs = wantIDs[:1]
			}
			if len(got) != len(wantIDs) {
				t.Fatalf("%d probes, want %d", len(got), len(wantIDs))
			}
			for i, req := range got {
				inv := req.Inventory
				if inv.Version != 1 || inv.MachineID != wantIDs[i] || len(inv.Repos) != 1 || inv.Repos[0].Slug != cockpit.ProbeRepoSlug ||
					len(inv.Overlays) != 0 || req.Doctor != nil || req.Label != "" {
					t.Errorf("probe %d = %+v, want version 1, machine %s, one repo %s and nothing else", i, req, wantIDs[i], cockpit.ProbeRepoSlug)
				}
			}
		})
	}
}
