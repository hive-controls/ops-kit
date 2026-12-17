package mcp_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/mcp"
	"github.com/hive-controls/ops-kit/internal/rooms"
)

// The invite verbs and fields of contract 1.7 are in the room tools' schemas
// only when the cached handshake advertises rooms.invites; there the seat's
// confirm is gone (only the owner approves). Without it the schemas are those
// of 1.6, byte for byte (the rooms parity golden pins them).
func TestRoomToolSchemasFollowRoomsInvites(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	sizes := map[bool]int{}
	for _, invites := range []bool{false, true} {
		root := t.TempDir()
		res := isolatedPaths(t, root)
		dataDir, err := res.DataDir()
		if err != nil {
			t.Fatal(err)
		}
		caps := []string{cockpitapi.CapabilityRooms, cockpitapi.CapabilityRoomsOwner}
		if invites {
			caps = append(caps, cockpitapi.CapabilityRoomsInvites)
		}
		meta := &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: cockpitapi.MetaModeFleet, Capabilities: caps}
		if err := cockpit.WriteMetaCache(dataDir, srv.URL, meta, time.Now()); err != nil {
			t.Fatal(err)
		}
		client := cockpit.NewClient(cockpit.Config{APIURL: srv.URL, IngestURL: srv.URL, EnvLookup: func(string) (string, bool) { return "", false }})
		s := mcp.NewConfiguredServer(&mcp.ServerDeps{Version: "test", RepoRoot: root, Resolver: res, Cockpit: client, EnvLookup: func(string) (string, bool) { return "", false }})
		raw, _, err := s.ToolsListJSON()
		sizes[invites] = len(raw)
		if err != nil {
			t.Fatal(err)
		}
		// Whoever starts a new session, it joins only with an invite's line; a
		// sub-agent is no member (the joint test's sub-agent took a seat).
		for _, want := range []string{"joins only with an invite's start line, whoever starts it", "A sub-agent shares your seat; it is not a member", rooms.ProviderModelRule} {
			if strings.Contains(string(raw), want) != invites {
				t.Errorf("invites=%v: tools/list has %q = %v", invites, want, !invites)
			}
		}
		var list struct {
			Tools []struct {
				Name        string `json:"name"`
				InputSchema struct {
					Properties map[string]struct {
						Enum []string `json:"enum"`
					} `json:"properties"`
				} `json:"inputSchema"`
			} `json:"tools"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			t.Fatal(err)
		}
		for _, tool := range list.Tools {
			p := tool.InputSchema.Properties
			switch tool.Name {
			case "room_post":
				if _, has := p["forward"]; has != invites {
					t.Errorf("invites=%v: room_post has forward = %v", invites, has)
				}
			case "room_manage":
				actions := p["action"].Enum
				if slices.Contains(actions, "accept") != invites || slices.Contains(actions, "invites") != invites || slices.Contains(actions, "confirm") == invites {
					t.Errorf("invites=%v: room_manage actions %v", invites, actions)
				}
				if slices.Contains(p["kind"].Enum, "invite") != invites {
					t.Errorf("invites=%v: room_manage kinds %v", invites, p["kind"].Enum)
				}
				for _, f := range []string{"code", "invites"} {
					if _, has := p[f]; has != invites {
						t.Errorf("invites=%v: room_manage has %s = %v", invites, f, has)
					}
				}
			}
		}
	}
	// The tool list is in every session's context: the 1.7 parts stay small.
	if grow := sizes[true] - sizes[false]; grow > 800 {
		t.Errorf("rooms.invites adds %d bytes to tools/list, want at most 800", grow)
	}
}
