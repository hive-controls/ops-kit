package cockpit_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
	"github.com/hive-controls/ops-kit/internal/paths"
)

type loadRoundTripFunc func(*http.Request) (*http.Response, error)

func (f loadRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestLoadClientWiresEquipSecretsWithoutDirectTokenEnv(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	cfgDir := filepath.Join(tmp, "cfg")
	dataDir := filepath.Join(tmp, "data")
	for _, d := range []string{home, cfgDir, dataDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OPSKIT_COCKPIT_READ_TOKEN", "")
	t.Setenv("OPSKIT_COCKPIT_INGEST_TOKEN", "")
	t.Setenv("OPSKIT_COCKPIT_TOKEN", "")
	t.Setenv("CLAUDE_OPS_READ_TOKEN", "")
	t.Setenv("CLAUDE_OPS_DROPLET_TOKEN", "")
	t.Setenv("BWS_ACCESS_TOKEN", "")
	t.Setenv("EQUIP_TEST_BEARER", "equip-secret-val")

	profYAML := "version: 1\ncockpit:\n  api_url: \"http://127.0.0.1:18090\"\n  ingest_url: \"http://127.0.0.1:18090\"\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "profile.yaml"), []byte(profYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	equipYAML := "version: 1\nsecrets:\n  OPSKIT_COCKPIT_READ_TOKEN: env.EQUIP_TEST_BEARER\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "equip.yaml"), []byte(equipYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	res := paths.Resolver{
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			if k == "OPSKIT_CONFIG_DIR" {
				return cfgDir, true
			}
			if k == "OPSKIT_DATA_DIR" {
				return dataDir, true
			}
			return os.LookupEnv(k)
		},
	}
	client, cfg, err := cockpit.LoadClient(cockpit.LoadOptions{
		Resolver:  res,
		EnvLookup: os.LookupEnv,
	})
	if err != nil {
		t.Fatalf("LoadClient failed: %v", err)
	}
	if client == nil || !client.Configured() {
		t.Fatalf("expected configured cockpit client, got client=%v", client)
	}
	if cfg.EquipSecrets["OPSKIT_COCKPIT_READ_TOKEN"] != "env.EQUIP_TEST_BEARER" {
		t.Fatalf("expected EquipSecrets wired cleanly, got %+v", cfg.EquipSecrets)
	}
	// The client knows where the daemon caches the handshake, so it can decline a
	// route family the Cockpit does not offer; a handshake without bus does.
	if cfg.DataDir != dataDir {
		t.Fatalf("cfg.DataDir = %q, want the resolved data dir %q", cfg.DataDir, dataDir)
	}
	if err := cockpit.WriteMetaCache(dataDir, cfg.APIURL, &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: "fleet", Capabilities: []string{cockpitapi.CapabilityMemory}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ListBusMessages(context.Background(), cockpitapi.BusListParams{Project: "ops-kit"}); !errors.Is(err, cockpit.ErrNotServed) {
		t.Fatalf("a loaded client must not call the bus of a Cockpit that does not advertise it, got %v", err)
	}
	if err := os.Remove(filepath.Join(dataDir, cockpit.MetaCacheFilename)); err != nil {
		t.Fatal(err)
	}

	var gotAuth string
	cfg.HTTPClient = &http.Client{
		Transport: loadRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			gotAuth = r.Header.Get("Authorization")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"ok":true,"messages":[]}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}
	client = cockpit.NewClient(cfg)
	if _, err := client.ListBusMessages(context.Background(), cockpitapi.BusListParams{Project: "ops-kit"}); err != nil {
		t.Fatalf("ListBusMessages: %v", err)
	}
	if gotAuth != "Bearer equip-secret-val" {
		t.Fatalf("expected Bearer equip-secret-val, got %q", gotAuth)
	}
}
