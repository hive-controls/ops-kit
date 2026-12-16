package fleetindex_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/fleetindex"
	"github.com/hive-controls/ops-kit/internal/paths"
)

func isolatedResolver(t *testing.T) paths.Resolver {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	cfg := filepath.Join(root, "cfg")
	data := filepath.Join(root, "data")
	for _, d := range []string{home, cfg, data} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return paths.Resolver{
		GOOS:    "darwin",
		HomeDir: func() (string, error) { return home, nil },
		LookupEnv: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_CONFIG_DIR":
				return cfg, true
			case "OPSKIT_DATA_DIR":
				return data, true
			default:
				return "", false
			}
		},
	}
}

func TestLoadAbsentMergeAndFormatting(t *testing.T) {
	res := isolatedResolver(t)

	// 1. Absent files return (nil, "", nil) cleanly.
	idx, src, err := fleetindex.Load(res)
	if err != nil || idx != nil || src != "" {
		t.Fatalf("expected empty absent load, got idx=%+v src=%q err=%v", idx, src, err)
	}

	// 2. Write static operator fleet-index.yaml and live cache fleet-index.json.
	cfgPath, _ := res.FleetIndexConfigPath()
	cachePath, _ := res.FleetIndexCachePath()

	staticYAML := `version: 1
machines:
  - name: workstation
    role: primary dev host
    status: active
    hardware: ARM64 8-core 16GiB
    guard: Never push unreviewed force pushes
  - name: gpu-host
    role: local inference host
    status: unknown
    hardware: x86_64 32-thread 48GiB
    gpus: ["GPU-A 24GiB"]
    access: ssh dev@gpu-host.example.com
  - name: prod-node
    role: always-on cockpit server
    status: unknown
    guard: Production node - deploy via CI runbook only
providers:
  - name: local-inference
    kind: llm
    models: ["model-a", "model-b"]
reach_for_first:
  - need: Fast code search
    use: codebase-memory graph tools before grep
  - need: Image generation
    use: gpu-host create worker
conventions:
  - Zero plaintext secrets in configs
channels:
  - name: ops-room
    kind: cockpit
    address: room://ops-sync
`
	if err := os.WriteFile(cfgPath, []byte(staticYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	liveJSON := `{
  "version": 1,
  "generated_at": "2026-12-02T12:00:00Z",
  "machines": [
    {"name": "gpu-host", "status": "idle", "last_telemetry": "5m ago"},
    {"name": "build-runner", "role": "ephemeral CI worker", "status": "active"}
  ],
  "local_models": [
    {
      "host": "gpu-host",
      "device": "GPU-A",
      "loaded": 1,
      "total": 2,
      "endpoint": "http://gpu-host.example.com:8090",
      "models": [
        {"lane": "chat", "name": "Example-Model-35B", "context": "128K", "loaded": true},
        {"lane": "aux", "name": "Example-Model-9B", "context": "16K", "loaded": false}
      ]
    }
  ]
}`
	if err := os.WriteFile(cachePath, []byte(liveJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	merged, src, err := fleetindex.Load(res)
	if err != nil {
		t.Fatalf("Load merged: %v", err)
	}
	if src != "merged" || merged == nil {
		t.Fatalf("expected merged load, got src=%q idx=%+v", src, merged)
	}
	if len(merged.Machines) != 4 {
		t.Fatalf("expected 4 machines after merge, got %d (%+v)", len(merged.Machines), merged.Machines)
	}

	byName := map[string]cockpitapi.FleetMachine{}
	for _, m := range merged.Machines {
		byName[m.Name] = m
	}
	if byName["gpu-host"].Status != "idle" || byName["gpu-host"].LastTelemetry != "5m ago" || byName["gpu-host"].Access != "ssh dev@gpu-host.example.com" {
		t.Fatalf("gpu-host live+static merge wrong: %+v", byName["gpu-host"])
	}
	if byName["prod-node"].Guard != "Production node - deploy via CI runbook only" {
		t.Fatalf("prod-node static guard lost: %+v", byName["prod-node"])
	}
	if byName["build-runner"].Role != "ephemeral CI worker" {
		t.Fatalf("live-only machine missing: %+v", byName["build-runner"])
	}

	compact := fleetindex.FormatCompact(merged)
	if !strings.Contains(compact, "4 machine(s) | 1/2 local model(s) loaded | 1 provider(s)") {
		t.Fatalf("compact header unexpected:\n%s", compact)
	}
	if !strings.Contains(compact, "GUARD: Production node - deploy via CI runbook only") {
		t.Fatalf("compact output must preserve GUARD verbatim:\n%s", compact)
	}
	if !strings.Contains(compact, "ops_fleet(detail=true)") {
		t.Fatalf("compact output missing hydration hint:\n%s", compact)
	}

	full := fleetindex.FormatFull(merged)
	for _, want := range []string{"Example-Model-35B", "Zero plaintext secrets in configs", "room://ops-sync", "gpu-host.example.com:8090"} {
		if !strings.Contains(full, want) {
			t.Errorf("full output missing %q:\n%s", want, full)
		}
	}
}

func TestLoadFromOverlaysAndConfig(t *testing.T) {
	res := isolatedResolver(t)
	cfgPath, _ := res.FleetIndexConfigPath()
	cfgDir := filepath.Dir(cfgPath)
	profPath, _ := res.ProfilePath()

	ovDir := filepath.Join(filepath.Dir(cfgDir), "my-fleet")
	if err := os.MkdirAll(ovDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ovDir, "fleet-index.yaml"), []byte(`version: 1
machines:
  - name: workstation
    role: laptop
    guard: Ask before destructive reset
  - name: gpu-host
    role: inference node
conventions:
  - Always check diff first
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(profPath, []byte("version: 1\noverlays:\n  - name: my-fleet\n    path: "+ovDir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	idx, src, err := fleetindex.Load(res)
	if err != nil {
		t.Fatalf("Load overlay-only: %v", err)
	}
	if src != "overlay" || idx == nil || len(idx.Machines) != 2 {
		t.Fatalf("unexpected overlay-only load: src=%q idx=%+v", src, idx)
	}

	// Machine-local config overrides guard / adds another machine.
	if err := os.WriteFile(cfgPath, []byte(`version: 1
machines:
  - name: gpu-host
    status: online
    guard: Do not restart service mid-run
`), 0o600); err != nil {
		t.Fatal(err)
	}
	idx2, src2, err := fleetindex.Load(res)
	if err != nil {
		t.Fatalf("Load overlay+config: %v", err)
	}
	if src2 != "overlay+config" || len(idx2.Machines) != 2 {
		t.Fatalf("unexpected overlay+config load: src=%q idx=%+v", src2, idx2)
	}
	if idx2.Machines[1].Guard != "Do not restart service mid-run" || idx2.Machines[1].Role != "inference node" {
		t.Fatalf("expected merged role + static guard, got: %+v", idx2.Machines[1])
	}
	if len(idx2.Conventions) != 1 || idx2.Conventions[0] != "Always check diff first" {
		t.Fatalf("expected overlay conventions preserved: %+v", idx2.Conventions)
	}

	// Zero providers must omit "| 0 provider(s)" / ", 0 provider(s)" from headers.
	compactZero := fleetindex.FormatCompact(idx2)
	if strings.Contains(compactZero, "provider(s)") {
		t.Fatalf("expected FormatCompact to omit 0 provider(s), got:\n%s", compactZero)
	}
	fullZero := fleetindex.FormatFull(idx2)
	if strings.Contains(fullZero, "provider(s)") {
		t.Fatalf("expected FormatFull to omit 0 provider(s), got:\n%s", fullZero)
	}
}
