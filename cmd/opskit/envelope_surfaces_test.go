package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/proctree"
	"github.com/hive-controls/ops-kit/internal/repos"
	"github.com/hive-controls/ops-kit/internal/store"
	"github.com/hive-controls/ops-kit/internal/upgrade"
)

// surfaceFx is the one hermetic machine every --json surface case runs in:
// isolated HOME / config / data dirs, a registered repo, an adoptable repo and a
// docs tree. Cases run in order and may build on earlier ones (for example fleet
// join before fleet update).
type surfaceFx struct {
	t         *testing.T
	tmp       string
	home      string
	repo      string
	adoptRepo string
	cfgDir    string
	dataDir   string
}

func newSurfaceFx(t *testing.T) *surfaceFx {
	t.Helper()
	tmp := t.TempDir()
	if real, err := filepath.EvalSymlinks(tmp); err == nil {
		tmp = real
	}
	home, cfgDir, dataDir := isolateEnv(t, tmp)
	t.Chdir(tmp)
	fx := &surfaceFx{t: t, tmp: tmp, home: home, cfgDir: cfgDir, dataDir: dataDir}

	write := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(cfgDir, "profile.yaml"), "version: 1\nharnesses:\n  claude:\n    enabled: true\n")
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}

	fx.repo = filepath.Join(tmp, "repo-alpha")
	_ = gitInfoDir(t, fx.repo)
	write(filepath.Join(fx.repo, ".git", "info", "exclude"), "")
	write(filepath.Join(fx.repo, ".opskit.yaml"), "version: 1\nprofile: standard\nprojection: local\n")
	write(filepath.Join(fx.repo, "docs", "hub.md"), "---\nname: hub\ntitle: Hub\npurpose: Central synthesis\nstatus: canonical\ncanonical: true\n---\n\n# Hub\n\nLinks to [[spoke]].\n")
	write(filepath.Join(fx.repo, "docs", "spoke.md"), "---\nname: spoke\ntitle: Spoke\npurpose: Supporting note\nstatus: active\n---\n\n# Spoke\n\nBack to [Hub](hub.md).\n")
	if _, err := repos.Upsert(context.Background(), dataDir, repos.Entry{Root: fx.repo, Slug: "repo-alpha"}); err != nil {
		t.Fatal(err)
	}

	fx.adoptRepo = filepath.Join(tmp, "repo-adopt")
	write(filepath.Join(fx.adoptRepo, ".claude", "settings.json"), `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"bash scripts/missing.sh"}]}]}}`)
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.email", "dev@example.com"},
		{"config", "user.name", "Test Dev"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", fx.adoptRepo}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	return fx
}

// cli runs the real dispatcher.
func (fx *surfaceFx) cli(args ...string) (int, string) {
	var out, errBuf bytes.Buffer
	code := runWithStdin(args, strings.NewReader(""), &out, &errBuf)
	return code, out.String()
}

type surfaceCase struct {
	name   string
	fn     string // jsonSurfaces Func this case exercises
	kind   string // envelope kind expected on this run
	code   int    // expected exit code
	golden bool   // pin data against testdata/envelope-golden/<name>.json
	// errCode is the error.code expected when code != 0; failData says whether
	// that failure carries a partial payload in data (otherwise data is null).
	errCode  string
	failData bool
	run      func(fx *surfaceFx) (int, string)
}

func cliCase(name, fn, kind string, code int, golden bool, args func(fx *surfaceFx) []string) surfaceCase {
	return surfaceCase{name: name, fn: fn, kind: kind, code: code, golden: golden, run: func(fx *surfaceFx) (int, string) {
		return fx.cli(args(fx)...)
	}}
}

func humanAncestryFn() ([]proctree.Ancestor, error) {
	return []proctree.Ancestor{{PID: 100, Name: "zsh"}}, nil
}

func surfaceCases() []surfaceCase {
	repoArgs := func(prefix ...string) func(fx *surfaceFx) []string {
		return func(fx *surfaceFx) []string {
			return append(append([]string{}, prefix...), "--repo", fx.repo, "--json")
		}
	}
	plain := func(a ...string) func(fx *surfaceFx) []string {
		return func(*surfaceFx) []string { return a }
	}
	return []surfaceCase{
		cliCase("pack-list", "runPackList", kindPackList, 0, true, repoArgs("pack", "list")),
		cliCase("pack-show", "runPackShow", kindPackShow, 0, true, repoArgs("pack", "show", "go")),
		cliCase("profile-show", "runProfile", kindProfileShow, 0, true, plain("profile", "show", "--json")),
		cliCase("docs-lint", "runDocsLint", kindDocsLint, 0, true, repoArgs("docs", "lint")),
		gitGateScanCommitsCase(),
		cliCase("gitgate-scan-text", "runGitGateScanText", kindGateText, 0, false, func(fx *surfaceFx) []string {
			return []string{"git-gate", "scan-text", "--repo", fx.repo, "--json"}
		}),
		cliCase("docs-scaffold", "runDocsScaffold", kindDocsScaffold, 0, true, func(fx *surfaceFx) []string {
			return []string{"docs", "scaffold", "--repo", fx.repo, "--dry-run", "--json"}
		}),
		cliCase("docs-catchup", "runDocsCatchup", kindDocsCatchup, 0, true, repoArgs("docs", "catchup")),
		cliCase("docs-graph", "runDocsGraph", kindDocsGraph, 0, true, repoArgs("docs", "graph")),
		cliCase("docs-score", "runDocsScore", kindDocsScore, 0, true, repoArgs("docs", "score")),
		cliCase("docs-llms", "runDocsLLMs", kindDocsLLMs, 0, true, repoArgs("docs", "llms")),
		cliCase("context-bundle", "runContext", kindContextBundle, 0, false, repoArgs("context")),
		cliCase("doctor-report", "runDoctor", kindDoctorReport, 0, false, repoArgs("doctor")),
		cliCase("local-add", "runLocalAdd", kindLocalAdd, 0, true, func(fx *surfaceFx) []string {
			return []string{"local", "add", "rule", "team-style", "--repo", fx.repo, "--no-sync", "--json"}
		}),
		cliCase("sync-plan", "runSync", kindSyncPlan, 0, true, func(fx *surfaceFx) []string {
			return []string{"sync", "--dry-run", "--repo", fx.repo, "--json"}
		}),
		withFailure(cliCase("sync-check-drift", "runSync", kindSyncPlan, 1, true, func(fx *surfaceFx) []string {
			return []string{"sync", "--check", "--repo", fx.repo, "--json"}
		}), "sync_drift", true),
		cliCase("sync-apply", "runSync", kindSyncApply, 0, true, func(fx *surfaceFx) []string {
			return []string{"sync", "--repo", fx.repo, "--json"}
		}),
		cliCase("sync-all", "runSync", kindSyncAll, 0, true, plain("sync", "--all", "--dry-run", "--json")),
		cliCase("adopt-plan", "runAdopt", kindAdoptPlan, 0, true, func(fx *surfaceFx) []string {
			return []string{"adopt", "--repo", fx.adoptRepo, "--scope", "repo", "--json"}
		}),
		cliCase("adopt-apply-dry-run", "runAdopt", kindAdoptApply, 0, true, func(fx *surfaceFx) []string {
			return []string{"adopt", "--repo", fx.adoptRepo, "--scope", "repo", "--apply", "--dry-run", "--json"}
		}),
		cliCase("adopt-apply", "runAdopt", kindAdoptApply, 0, false, func(fx *surfaceFx) []string {
			return []string{"adopt", "--repo", fx.adoptRepo, "--scope", "repo", "--apply", "--yes-recommended", "--json"}
		}),
		cliCase("adopt-quarantine", "runAdopt", kindAdoptQuarantine, 0, false, plain("adopt", "--list-quarantine", "--json")),
		{name: "adopt-restore", fn: "runAdopt", kind: kindAdoptRestore, code: 0, run: func(fx *surfaceFx) (int, string) {
			code, out := fx.cli("adopt", "--list-quarantine", "--json")
			if code != 0 {
				fx.t.Fatalf("list quarantine: %d %s", code, out)
			}
			id := quarantineIDFromListing(fx.t, out)
			return fx.cli("adopt", "--restore", id, "--dry-run", "--json")
		}},
		cliCase("bus-send", "runBusSend", kindBusSend, 0, false, func(fx *surfaceFx) []string {
			return []string{"bus", "send", "--to", "target-app", "--from-project", "ops-kit", "--subject", "Surface check", "--body", "hello", "--json"}
		}),
		cliCase("bus-inbox", "runBusInbox", kindBusInbox, 0, false, plain("bus", "inbox", "--project", "ops-kit", "--json")),
		{name: "bus-get", fn: "runBusGet", kind: kindBusGet, golden: true, run: func(fx *surfaceFx) (int, string) {
			seedSurfaceMessage(fx)
			return fx.cli("bus", "get", "surface-msg-0001", "--json")
		}},
		withFailure(cliCase("bus-get-not-found", "runBusGet", kindBusGet, 1, false, plain("bus", "get", "no-such-message", "--json")), "not_found", false),
		{name: "memory-search", fn: "runMemorySearch", kind: kindMemorySearch, golden: true, run: func(fx *surfaceFx) (int, string) {
			seedSurfaceMemory(fx)
			return fx.cli("memory", "search", "surface", "guardrail", "--json")
		}},
		{name: "memory-show", fn: "runMemoryShow", kind: kindMemoryShow, golden: true, run: func(fx *surfaceFx) (int, string) {
			seedSurfaceMemory(fx)
			return fx.cli("memory", "show", "surface-mem-0001", "--json")
		}},
		withFailure(cliCase("memory-show-not-found", "runMemoryShow", kindMemoryShow, 1, false, plain("memory", "show", "no-such-entry", "--json")), "not_found", false),
		withFailure(cliCase("memory-show-fleet-unconfigured", "runMemoryShow", kindMemoryShow, 1, false, plain("memory", "show", "surface-mem-0001", "--fleet", "--json")), "cockpit_unconfigured", false),
		withFailure(cliCase("fleet-nodes-unconfigured", "runFleetNodes", kindFleetNodes, 1, false, plain("fleet", "nodes", "--json")), "cockpit_unconfigured", false),
		{name: "fleet-nodes", fn: "runFleetNodes", kind: kindFleetNodes, golden: true, run: func(fx *surfaceFx) (int, string) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(cockpitapi.NodeListResponse{Nodes: []cockpitapi.Node{surfaceNode()}})
			}))
			defer srv.Close()
			var out, errBuf bytes.Buffer
			code := runFleetNodes(paths.Default(), []string{"--json"}, &out, &errBuf, surfaceCockpitEnv(srv.URL), nil)
			return code, out.String()
		}},
		withFailure(cliCase("room-list-unconfigured", "runRoomList", kindRoomList, 1, false, plain("room", "list", "--json")), "cockpit_unconfigured", false),
		withFailure(cliCase("room-read-unconfigured", "runRoomRead", kindRoomRead, 1, false, plain("room", "read", "surface-room", "--json")), "cockpit_unconfigured", false),
		withFailure(cliCase("room-requests-unconfigured", "runRoomRequests", kindRoomRequests, 1, false, plain("room", "requests", "--json")), "cockpit_unconfigured", false),
		roomSurfaceCase("room-list", "runRoomList", kindRoomList, "list"),
		roomSurfaceCase("room-read", "runRoomRead", kindRoomRead, "read", "surface-room"),
		roomSurfaceCase("room-requests", "runRoomRequests", kindRoomRequests, "requests"),
		roomOwnerSurfaceCase(),
		cliCase("outbox-list-empty", "runOutboxList", kindOutboxList, 0, false, plain("outbox", "list", "--json")),
		{name: "outbox-list", fn: "runOutboxList", kind: kindOutboxList, run: func(fx *surfaceFx) (int, string) {
			seedSurfaceRefused(fx)
			return fx.cli("outbox", "list", "--json")
		}},
		{name: "outbox-list-pending", fn: "runOutboxList", kind: kindOutboxPending, run: func(fx *surfaceFx) (int, string) {
			seedSurfaceMessage(fx)
			return fx.cli("outbox", "list", "--pending", "--json")
		}},
		{name: "outbox-requeue", fn: "runOutboxRequeue", kind: kindOutboxRequeue, run: func(fx *surfaceFx) (int, string) {
			seedSurfaceRefused(fx)
			return fx.cli("outbox", "requeue", "--all", "--json")
		}},
		withFailure(cliCase("outbox-requeue-not-found", "runOutboxRequeue", kindOutboxRequeue, 1, false, plain("outbox", "requeue", "no-such-row", "--json")), "not_found", true),
		cliCase("daemon-check", "runDaemonRun", kindDaemonCheck, 0, false, plain("daemon", "--check", "--json")),
		cliCase("daemon-install-dry-run", "runDaemonInstall", kindDaemonInstall, 0, false, plain("daemon", "install", "--dry-run", "--json")),
		cliCase("daemon-uninstall-dry-run", "runDaemonUninstall", kindDaemonUninstall, 0, false, plain("daemon", "uninstall", "--dry-run", "--json")),
		cliCase("daemon-restart-dry-run", "runDaemonRestart", kindDaemonRestart, 0, false, plain("daemon", "restart", "--dry-run", "--if-installed", "--json")),
		cliCase("daemon-status", "runDaemonStatus", kindDaemonStatus, 0, false, plain("daemon", "status", "--json")),
		// No daemon and no Cockpit in a hermetic run, so wait fails; success needs a live daemon.
		withFailure(cliCase("wait-result", "runWait", kindWaitResult, 1, false, plain("wait", "--seat", "surface-seat", "--timeout", "0", "--json")), "command_failed", false),
		{name: "hook-trust", fn: "runHookTrustWithDeps", kind: kindHookTrust, run: func(fx *surfaceFx) (int, string) {
			var out, errBuf bytes.Buffer
			code := runHookTrustWithDeps([]string{"--repo", fx.repo, "--json"}, paths.Default(), fx.dataDir,
				humanGate{isTTY: func() bool { return true }, ancestry: humanAncestryFn, answers: strings.NewReader("yes\n")}, &out, &errBuf)
			return code, out.String()
		}},
		{name: "override-mint", fn: "runOverrideWithDeps", kind: kindOverrideMint, run: func(fx *surfaceFx) (int, string) {
			var out, errBuf bytes.Buffer
			code := runOverrideWithDeps([]string{"--rule", "protected-branch", "--action", "git push origin main", "--reason", "surface test", "--cwd", fx.repo, "--json"},
				humanGate{isTTY: func() bool { return true }, ancestry: humanAncestryFn, answers: strings.NewReader("yes\n")}, filepath.Join(fx.home, ".opskit"), &out, &errBuf)
			return code, out.String()
		}},
		upgradeCase("upgrade-check", kindUpgradeCheck, "--check"),
		upgradeCase("upgrade-plan", kindUpgradePlan, "--dry-run"),
		upgradeCase("upgrade-apply", kindUpgradeApply, "--yes"),
		upgradeManagedCase(),
		docsLintFailedCase(),
	}
}

// roomSurfaceCase runs one room verb against a stub Cockpit that serves the room
// routes with fixed answers.
func roomSurfaceCase(name, fn, kind string, verb ...string) surfaceCase {
	return surfaceCase{name: name, fn: fn, kind: kind, golden: true, run: func(fx *surfaceFx) (int, string) {
		srv := httptest.NewServer(http.HandlerFunc(surfaceRoomsHandler))
		defer srv.Close()
		var out, errBuf bytes.Buffer
		code := runRoomWithDeps(append(append([]string{}, verb...), "--json"), &out, &errBuf, paths.Default(), surfaceCockpitEnv(srv.URL), nil)
		return code, out.String()
	}}
}

// surfaceRoomsHandler is a rooms server of one room, "surface-room".
func surfaceRoomsHandler(w http.ResponseWriter, r *http.Request) {
	budget, used := 6, 1
	switch r.URL.Path {
	case cockpitapi.RouteRooms:
		_ = json.NewEncoder(w).Encode(cockpitapi.RoomListResponse{Rooms: []cockpitapi.RoomSummary{{
			ID: "surface-room", Name: "Surface room", State: cockpitapi.RoomStateWaiting, Status: cockpitapi.RoomStatusOpen,
			Members: []cockpitapi.SeatInfo{{Handle: "surface-seat"}},
		}}})
	case cockpitapi.RouteRoomsRequests:
		_ = json.NewEncoder(w).Encode(cockpitapi.RoomRequestListResponse{Requests: []cockpitapi.RoomRequestSummary{{
			ID: "rq-1", Status: cockpitapi.RequestStatusPending, Kind: cockpitapi.RequestKindJoin, Seat: "surface-seat", RoomName: "Surface room",
		}}})
	case cockpitapi.RouteRooms + "/surface-room":
		_ = json.NewEncoder(w).Encode(cockpitapi.RoomDetailResponse{
			Room:       cockpitapi.RoomSummary{ID: "surface-room", Name: "Surface room", Purpose: "Surface purpose", State: cockpitapi.RoomStateWaiting, Status: cockpitapi.RoomStatusOpen},
			Brief:      &cockpitapi.RoomBrief{Summary: "Briefing text", Author: "surface-seat", Seq: 1, MessagesSince: 1},
			Members:    []cockpitapi.SeatInfo{{Handle: "surface-seat", State: cockpitapi.SeatStateIdle, WakeKind: cockpitapi.WakeKindPoll, Doing: "reading"}},
			TurnBudget: &budget, TurnsUsed: &used, LastSeq: 2,
			Turns:   []cockpitapi.RoomTurn{{ID: 4, Seat: "surface-seat", Status: cockpitapi.TurnFailed, Reason: "daemon restarted"}},
			Prompts: []cockpitapi.RoomPrompt{{Kind: cockpitapi.PromptAsk, Seq: 2, Seat: "surface-seat"}},
		})
	case cockpitapi.RouteRooms + "/surface-room" + cockpitapi.RoomsMessagesSuffix:
		_ = json.NewEncoder(w).Encode(cockpitapi.RoomMessagesResponse{
			Messages: []cockpitapi.RoomMessageRecord{
				{Seq: 1, Author: "owner", Kind: cockpitapi.MessageKindOwner, Body: "Start here"},
				{Seq: 2, Author: "surface-seat", Kind: cockpitapi.MessageKindSeat, Doing: "reading", Body: "Question?", Mentions: []string{cockpitapi.OwnerMention}, Ask: cockpitapi.AskOpen},
			},
			LastSeq: 2,
		})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// seedSurfaceMemory writes the one memory entry the memory surfaces read. Its
// created_at is in the future so its effective score is exactly its base score.
func seedSurfaceMemory(fx *surfaceFx) {
	fx.t.Helper()
	dbPath, err := paths.Default().MemoryDBPath()
	if err != nil {
		fx.t.Fatal(err)
	}
	mem, err := store.OpenMemoryStore(dbPath)
	if err != nil {
		fx.t.Fatal(err)
	}
	defer func() { _ = mem.Close() }()
	if _, err := mem.WriteEntry(context.Background(), store.Entry{
		ID: "surface-mem-0001", Project: "repo-alpha", Kind: "decision", Title: "Surface guardrail rule",
		Summary: "A surface guardrail summary", Body: "Surface guardrail body", Tags: []string{"surface"},
		CreatedAt: "2099-01-01T00:00:00Z", UpdatedAt: "2099-01-01T00:00:00Z",
	}); err != nil {
		fx.t.Fatal(err)
	}
}

// seedSurfaceMessage writes the one local bus message `bus get` reads.
func seedSurfaceMessage(fx *surfaceFx) {
	fx.t.Helper()
	dbPath, err := paths.Default().MessagesDBPath()
	if err != nil {
		fx.t.Fatal(err)
	}
	ms, err := store.OpenMessageStore(dbPath)
	if err != nil {
		fx.t.Fatal(err)
	}
	defer func() { _ = ms.Close() }()
	if _, err := ms.Send(context.Background(), store.Message{
		ID: "surface-msg-0001", FromProject: "ops-kit", ToProject: "repo-alpha", Kind: "note",
		Subject: "Surface message", Body: "surface body", CreatedAt: "2026-01-01T00:00:00Z",
	}); err != nil {
		fx.t.Fatal(err)
	}
}

// seedSurfaceRefused leaves one bus message and one memory entry in the refused state.
func seedSurfaceRefused(fx *surfaceFx) {
	fx.t.Helper()
	seedSurfaceMessage(fx)
	seedSurfaceMemory(fx)
	ctx := context.Background()
	msgPath, err := paths.Default().MessagesDBPath()
	if err != nil {
		fx.t.Fatal(err)
	}
	ms, err := store.OpenMessageStore(msgPath)
	if err != nil {
		fx.t.Fatal(err)
	}
	defer func() { _ = ms.Close() }()
	if err := ms.MarkRefused(ctx, "surface-msg-0001", 413, "HTTP 413: too large"); err != nil {
		fx.t.Fatal(err)
	}
	memPath, err := paths.Default().MemoryDBPath()
	if err != nil {
		fx.t.Fatal(err)
	}
	mem, err := store.OpenMemoryStore(memPath)
	if err != nil {
		fx.t.Fatal(err)
	}
	defer func() { _ = mem.Close() }()
	if err := mem.MarkEntryRefused(ctx, "surface-mem-0001", 0, "memory entry body is too long"); err != nil {
		fx.t.Fatal(err)
	}
}

// surfaceCockpitEnv points the Cockpit client at a loopback stub with a read token.
func surfaceCockpitEnv(base string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		switch k {
		case "OPSKIT_COCKPIT_API_URL", "OPSKIT_COCKPIT_INGEST_URL":
			return base, true
		case "OPSKIT_COCKPIT_READ_TOKEN":
			return "surface-read-token", true
		case "OPSKIT_TEST_MODE":
			return "1", true
		}
		return "", false
	}
}

func surfaceNode() cockpitapi.Node {
	now := time.Now().UTC().Format(time.RFC3339)
	return cockpitapi.Node{
		MachineID: "surface-box", Label: "Surface Box", LastSeen: now, InventoryReceivedAt: now,
		Inventory: &cockpitapi.NodeInventory{
			Version: 1, OpskitVersion: "v0.0.0-test", OS: "linux", Arch: "amd64", CollectedAt: now,
			Repos:    []cockpitapi.RepoInventory{{Slug: "repo-alpha", Projection: "local", Exists: true}},
			Overlays: []cockpitapi.OverlayInventory{{Name: "my-fleet", Enabled: true, Exists: true}},
		},
		Doctor: &cockpitapi.DoctorSummary{
			SchemaVersion: 1, GeneratedAt: now, Summary: cockpitapi.DoctorCounts{Total: 2, Pass: 1, Warn: 1},
			Checks: []cockpitapi.DoctorCheck{{ID: "budget", Status: "pass"}, {ID: "daemon", Status: "warn", Mechanism: "armed"}},
		},
	}
}

func withFailure(c surfaceCase, errCode string, data bool) surfaceCase {
	c.errCode, c.failData = errCode, data
	return c
}

// upgradeManagedCase: a package-manager-managed binary refuses --yes and emits
// the upgrade payload (with its own error field) alongside a failed envelope.
func upgradeManagedCase() surfaceCase {
	return surfaceCase{name: "upgrade-managed", fn: "runUpgradeWithDeps", kind: kindUpgradeApply, code: 1, errCode: "upgrade_failed", failData: true,
		run: func(fx *surfaceFx) (int, string) {
			chk := upgrade.CheckResult{
				CurrentVersion: "v0.1.0", TargetVersion: "v0.2.0", UpdateAvailable: true,
				Location: upgrade.InstallLocation{TargetPath: "/opt/pkg/bin/opskit", ManagedBy: upgrade.PkgMgrHomebrew, Advice: "brew upgrade opskit"},
			}
			deps := testUpgradeDeps(chk, upgrade.ApplyResult{}, nil, false)
			var out, errBuf bytes.Buffer
			code := runUpgradeWithDeps([]string{"--yes", "--json"}, strings.NewReader(""), &out, &errBuf, deps)
			return code, out.String()
		}}
}

// docsLintFailedCase: lint exits 1 with the full report in data.
func docsLintFailedCase() surfaceCase {
	return surfaceCase{name: "docs-lint-failed", fn: "runDocsLint", kind: kindDocsLint, code: 1, errCode: "docs_lint_failed", failData: true,
		run: func(fx *surfaceFx) (int, string) {
			broken := filepath.Join(fx.tmp, "repo-broken")
			if err := os.MkdirAll(filepath.Join(broken, "docs"), 0o755); err != nil {
				fx.t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(broken, "docs", "a.md"), []byte("---\nname: a\ntitle: A\npurpose: p\nstatus: canonical\ncanonical: true\n---\n\n[[nowhere]]\n"), 0o644); err != nil {
				fx.t.Fatal(err)
			}
			return fx.cli("docs", "lint", "--strict", "--repo", broken, "--json")
		}}
}

func upgradeCase(name, kind, flagName string) surfaceCase {
	return surfaceCase{name: name, fn: "runUpgradeWithDeps", kind: kind, run: func(fx *surfaceFx) (int, string) {
		chk := upgrade.CheckResult{
			CurrentVersion:  "v0.1.0",
			TargetVersion:   "v0.2.0",
			UpdateAvailable: true,
			Changelog:       "## Changes\n- Hardened updater",
			Location:        upgrade.InstallLocation{TargetPath: "/usr/local/bin/opskit", ManagedBy: upgrade.PkgMgrNone},
		}
		applyRes := upgrade.ApplyResult{CheckResult: chk, Applied: true}
		deps := testUpgradeDeps(chk, applyRes, nil, false)
		var out, errBuf bytes.Buffer
		code := runUpgradeWithDeps([]string{flagName, "--json"}, strings.NewReader(""), &out, &errBuf, deps)
		return code, out.String()
	}}
}

// fleetSurfaceCases are the fleet surfaces; they need git and a bare fleet repo,
// so they run after the machine-local cases in the same fixture.
func fleetSurfaceCases(t *testing.T) []surfaceCase {
	return []surfaceCase{
		cliCase("fleet-init", "runFleetInit", kindFleetInit, 0, true, func(fx *surfaceFx) []string {
			return []string{"fleet", "init", filepath.Join(fx.tmp, "fleet-local"), "--name", "my-fleet", "--json"}
		}),
		cliCase("fleet-status", "runFleetStatus", kindFleetStatus, 0, true, func(fx *surfaceFx) []string {
			return []string{"fleet", "status", "--json"}
		}),
		{name: "fleet-join", fn: "runFleetJoin", kind: kindFleetJoin, run: func(fx *surfaceFx) (int, string) {
			bare, _ := initBareCLIFleetRepo(fx.t, "acme-fleet", map[string]string{
				"rules/example.md": "# Example Fleet Rule\n",
				"fleet.yaml":       "version: 1\nname: acme-fleet\nseed:\n  profile: team\n",
			})
			fx.t.Setenv("OPSKIT_SURFACE_FLEET_BARE", bare)
			return fx.cli("fleet", "join", bare, "--dry-run", "--json")
		}},
		{name: "fleet-update", fn: "runFleetUpdate", kind: kindFleetUpdate, run: func(fx *surfaceFx) (int, string) {
			bare := os.Getenv("OPSKIT_SURFACE_FLEET_BARE")
			if code, out := fx.cli("fleet", "join", bare, "--yes", "--no-sync", "--json"); code != 0 {
				fx.t.Fatalf("fleet join --yes: %d %s", code, out)
			}
			return fx.cli("fleet", "update", "--dry-run", "--json")
		}},
		{name: "fleet-join-gated", fn: "runFleetJoin", kind: kindFleetJoin, code: 1, errCode: "mcp_approval_required", failData: true, run: func(fx *surfaceFx) (int, string) {
			bare, _ := initBareCLIFleetRepo(fx.t, "gated-fleet", map[string]string{
				"fleet.yaml": "version: 1\nname: gated-fleet\nlive:\n  mcps:\n    gated-mcp:\n      command: npx\n      args: [\"-y\", \"@example/gated-mcp\"]\n",
			})
			return fx.cli("fleet", "join", bare, "--json")
		}},
		{name: "fleet-trust", fn: "runFleetTrust", kind: kindFleetTrust, run: func(fx *surfaceFx) (int, string) {
			return fx.cli("fleet", "trust", "acme-fleet", "--revoke", "--json")
		}},
	}
}

var (
	reTimestamp = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)`)
	reSHA256    = regexp.MustCompile(`[0-9a-f]{64}`)
)

// normalizeGolden makes a payload comparable across machines and runs: the
// temp root becomes <TMP>, path separators become '/', timestamps become <TS>, 64-hex digests (which hash machine paths) become <SHA256>,
// and whitespace is compacted. Everything else, including key order and number
// formatting, is preserved byte for byte.
func normalizeGolden(t *testing.T, raw string, roots ...string) string {
	t.Helper()
	s := raw
	// roots are (tmp, home); home lives inside tmp, so it is replaced first.
	for i, r := range []string{roots[1], roots[0]} {
		label := []string{"<HOME>", "<TMP>"}[i]
		for _, form := range []string{strings.ReplaceAll(r, `\`, `\\`), r, filepath.ToSlash(r)} {
			if form != "" {
				s = strings.ReplaceAll(s, form, label)
			}
		}
	}
	s = strings.ReplaceAll(s, `\\`, "/")
	s = reTimestamp.ReplaceAllString(s, "<TS>")
	s = reSHA256.ReplaceAllString(s, "<SHA256>")
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(s)); err != nil {
		t.Fatalf("normalizeGolden: payload is not JSON: %v\n%s", err, raw)
	}
	return buf.String()
}

func quarantineIDFromListing(t *testing.T, stdout string) string {
	t.Helper()
	data := envelopeDataOrRaw(t, stdout)
	var list []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &list); err != nil || len(list) == 0 {
		t.Fatalf("expected at least one quarantine batch (err=%v): %s", err, stdout)
	}
	return list[0].ID
}

// envelopeDataOrRaw returns `data` when stdout is an envelope, else stdout itself.
func envelopeDataOrRaw(t *testing.T, stdout string) json.RawMessage {
	t.Helper()
	var probe struct {
		Envelope *int            `json:"envelope"`
		Data     json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(stdout), &probe); err == nil && probe.Envelope != nil {
		return probe.Data
	}
	return json.RawMessage(stdout)
}

var _ io.Writer = (*bytes.Buffer)(nil)

// unmarshalEnvelopeData decodes the `data` member of a `--json` envelope into
// into. Existing command tests use it where they used to decode the bare payload.
func unmarshalEnvelopeData(raw []byte, into any) error {
	var env cliEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return err
	}
	if env.Envelope != envelopeVersion || len(env.Data) == 0 || string(env.Data) == "null" {
		return fmt.Errorf("not an envelope with data: %.200s", raw)
	}
	return json.Unmarshal(env.Data, into)
}

// gitGateScanCommitsCase scans a one-commit repository whose identity is a placeholder.
func gitGateScanCommitsCase() surfaceCase {
	return surfaceCase{name: "gitgate-scan-commits", fn: "runGitGateScanCommits", kind: kindGateCommits,
		run: func(fx *surfaceFx) (int, string) {
			repo := filepath.Join(fx.tmp, "repo-scan")
			if err := os.MkdirAll(repo, 0o755); err != nil {
				fx.t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\n"), 0o644); err != nil {
				fx.t.Fatal(err)
			}
			for _, args := range [][]string{
				{"init", "-b", "main"},
				{"config", "user.email", "dev@example.com"},
				{"config", "user.name", "Test Dev"},
				{"add", "a.txt"},
				{"commit", "-m", "init"},
			} {
				if out, err := exec.Command("git", append([]string{"-C", repo}, args...)...).CombinedOutput(); err != nil {
					fx.t.Fatalf("git %v: %v (%s)", args, err, out)
				}
			}
			return fx.cli("git-gate", "scan-commits", "--repo", repo, "--range", "HEAD", "--public", "--json")
		}}
}
