package cockpitapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The expected JSON in testdata/types.golden was captured from the client types as they existed
// before they moved into this package (the relay-done payload from the daemon's
// private type), so these tests pin the wire format across the move. Struct
// field order is part of the contract: encoding/json emits fields in
// declaration order.

// loadTypeGoldens reads testdata/types.golden: one "name<TAB>json" line per case.
func loadTypeGoldens(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "types.golden"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		name, golden, ok := strings.Cut(line, "\t")
		if !ok {
			t.Fatalf("malformed golden line %q", line)
		}
		out[name] = golden
	}
	return out
}

func TestMarshalGolden(t *testing.T) {
	created := true
	sinceSeq := 7
	used, off := 0, false
	budget := 6
	thirty := 30
	active := RoomDiscussion{Until: "2026-01-02T04:04:05Z", AwayAt: "2026-01-02T03:19:05Z", TurnsUsed: 12}
	upload, assertion, status, intent, completion := goldenApprovalValues()
	cases := []struct {
		name  string
		value any
		fresh func() any
	}{
		{"BusEnvelopeFull", BusEnvelope{ID: "m1", FromProject: "a", ToProject: "b", FromSession: "s", MachineID: "mc", Kind: "k", Subject: "subj", Body: "body", CreatedAt: "2026-01-02T03:04:05Z", ReadAt: "r", Status: "in_progress", ToAgent: "ta", FromAgent: "fa", ClaimedBy: "cb", ClaimedAt: "ca", LeaseUntil: "lu", CompletedAt: "co", Attempts: 2, LastError: "boom"}, func() any { return new(BusEnvelope) }},
		{"BusEnvelopeMinimal", BusEnvelope{ID: "m1", ToProject: "b", Subject: "subj"}, func() any { return new(BusEnvelope) }},
		{"BusEnvelopeEmpty", BusEnvelope{}, func() any { return new(BusEnvelope) }},
		{"SeatIdentityFull", SeatIdentity{Repo: "r", MachineID: "m", Runtime: "rt", Lane: "l"}, func() any { return new(SeatIdentity) }},
		{"SeatIdentityMinimal", SeatIdentity{Repo: "r", MachineID: "m", Runtime: "rt"}, func() any { return new(SeatIdentity) }},
		{"RoomTargetFull", RoomTarget{Room: "rm", Seat: "s", Identity: &SeatIdentity{Repo: "r", MachineID: "m", Runtime: "rt"}, SessionID: "sid"}, func() any { return new(RoomTarget) }},
		{"RoomTargetEmpty", RoomTarget{}, func() any { return new(RoomTarget) }},
		{"WatcherInfoFull", WatcherInfo{PollState: "idle", Waiting: []string{"a", "b"}}, func() any { return new(WatcherInfo) }},
		{"WatcherInfoEmpty", WatcherInfo{}, func() any { return new(WatcherInfo) }},
		{"TakeSeatRequestFull", TakeSeatRequest{Repo: "r", MachineID: "m", Runtime: "rt", SessionID: "s", WakeKind: "wk", WakeAddress: "wa", Handle: "h", Alias: "al", Lane: "l"}, func() any { return new(TakeSeatRequest) }},
		{"TakeSeatRequestMinimal", TakeSeatRequest{Repo: "r", MachineID: "m", Runtime: "rt"}, func() any { return new(TakeSeatRequest) }},
		{"SeatInfoFull", SeatInfo{Handle: "h", Alias: "a", Model: "mo", Repo: "r", MachineID: "m", Runtime: "rt", Lane: "l"}, func() any { return new(SeatInfo) }},
		{"SeatInfoMinimal", SeatInfo{Handle: "h"}, func() any { return new(SeatInfo) }},
		{"TakeSeatResponseCreatedTrue", TakeSeatResponse{Seat: SeatInfo{Handle: "h"}, Created: &created, Renamed: "h2"}, func() any { return new(TakeSeatResponse) }},
		{"TakeSeatResponseCreatedNil", TakeSeatResponse{Seat: SeatInfo{Handle: "h"}}, func() any { return new(TakeSeatResponse) }},
		{"RoomSummaryFull", RoomSummary{ID: "i", Name: "n", Purpose: "p", State: "st", Status: "s", WaitingReason: "w", MemberCount: 2, Members: []SeatInfo{{Handle: "h"}}}, func() any { return new(RoomSummary) }},
		{"RoomSummaryMinimal", RoomSummary{ID: "i", Name: "n"}, func() any { return new(RoomSummary) }},
		{"ReadRoomRequestFull", ReadRoomRequest{RoomTarget: RoomTarget{Room: "rm", Seat: "s"}, SinceSeq: &sinceSeq, Headers: true}, func() any { return new(ReadRoomRequest) }},
		{"ReadRoomRequestMinimal", ReadRoomRequest{RoomTarget: RoomTarget{Room: "rm"}}, func() any { return new(ReadRoomRequest) }},
		{"RoomPinLineFull", RoomPinLine{ID: 9, Author: "a", Seq: 3, Text: "t", At: "at"}, func() any { return new(RoomPinLine) }},
		{"RoomPinLineMinimal", RoomPinLine{ID: 9, Text: "t"}, func() any { return new(RoomPinLine) }},
		{"RoomMessageRecordFull", RoomMessageRecord{Seq: 1, Author: "a", Doing: "d", Body: "b", Text: "t", At: "at"}, func() any { return new(RoomMessageRecord) }},
		{"RoomMessageRecordMinimal", RoomMessageRecord{Seq: 1}, func() any { return new(RoomMessageRecord) }},
		{"RoomBriefFull", RoomBrief{Summary: "s", UpdatedAt: "u"}, func() any { return new(RoomBrief) }},
		{"RoomDetailResponseFull", RoomDetailResponse{Room: RoomSummary{ID: "i", Name: "n"}, Brief: &RoomBrief{Summary: "s"}, Members: []SeatInfo{{Handle: "h"}}}, func() any { return new(RoomDetailResponse) }},
		{"RoomDetailResponseMinimal", RoomDetailResponse{Room: RoomSummary{ID: "i", Name: "n"}}, func() any { return new(RoomDetailResponse) }},
		{"ReadRoomResponseFull", ReadRoomResponse{Text: "t", Messages: []RoomMessageRecord{{Seq: 1}}, Pins: []RoomPinLine{{ID: 1, Text: "p"}}, Watcher: &WatcherInfo{PollState: "x"}}, func() any { return new(ReadRoomResponse) }},
		{"ReadRoomResponseEmpty", ReadRoomResponse{}, func() any { return new(ReadRoomResponse) }},
		{"PostRoomRequestFull", PostRoomRequest{RoomTarget: RoomTarget{Room: "rm", Seat: "s"}, ID: "id", Text: "t", Doing: "d"}, func() any { return new(PostRoomRequest) }},
		{"PostRoomRequestMinimal", PostRoomRequest{ID: "id"}, func() any { return new(PostRoomRequest) }},
		{"PostRoomResponseFull", PostRoomResponse{Seq: 4, Duplicate: true, Started: []SeatRef{{Seat: "s"}}, Notes: []string{"n"}, Watcher: &WatcherInfo{}}, func() any { return new(PostRoomResponse) }},
		{"PostRoomResponseMinimal", PostRoomResponse{Seq: 4}, func() any { return new(PostRoomResponse) }},
		{"RoomActionResponseFull", RoomActionResponse{Status: "s", BusyUntil: "b", Pin: map[string]any{"k": 1}, Room: "r", Up: 1, Down: 2, Watcher: &WatcherInfo{}}, func() any { return new(RoomActionResponse) }},
		{"RoomActionResponseEmpty", RoomActionResponse{}, func() any { return new(RoomActionResponse) }},
		{"RequestRoomPayloadFull", RequestRoomPayload{RoomTarget: RoomTarget{Seat: "s"}, Kind: "join", Name: "n", Purpose: "p", Members: []string{"a"}, Note: "no"}, func() any { return new(RequestRoomPayload) }},
		{"RequestRoomPayloadMinimal", RequestRoomPayload{Kind: "join"}, func() any { return new(RequestRoomPayload) }},
		{"RequestRoomResponseFull", RequestRoomResponse{Request: RoomRequestSummary{ID: "i", Status: "s", Kind: "k"}, Duplicate: true, Watcher: &WatcherInfo{}}, func() any { return new(RequestRoomResponse) }},
		{"RequestRoomResponseMinimal", RequestRoomResponse{Request: RoomRequestSummary{ID: "i", Status: "s", Kind: "k"}}, func() any { return new(RequestRoomResponse) }},
		{"RoomRequestSummaryFull", RoomRequestSummary{ID: "i", Status: "s", Kind: "k", Room: "r", RoomName: "rn", Name: "n", ApprovedVia: "av", ResultRoom: "rr", Reason: "re"}, func() any { return new(RoomRequestSummary) }},
		{"RelayTurnInt", RelayTurn{TurnID: int64(1022), Room: "r", Handle: "h", Repo: "re", Runtime: "rt", Model: "m", WakeKind: "wk", WakeAddress: "wa", Lane: "l", Prompt: "p"}, func() any { return new(RelayTurn) }},
		{"RelayTurnString", RelayTurn{TurnID: "1022"}, func() any { return new(RelayTurn) }},
		{"RelayTurnNil", RelayTurn{}, func() any { return new(RelayTurn) }},
		{"RelayDoneFull", RelayDonePayload{TurnID: 1022, MachineID: "m", OK: true, Reason: "r", T3Status: "ts", ThreadID: "th", Said: "sa"}, func() any { return new(RelayDonePayload) }},
		{"RelayDoneMinimal", RelayDonePayload{TurnID: 9007199254740991, MachineID: "m"}, func() any { return new(RelayDonePayload) }},
		{"FleetMemoryHitFull", FleetMemoryHit{ID: "i", OriginID: "o", ContentHash: "h", Title: "t", Repo: "r", Project: "p", Summary: "s", Narrative: "n", Body: "b", TopType: "tt", Action: "a", MachineID: "m", MachineLabel: "ml", SupersededBy: "sb", Score: 0.5}, func() any { return new(FleetMemoryHit) }},
		{"FleetMemoryHitMinimal", FleetMemoryHit{ID: "i"}, func() any { return new(FleetMemoryHit) }},

		// Contract 1.1 additions. Every entry above is a 1.0 entry and must stay byte-identical.
		{"FleetMemoryHitTruncated", FleetMemoryHit{ID: "i", Narrative: "n", Score: 0.5, Truncated: true}, func() any { return new(FleetMemoryHit) }},
		{"FleetMemoryHitWithEntryFields", FleetMemoryHit{ID: "i", CreatedAt: "2026-01-02T03:04:05Z", Kind: "decision", Tags: []string{"a", "b"}, Score: 0.5}, func() any { return new(FleetMemoryHit) }},
		{"MemoryEntryFull", MemoryEntry{ID: "i", OriginID: "o", ContentHash: "h", Title: "t", Repo: "r", Project: "p", Summary: "s", Narrative: "n", Body: "b", TopType: "tt", Action: "a", MachineID: "m", MachineLabel: "ml", SupersededBy: "sb", CreatedAt: "2026-01-02T03:04:05Z", Kind: "decision", Tags: []string{"a", "b"}}, func() any { return new(MemoryEntry) }},
		{"MemoryEntryMinimal", MemoryEntry{ID: "i"}, func() any { return new(MemoryEntry) }},
		{"MemoryEntryEmpty", MemoryEntry{}, func() any { return new(MemoryEntry) }},
		{"BusListResponseFull", BusListResponse{Messages: []BusEnvelope{{ID: "m1", ToProject: "b", Subject: "s"}}, NextCursor: "c1"}, func() any { return new(BusListResponse) }},
		{"BusListResponseLastPage", BusListResponse{Messages: []BusEnvelope{{ID: "m1", ToProject: "b", Subject: "s"}}}, func() any { return new(BusListResponse) }},
		{"BusListResponseEmpty", BusListResponse{}, func() any { return new(BusListResponse) }},
		{"MetaFull", Meta{ContractVersion: "1.1", ServerVersion: "1.2.3", Mode: MetaModeFleet, Capabilities: []string{CapabilityBus, CapabilityMemory, CapabilityMemorySearchFTS, CapabilityStreamTyped, CapabilityFleetNodes, CapabilityFleetIndex}}, func() any { return new(Meta) }},
		{"MetaUnauthenticated", Meta{ContractVersion: "1.1", Mode: MetaModeLocal}, func() any { return new(Meta) }},
		{"MetaEmpty", Meta{}, func() any { return new(Meta) }},
		{"DoctorCheckFull", DoctorCheck{ID: "cockpit.stream", Status: DoctorStatusWarn, Mechanism: MechanismPresentInert}, func() any { return new(DoctorCheck) }},
		{"DoctorCheckNoMechanism", DoctorCheck{ID: "core.rules", Status: DoctorStatusPass}, func() any { return new(DoctorCheck) }},
		{"DoctorSummaryFull", DoctorSummary{SchemaVersion: 1, GeneratedAt: "2026-01-02T03:04:05Z", Summary: DoctorCounts{Total: 4, Pass: 1, Warn: 1, Fail: 1, Skip: 1}, Checks: []DoctorCheck{{ID: "a", Status: DoctorStatusPass, Mechanism: MechanismLive}, {ID: "b", Status: DoctorStatusWarn, Mechanism: MechanismArmed}, {ID: "c", Status: DoctorStatusFail, Mechanism: MechanismAbsent}, {ID: "d", Status: DoctorStatusSkip}}}, func() any { return new(DoctorSummary) }},
		{"DoctorSummaryEmpty", DoctorSummary{}, func() any { return new(DoctorSummary) }},
		{"InventoryUpdateCheckFull", InventoryUpdateCheck{CheckedAt: "2026-01-02T03:04:05Z", CurrentVersion: "v0.1.0", LatestVersion: "v0.2.0", ReleaseURL: "https://example.invalid/releases/v0.2.0", Prerelease: true, UpdateAvailable: true}, func() any { return new(InventoryUpdateCheck) }},
		{"InventoryUpdateCheckMinimal", InventoryUpdateCheck{CheckedAt: "2026-01-02T03:04:05Z"}, func() any { return new(InventoryUpdateCheck) }},
		{"OverlayInventoryFull", OverlayInventory{Name: "team", Enabled: true, TrustedAdoptRules: true, Exists: true, HeadCommit: "abc1234"}, func() any { return new(OverlayInventory) }},
		{"OverlayInventoryMinimal", OverlayInventory{Name: "team"}, func() any { return new(OverlayInventory) }},
		{"RepoInventoryFull", RepoInventory{Slug: "example-repo", Projection: "claude", PublicRepo: true, Exists: true, UpdatedAt: "2026-01-02T03:04:05Z"}, func() any { return new(RepoInventory) }},
		{"RepoInventoryMinimal", RepoInventory{Slug: "example-repo"}, func() any { return new(RepoInventory) }},
		{"NodeInventoryFull", fullInventory(), func() any { return new(NodeInventory) }},
		{"NodeInventoryMinimal", NodeInventory{Version: 1, OS: "linux", Arch: "amd64", CollectedAt: "2026-01-02T03:04:05Z"}, func() any { return new(NodeInventory) }},
		{"NodeInventoryEmpty", NodeInventory{}, func() any { return new(NodeInventory) }},
		{"NodePushRequestFull", NodePushRequest{Label: "workstation-a", Inventory: fullInventory(), Doctor: fullDoctor()}, func() any { return new(NodePushRequest) }},
		{"NodePushRequestNoDoctorNoLabel", NodePushRequest{Inventory: NodeInventory{Version: 1, OS: "linux", Arch: "amd64", CollectedAt: "2026-01-02T03:04:05Z"}}, func() any { return new(NodePushRequest) }},
		{"NodeFull", func() any {
			inv, doc := fullInventory(), fullDoctor()
			return Node{MachineID: "m1", Label: "workstation-a", LastSeen: "2026-01-02T03:05:00Z", InventoryReceivedAt: "2026-01-02T03:04:06Z", Inventory: &inv, Doctor: doc}
		}(), func() any { return new(Node) }},
		{"NodeNoDoctor", func() any {
			inv := fullInventory()
			return Node{MachineID: "m1", Label: "workstation-a", LastSeen: "2026-01-02T03:05:00Z", InventoryReceivedAt: "2026-01-02T03:04:06Z", Inventory: &inv}
		}(), func() any { return new(Node) }},
		{"NodeNoLabel", func() any {
			inv, doc := fullInventory(), fullDoctor()
			return Node{MachineID: "m1", LastSeen: "2026-01-02T03:05:00Z", InventoryReceivedAt: "2026-01-02T03:04:06Z", Inventory: &inv, Doctor: doc}
		}(), func() any { return new(Node) }},
		{"NodeNeverPushed", Node{MachineID: "m1", LastSeen: "2026-01-02T03:05:00Z"}, func() any { return new(Node) }},
		{"NodeEmpty", Node{}, func() any { return new(Node) }},
		{"NodeListResponseFull", NodeListResponse{Nodes: []Node{{MachineID: "m1", LastSeen: "2026-01-02T03:05:00Z"}, {MachineID: "m2", Label: "l", LastSeen: "2026-01-02T03:05:01Z"}}}, func() any { return new(NodeListResponse) }},
		{"NodeListResponseEmpty", NodeListResponse{}, func() any { return new(NodeListResponse) }},
		{"StreamEventDataEmpty", StreamEventData{}, func() any { return new(StreamEventData) }},
		{"StreamEventDataID", StreamEventData{ID: "m1"}, func() any { return new(StreamEventData) }},
		{"SessionRequestFull", SessionRequest{LoginSecret: "s"}, func() any { return new(SessionRequest) }},
		{"SessionRequestEmpty", SessionRequest{}, func() any { return new(SessionRequest) }},

		// Contract 1.5 additions (rooms). Every entry above is an earlier entry and
		// must stay byte-identical.
		{"SeatInfoRoomState", SeatInfo{Handle: "h", State: SeatStateWaking, StateDetail: SeatDetailNotChecking, Doing: "d", DoingAt: "2026-01-02T03:04:05Z", BusyUntil: "2026-01-02T04:00:00Z", WakeKind: WakeKindPoll}, func() any { return new(SeatInfo) }},
		{"RoomMessageRecordRoom", RoomMessageRecord{Seq: 3, Author: "owner", Body: "b", Kind: MessageKindOwner, Model: "m", Mentions: []string{"a", OwnerMention}, Ask: AskOpen, TurnID: 9, Up: 1, Down: 2}, func() any { return new(RoomMessageRecord) }},
		{"RoomBriefAuthored", RoomBrief{Summary: "s", UpdatedAt: "2026-01-02T03:04:05Z", Author: "a", Seq: 12, MessagesSince: 3}, func() any { return new(RoomBrief) }},
		{"RoomRequestSummaryRoom", RoomRequestSummary{ID: "i", Status: RequestStatusPending, Kind: RequestKindJoin, Seat: "a", Note: "n", CreatedAt: "2026-01-02T03:04:05Z"}, func() any { return new(RoomRequestSummary) }},
		{"RoomDetailResponseRoom", RoomDetailResponse{Room: RoomSummary{ID: "i", Name: "n", State: RoomStateWaiting, Status: RoomStatusOpen}, Members: []SeatInfo{{Handle: "h", State: SeatStateIdle}}, TurnBudget: &budget, TurnsUsed: &used, LastSeq: 7, Turns: []RoomTurn{{ID: 5, Status: TurnQueued}}, Prompts: []RoomPrompt{{Kind: PromptAsk, Seq: 6, Seat: "h"}}}, func() any { return new(RoomDetailResponse) }},
		{"RoomDetailResponseZeroBudget", RoomDetailResponse{Room: RoomSummary{ID: "i", Name: "n"}, TurnBudget: &used, TurnsUsed: &used}, func() any { return new(RoomDetailResponse) }},
		{"ReadRoomResponseBrief", ReadRoomResponse{Messages: []RoomMessageRecord{{Seq: 1}}, Brief: &RoomBrief{Summary: "s"}, Skipped: 4}, func() any { return new(ReadRoomResponse) }},
		{"RoomTurnFull", RoomTurn{ID: 5, Room: "r", Seat: "h", Trigger: TurnTriggerMention, Status: TurnFailed, Reason: "daemon restarted", TriggerSeq: 3, RequestedAt: "2026-01-02T03:04:05Z", StartedAt: "2026-01-02T03:04:06Z", EndedAt: "2026-01-02T03:04:07Z"}, func() any { return new(RoomTurn) }},
		{"RoomTurnMinimal", RoomTurn{ID: 5, Status: TurnQueued}, func() any { return new(RoomTurn) }},
		{"RoomPromptAsk", RoomPrompt{Kind: PromptAsk, Seq: 6, Seat: "h"}, func() any { return new(RoomPrompt) }},
		{"RoomPromptFailed", RoomPrompt{Kind: PromptFailed, Seat: "h", TurnID: 5}, func() any { return new(RoomPrompt) }},
		{"RoomPromptBudget", RoomPrompt{Kind: PromptBudget}, func() any { return new(RoomPrompt) }},
		{"RoomMessagesResponseFull", RoomMessagesResponse{Messages: []RoomMessageRecord{{Seq: 6, Author: "h", Kind: MessageKindSeat, TurnID: 5}}, Turns: []RoomTurn{{ID: 5, Status: TurnReplied}}, HasMoreBefore: true, LastSeq: 9}, func() any { return new(RoomMessagesResponse) }},
		{"RoomMessagesResponseEmptyPage", RoomMessagesResponse{Messages: []RoomMessageRecord{}}, func() any { return new(RoomMessagesResponse) }},
		{"RoomOwnerRequestSend", RoomOwnerRequest{ID: "rm-1", Room: "r", Text: "hello @h"}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestPauseOff", RoomOwnerRequest{Room: "r", On: &off}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestCreate", RoomOwnerRequest{Budget: &used, Listed: true, Members: []string{"a", "b"}, Name: "n", Purpose: "p"}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestDismissTurn", RoomOwnerRequest{Room: "r", TurnID: 5}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestDismissAsk", RoomOwnerRequest{Room: "r", Seq: 6}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestDeny", RoomOwnerRequest{Reason: "no", Request: "q1"}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestEmpty", RoomOwnerRequest{}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerResponseSend", RoomOwnerResponse{Room: "r", Seq: 8, Duplicate: true}, func() any { return new(RoomOwnerResponse) }},
		{"RoomOwnerResponseForceTurn", RoomOwnerResponse{Room: "r", TurnID: 5}, func() any { return new(RoomOwnerResponse) }},
		{"RoomOwnerResponseRequest", RoomOwnerResponse{Room: "r", Request: &RoomRequestSummary{ID: "q1", Status: RequestStatusApproved, Kind: RequestKindCreate}}, func() any { return new(RoomOwnerResponse) }},
		{"RoomOwnerResponseEmpty", RoomOwnerResponse{}, func() any { return new(RoomOwnerResponse) }},

		// Contract 1.6 additions. Every entry above must stay byte-identical.
		{"RoomRequestSummaryCreate", RoomRequestSummary{ID: "q1", Status: RequestStatusPending, Kind: RequestKindCreate, Name: "n", Seat: "a", Note: "n", CreatedAt: "2026-01-02T03:04:05Z", Purpose: "p", Members: []string{"a", "b"}}, func() any { return new(RoomRequestSummary) }},
		{"RelayTurnForced", RelayTurn{TurnID: int64(7), Room: "r", Handle: "h", WakeKind: WakeKindT3, Prompt: "p", Trigger: TurnTriggerOwner}, func() any { return new(RelayTurn) }},
		{"ReadRoomResponseForced", ReadRoomResponse{TurnTrigger: TurnTriggerOwner}, func() any { return new(ReadRoomResponse) }},

		// Contract 1.7 additions. Every entry above must stay byte-identical.
		{"InviteSpecFull", InviteSpec{AutoStart: true, Brief: "b", MachineID: "m", Model: "mo", Provider: "pr", Repo: "r", Seat: "s"}, func() any { return new(InviteSpec) }},
		{"InviteSpecMinimal", InviteSpec{Seat: "s"}, func() any { return new(InviteSpec) }},
		{"RoomInviteFull", RoomInvite{ID: "inv-1", Room: "r", Status: InviteOpen, AskedBy: "lead", ExpiresAt: "2026-01-03T03:04:05Z", Code: "c0de", Start: StartFailed, Reason: "no such repo", ThreadID: "th", InviteSpec: InviteSpec{AutoStart: true, MachineID: "m", Repo: "r", Seat: "s"}}, func() any { return new(RoomInvite) }},
		{"RoomInviteMinimal", RoomInvite{ID: "inv-1", Status: InvitePending, InviteSpec: InviteSpec{Seat: "s"}}, func() any { return new(RoomInvite) }},
		{"InviteListResponseEmpty", InviteListResponse{Invites: []RoomInvite{}}, func() any { return new(InviteListResponse) }},
		{"AcceptInviteRequestFull", AcceptInviteRequest{Code: "c0de", MachineID: "m", Repo: "r", Runtime: "rt", SessionID: "s", WakeAddress: "wa", WakeKind: WakeKindT3}, func() any { return new(AcceptInviteRequest) }},
		{"AcceptInviteRequestMinimal", AcceptInviteRequest{Code: "c0de", MachineID: "m"}, func() any { return new(AcceptInviteRequest) }},
		{"AcceptInviteResponseFull", AcceptInviteResponse{Seat: SeatInfo{Handle: "s"}, Room: RoomSummary{ID: "i", Name: "n", Purpose: "p", Lead: "lead"}, Invite: RoomInvite{ID: "inv-1", Status: InviteAccepted, InviteSpec: InviteSpec{Brief: "b", Seat: "s"}}}, func() any { return new(AcceptInviteResponse) }},
		{"RelayStartFull", RelayStart{Invite: "inv-1", Room: "r", Seat: "s", Code: "c0de", Repo: "re", Provider: "pr", Model: "mo"}, func() any { return new(RelayStart) }},
		{"RelayStartResultFailed", RelayStartResult{Invite: "inv-1", MachineID: "m", Reason: "no such repo"}, func() any { return new(RelayStartResult) }},
		{"RelayStartResultStarted", RelayStartResult{Invite: "inv-1", MachineID: "m", OK: true, ThreadID: "th"}, func() any { return new(RelayStartResult) }},
		{"RelayClaimRequestStarts", RelayClaimRequest{Label: "m1", MachineID: "m1", RelayStartedAt: "2026-01-02T03:04:05Z", Repos: []string{"r"}, Runtimes: []string{}, StartSessions: true}, func() any { return new(RelayClaimRequest) }},
		{"RelayClaimResponseStarts", RelayClaimResponse{Turns: []RelayTurn{}, Starts: []RelayStart{{Invite: "inv-1", Room: "r", Seat: "s", Code: "c0de", Repo: "re"}}}, func() any { return new(RelayClaimResponse) }},
		{"RelayClaimResponseNoStarts", RelayClaimResponse{Turns: []RelayTurn{}}, func() any { return new(RelayClaimResponse) }},
		{"RoomSummaryLead", RoomSummary{ID: "i", Name: "n", Lead: "lead"}, func() any { return new(RoomSummary) }},
		{"RoomMessageRecordForward", RoomMessageRecord{Seq: 9, Author: "lead", Kind: MessageKindSeat, Mentions: []string{OwnerMention}, Ask: AskOpen, Forward: 7}, func() any { return new(RoomMessageRecord) }},
		{"RoomMessageRecordAskToLead", RoomMessageRecord{Seq: 7, Author: "a", Kind: MessageKindSeat, Mentions: []string{OwnerMention}, Ask: AskOpen, AskTo: "lead"}, func() any { return new(RoomMessageRecord) }},
		{"PostRoomRequestForward", PostRoomRequest{RoomTarget: RoomTarget{Room: "rm", Seat: "lead"}, ID: "id", Text: "t", Doing: "d", Forward: 7}, func() any { return new(PostRoomRequest) }},
		{"RequestRoomPayloadInvite", RequestRoomPayload{RoomTarget: RoomTarget{Room: "rm", Seat: "lead"}, Kind: RequestKindInvite, Invites: []InviteSpec{{Brief: "b", Seat: "s"}}}, func() any { return new(RequestRoomPayload) }},
		{"RoomRequestSummaryInvites", RoomRequestSummary{ID: "q1", Status: RequestStatusPending, Kind: RequestKindCreate, Name: "n", Seat: "lead", Members: []string{"a"}, Invites: []InviteSpec{{MachineID: "m", Seat: "s"}}}, func() any { return new(RoomRequestSummary) }},
		{"RoomDetailResponseInvites", RoomDetailResponse{Room: RoomSummary{ID: "i", Name: "n", Lead: "lead"}, Invites: []RoomInvite{{ID: "inv-1", Status: InviteOpen, ExpiresAt: "2026-01-03T03:04:05Z", InviteSpec: InviteSpec{MachineID: "m", Seat: "s"}}}}, func() any { return new(RoomDetailResponse) }},
		{"RoomOwnerRequestInvite", RoomOwnerRequest{Invites: []InviteSpec{{MachineID: "m", Seat: "s"}}, Room: "r"}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestRevokeInvite", RoomOwnerRequest{Invite: "inv-1"}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestSetLead", RoomOwnerRequest{Room: "r", Seat: "lead"}, func() any { return new(RoomOwnerRequest) }},
		{"ReadRoomResponseAsks", ReadRoomResponse{Asks: []RoomPinLine{{ID: 4, Author: "a", Seq: 4, Text: "t", At: "2026-01-02T03:04:05Z"}}}, func() any { return new(ReadRoomResponse) }},
		{"ReadRoomResponseLead", ReadRoomResponse{Lead: "lead"}, func() any { return new(ReadRoomResponse) }},
		{"RoomOwnerResponseInvites", RoomOwnerResponse{Room: "r", Invites: []RoomInvite{{ID: "inv-1", Status: InviteOpen, Code: "c0de", InviteSpec: InviteSpec{MachineID: "m", Seat: "s"}}}}, func() any { return new(RoomOwnerResponse) }},

		// Contract 1.8 additions. Every entry above must stay byte-identical.
		{"RoomDiscussionActive", active, func() any { return new(RoomDiscussion) }},
		{"RoomDiscussionEnded", RoomDiscussion{Until: "2026-01-02T04:04:05Z", AwayAt: "2026-01-02T03:19:05Z", TurnsUsed: RoomMaxDiscussionTurns, EndedReason: DiscussionEndedTurns}, func() any { return new(RoomDiscussion) }},
		{"RoomDiscussionStarted", RoomDiscussion{Until: "2026-01-02T04:04:05Z", AwayAt: "2026-01-02T03:19:05Z"}, func() any { return new(RoomDiscussion) }},
		{"RoomSummaryDiscussion", RoomSummary{ID: "i", Name: "n", Discussion: &active}, func() any { return new(RoomSummary) }},
		{"RoomDetailResponseDiscussion", RoomDetailResponse{Room: RoomSummary{ID: "i", Name: "n", Discussion: &active}, Members: []SeatInfo{{Handle: "h", Alias: "reviewer"}}}, func() any { return new(RoomDetailResponse) }},
		{"ReadRoomResponseDiscussion", ReadRoomResponse{Discussion: &active}, func() any { return new(ReadRoomResponse) }},
		{"RoomOwnerRequestDiscuss", RoomOwnerRequest{Minutes: &thirty, Room: "r"}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestDiscussOff", RoomOwnerRequest{Minutes: &used, Room: "r"}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestSetAlias", RoomOwnerRequest{Alias: "reviewer", Seat: "s"}, func() any { return new(RoomOwnerRequest) }},
		{"RoomOwnerRequestClearAlias", RoomOwnerRequest{Seat: "s"}, func() any { return new(RoomOwnerRequest) }},

		// Contract 1.9 additions (approvals). Every entry above must stay byte-identical.
		// Contract 1.10 adds the required rp_id and credential_ids to the upload,
		// so the four lines that carry an upload changed with it; no other line did.
		{"ApprovalUploadFull", upload, func() any { return new(ApprovalUpload) }},
		{"ApprovalPending", Approval{ApprovalUpload: upload, State: ApprovalStatePending, MachineStatus: []ApprovalStatus{}, ReceivedAt: "2026-01-02T03:04:06Z", Uploader: ApprovalUploaderMachine}, func() any { return new(Approval) }},
		{"ApprovalApplied", Approval{ApprovalUpload: upload, State: ApprovalStateApplied, DecidedAt: "2026-01-02T03:05:00Z", Assertion: &assertion, MachineStatus: []ApprovalStatus{status}, ReceivedAt: "2026-01-02T03:04:06Z", Uploader: ApprovalUploaderMachine}, func() any { return new(Approval) }},
		{"ApprovalDenied", Approval{ApprovalUpload: upload, State: ApprovalStateDenied, DecidedAt: "2026-01-02T03:05:00Z", Reason: "not now", MachineStatus: []ApprovalStatus{}, ReceivedAt: "2026-01-02T03:04:06Z", Uploader: ApprovalUploaderAdmin}, func() any { return new(Approval) }},
		{"ApprovalListResponseEmpty", ApprovalListResponse{Approvals: []Approval{}}, func() any { return new(ApprovalListResponse) }},
		{"ApprovalAssertionFull", assertion, func() any { return new(ApprovalAssertion) }},
		{"ApprovalAssertionNoUserHandle", ApprovalAssertion{AuthenticatorData: "YWQ", ClientDataJSON: "Y2Q", CredentialID: "Y2k", Signature: "c2ln"}, func() any { return new(ApprovalAssertion) }},
		{"ApprovalDenyRequestEmpty", ApprovalDenyRequest{}, func() any { return new(ApprovalDenyRequest) }},
		{"ApprovalDenyRequestReason", ApprovalDenyRequest{Reason: "not now"}, func() any { return new(ApprovalDenyRequest) }},
		{"ApprovalStatusApplied", status, func() any { return new(ApprovalStatus) }},
		{"ApprovalStatusRejected", ApprovalStatus{At: "2026-01-02T03:05:01Z", Check: "V6", State: ApprovalStateRejected}, func() any { return new(ApprovalStatus) }},
		{"EnrolmentIntentFull", intent, func() any { return new(EnrolmentIntent) }},
		{"EnrolmentCompletionFull", completion, func() any { return new(EnrolmentCompletion) }},
		{"EnrolmentOpen", Enrolment{EnrolmentIntent: intent, State: EnrolmentOpen, ReceivedAt: "2026-01-02T03:04:06Z"}, func() any { return new(Enrolment) }},
		{"EnrolmentCompleted", Enrolment{EnrolmentIntent: intent, State: EnrolmentCompleted, ReceivedAt: "2026-01-02T03:04:06Z", CompletedAt: "2026-01-02T03:06:00Z", Completion: &completion}, func() any { return new(Enrolment) }},
	}
	goldens := loadTypeGoldens(t)
	if len(goldens) != len(cases) {
		t.Fatalf("testdata/types.golden has %d entries, test has %d cases", len(goldens), len(cases))
	}
	for _, tc := range cases {
		golden, ok := goldens[tc.name]
		if !ok {
			t.Fatalf("no golden for %s", tc.name)
		}
		t.Run(tc.name, func(t *testing.T) {
			got, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if string(got) != golden {
				t.Fatalf("wire JSON changed\n got: %s\nwant: %s", got, golden)
			}
			// The golden must also decode and re-encode to itself, so a server
			// reading the kit's payloads and a client reading a server's agree.
			decoded := tc.fresh()
			if err := json.Unmarshal([]byte(golden), decoded); err != nil {
				t.Fatalf("unmarshal golden: %v", err)
			}
			again, err := json.Marshal(decoded)
			if err != nil {
				t.Fatalf("re-marshal: %v", err)
			}
			if string(again) != golden {
				t.Fatalf("round trip changed JSON\n got: %s\nwant: %s", again, golden)
			}
		})
	}
}

// TestRelayDoneTurnID pins the turn_id handling captured from the daemon's
// former private payload: it is a plain int64, written as a JSON integer
// (never a string or float) and read back only from a JSON integer.
func TestRelayDoneTurnID(t *testing.T) {
	var p RelayDonePayload
	if err := json.Unmarshal([]byte(`{"turn_id":1022,"machine_id":"m","ok":true}`), &p); err != nil {
		t.Fatalf("integer turn_id must decode: %v", err)
	}
	if p.TurnID != 1022 || p.MachineID != "m" || !p.OK {
		t.Fatalf("decoded %+v", p)
	}
	for name, raw := range map[string]string{
		"legacy string": `{"turn_id":"1022","machine_id":"m","ok":true}`,
		"float literal": `{"turn_id":1022.0,"machine_id":"m","ok":true}`,
	} {
		var q RelayDonePayload
		if err := json.Unmarshal([]byte(raw), &q); err == nil {
			t.Fatalf("%s turn_id must keep failing to decode into the integer payload, got %+v", name, q)
		}
	}
}

// TestRelayTurnDecodesTurnIDUntyped pins that a claimed turn keeps turn_id as
// an untyped value: a JSON number decodes to float64 and a legacy string stays
// a string, leaving validation to the consumer.
func TestRelayTurnDecodesTurnIDUntyped(t *testing.T) {
	var num RelayTurn
	if err := json.Unmarshal([]byte(`{"turn_id":1022,"text":"hi"}`), &num); err != nil {
		t.Fatal(err)
	}
	if v, ok := num.TurnID.(float64); !ok || v != 1022 || num.Prompt != "hi" {
		t.Fatalf("numeric turn_id decoded as %T(%v), prompt=%q", num.TurnID, num.TurnID, num.Prompt)
	}
	var str RelayTurn
	if err := json.Unmarshal([]byte(`{"turn_id":"1022"}`), &str); err != nil {
		t.Fatal(err)
	}
	if v, ok := str.TurnID.(string); !ok || v != "1022" {
		t.Fatalf("string turn_id decoded as %T(%v)", str.TurnID, str.TurnID)
	}
}

// TestResponseWrappersDecode pins the JSON keys of the response wrappers; they
// were anonymous structs in the client with these exact tags.
func TestResponseWrappersDecode(t *testing.T) {
	var bus BusListResponse
	if err := json.Unmarshal([]byte(`{"messages":[{"id":"m1","to_project":"b","subject":"s"}]}`), &bus); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(bus.Messages, []BusEnvelope{{ID: "m1", ToProject: "b", Subject: "s"}}) {
		t.Fatalf("bus list: %+v", bus)
	}
	var claim BusClaimResponse
	if err := json.Unmarshal([]byte(`{"claimed":0,"status":"in_progress","claimed_by":"x"}`), &claim); err != nil {
		t.Fatal(err)
	}
	if claim != (BusClaimResponse{Claimed: 0, Status: "in_progress", ClaimedBy: "x"}) {
		t.Fatalf("bus claim: %+v", claim)
	}
	var rooms RoomListResponse
	if err := json.Unmarshal([]byte(`{"rooms":[{"id":"i","name":"n"}]}`), &rooms); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(rooms.Rooms, []RoomSummary{{ID: "i", Name: "n"}}) {
		t.Fatalf("rooms: %+v", rooms)
	}
	var reqs RoomRequestListResponse
	if err := json.Unmarshal([]byte(`{"requests":[{"id":"i","status":"s","kind":"k"}]}`), &reqs); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(reqs.Requests, []RoomRequestSummary{{ID: "i", Status: "s", Kind: "k"}}) {
		t.Fatalf("requests: %+v", reqs)
	}
	var wait WaitRoomResponse
	if err := json.Unmarshal([]byte(`{"watcher":{"poll_state":"p"},"waiting":["a"]}`), &wait); err != nil {
		t.Fatal(err)
	}
	if wait.Watcher == nil || wait.Watcher.PollState != "p" || !reflect.DeepEqual(wait.Waiting, []string{"a"}) {
		t.Fatalf("wait: %+v", wait)
	}
	var turns RelayClaimResponse
	if err := json.Unmarshal([]byte(`{"turns":[{"turn_id":7,"room":"r"}]}`), &turns); err != nil {
		t.Fatal(err)
	}
	if len(turns.Turns) != 1 || turns.Turns[0].Room != "r" {
		t.Fatalf("turns: %+v", turns)
	}
	var mem FleetMemorySearchResponse
	if err := json.Unmarshal([]byte(`{"results":[{"id":"i","score":0.25}]}`), &mem); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mem.Results, []FleetMemoryHit{{ID: "i", Score: 0.25}}) {
		t.Fatalf("memory: %+v", mem)
	}
}

func TestErrorBodyAndMeta(t *testing.T) {
	var e ErrorBody
	if err := json.Unmarshal([]byte(`{"error":"nope","hint":"try again"}`), &e); err != nil {
		t.Fatal(err)
	}
	if e != (ErrorBody{Error: "nope", Hint: "try again"}) {
		t.Fatalf("error body: %+v", e)
	}

	got, err := json.Marshal(Meta{ContractVersion: ContractVersion, ServerVersion: "1.2.3", Mode: "standalone", Capabilities: []string{"bus", "rooms"}})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"contract_version":"1.10","server_version":"1.2.3","mode":"standalone","capabilities":["bus","rooms"]}`
	if string(got) != want {
		t.Fatalf("meta JSON\n got: %s\nwant: %s", got, want)
	}
}

// TestRoutes pins every route path to the literal the client called before the
// paths became constants.
func TestRoutes(t *testing.T) {
	for want, got := range map[string]string{
		"/v1/meta":                  RouteMeta,
		"/v1/events":                RouteEvents,
		"/v1/fleet-events/stream":   RouteFleetEventsStream,
		"/v1/fleet/index":           RouteFleetIndex,
		"/v1/bus/messages":          RouteBusMessages,
		"/v1/bus/claim":             RouteBusClaim,
		"/v1/bus/complete":          RouteBusComplete,
		"/v1/bus/release":           RouteBusRelease,
		"/v1/bus/read":              RouteBusRead,
		"/v1/rooms":                 RouteRooms,
		"/v1/rooms/listed":          RouteRoomsListed,
		"/v1/rooms/seats/take":      RouteRoomsSeatsTake,
		"/v1/rooms/seats/accept":    RouteRoomsAccept,
		"/v1/rooms/seats/invites":   RouteRoomsSeatInvites,
		"/v1/rooms/relay/started":   RouteRoomsRelayStarted,
		"/v1/rooms/read":            RouteRoomsRead,
		"/v1/rooms/post":            RouteRoomsPost,
		"/v1/rooms/brief":           RouteRoomsBrief,
		"/v1/rooms/join":            RouteRoomsJoin,
		"/v1/rooms/leave":           RouteRoomsLeave,
		"/v1/rooms/pass":            RouteRoomsPass,
		"/v1/rooms/busy":            RouteRoomsBusy,
		"/v1/rooms/pin":             RouteRoomsPin,
		"/v1/rooms/request":         RouteRoomsRequest,
		"/v1/rooms/requests":        RouteRoomsRequests,
		"/v1/rooms/request/confirm": RouteRoomsRequestConfirm,
		"/v1/rooms/react":           RouteRoomsReact,
		"/v1/rooms/wait":            RouteRoomsWait,
		"/v1/rooms/relay/claim":     RouteRoomsRelayClaim,
		"/v1/rooms/relay/done":      RouteRoomsRelayDone,
		"/v1/rooms/owner":           RouteRoomsOwner,
		"/messages":                 RoomsMessagesSuffix,
		"/v1/memory":                RouteMemory,
		"/v1/memory/search":         RouteMemorySearch,
		"/v1/session":               RouteSession,
		"/v1/fleet/nodes":           RouteFleetNodes,
		"/v1/approvals":             RouteApprovals,
		"/approve":                  ApprovalsApproveSuffix,
		"/deny":                     ApprovalsDenySuffix,
		"/status":                   ApprovalsStatusSuffix,
		"/v1/approval-enrolments":   RouteApprovalEnrolments,
		"/complete":                 EnrolmentsCompleteSuffix,
	} {
		if got != want {
			t.Errorf("route = %q, want %q", got, want)
		}
	}
	if ContractVersion != "1.10" {
		t.Errorf("ContractVersion = %q, want 1.10", ContractVersion)
	}
}

func fullInventory() NodeInventory {
	return NodeInventory{
		Version: 1, MachineID: "m1", OpskitVersion: "v0.1.0", Commit: "0123456789ab", OS: "linux", Arch: "amd64",
		UpdateCheck: &InventoryUpdateCheck{CheckedAt: "2026-01-02T03:00:00Z", CurrentVersion: "v0.1.0", LatestVersion: "v0.2.0", UpdateAvailable: true},
		Overlays:    []OverlayInventory{{Name: "team", Enabled: true, Exists: true, HeadCommit: "abc1234"}},
		Repos:       []RepoInventory{{Slug: "example-repo", Projection: "claude", Exists: true}},
		CollectedAt: "2026-01-02T03:04:05Z",
	}
}

func fullDoctor() *DoctorSummary {
	return &DoctorSummary{
		SchemaVersion: 1, GeneratedAt: "2026-01-02T03:04:00Z",
		Summary: DoctorCounts{Total: 2, Pass: 1, Warn: 1},
		Checks:  []DoctorCheck{{ID: "cockpit.contract", Status: DoctorStatusPass, Mechanism: MechanismLive}, {ID: "cockpit.stream", Status: DoctorStatusWarn, Mechanism: MechanismArmed}},
	}
}

// TestMetaForms pins the two forms of Meta: an unauthenticated caller gets
// only contract_version and mode, the read tier or a human session gets the
// full object, and each form decodes back into the same Meta.
func TestMetaForms(t *testing.T) {
	const (
		unauth = `{"contract_version":"1.1","mode":"fleet"}`
		full   = `{"contract_version":"1.1","server_version":"0.3.0","mode":"fleet","capabilities":["bus","fleet.nodes"]}`
	)
	var u, f Meta
	if err := json.Unmarshal([]byte(unauth), &u); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(full), &f); err != nil {
		t.Fatal(err)
	}
	if u.ServerVersion != "" || u.Capabilities != nil || u.ContractVersion != "1.1" || u.Mode != MetaModeFleet {
		t.Fatalf("unauthenticated form decoded as %+v", u)
	}
	if f.ServerVersion != "0.3.0" || !reflect.DeepEqual(f.Capabilities, []string{CapabilityBus, CapabilityFleetNodes}) {
		t.Fatalf("full form decoded as %+v", f)
	}
	for want, m := range map[string]Meta{unauth: u, full: f} {
		got, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("round trip\n got: %s\nwant: %s", got, want)
		}
	}
}

// TestNodeMissingParts pins that a Node is representable without a doctor
// summary and without a label (the UI then shows the machine id alone), and
// that those absences decode to nil and "", not to zero-valued objects.
func TestNodeMissingParts(t *testing.T) {
	const raw = `{"machine_id":"m1","last_seen":"2026-01-02T03:05:00Z","inventory_received_at":"2026-01-02T03:04:06Z","inventory":{"version":1,"os":"linux","arch":"amd64","collected_at":"2026-01-02T03:04:05Z"}}`
	var n Node
	if err := json.Unmarshal([]byte(raw), &n); err != nil {
		t.Fatal(err)
	}
	if n.Label != "" || n.Doctor != nil || n.Inventory == nil || n.Inventory.OS != "linux" {
		t.Fatalf("decoded %+v", n)
	}
	got, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != raw {
		t.Fatalf("round trip\n got: %s\nwant: %s", got, raw)
	}
	var list NodeListResponse
	if err := json.Unmarshal([]byte(`{"nodes":[`+raw+`,{"machine_id":"m2","label":"b","last_seen":"x"}]}`), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Nodes) != 2 || list.Nodes[1].Label != "b" || list.Nodes[1].Inventory != nil {
		t.Fatalf("list decoded %+v", list)
	}
}

// jsonKeys returns the JSON key of every field of the struct type of v.
func jsonKeys(t *testing.T, v any) []string {
	t.Helper()
	var keys []string
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		key, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ",")
		keys = append(keys, key)
	}
	return keys
}

// TestMemoryEntryMatchesHit keeps MemoryEntry equal to FleetMemoryHit without
// its score and its truncated flag: the same keys in the same order.
func TestMemoryEntryMatchesHit(t *testing.T) {
	var want []string
	for _, k := range jsonKeys(t, FleetMemoryHit{}) {
		if k != "score" && k != "truncated" {
			want = append(want, k)
		}
	}
	if got := jsonKeys(t, MemoryEntry{}); !reflect.DeepEqual(got, want) {
		t.Fatalf("MemoryEntry keys\n got: %v\nwant: %v", got, want)
	}
}

// TestPushedInventoryHasNoPaths pins the privacy boundary of the pushed
// inventory: no JSON key anywhere in it can carry a local path, and the
// doctor summary has no free-text message.
func TestPushedInventoryHasNoPaths(t *testing.T) {
	for _, v := range []any{NodeInventory{}, OverlayInventory{}, RepoInventory{}, InventoryUpdateCheck{}, DoctorSummary{}, DoctorCheck{}, DoctorCounts{}, NodePushRequest{}, Node{}} {
		for _, k := range jsonKeys(t, v) {
			switch k {
			case "path", "root", "dir", "message", "hint", "details", "error":
				t.Errorf("%T has JSON key %q, which can carry local paths or free text", v, k)
			}
		}
	}
}

// TestIntervals pins the two timing constants and the rules built on them.
func TestIntervals(t *testing.T) {
	if InventoryMaxPushInterval != time.Hour {
		t.Errorf("InventoryMaxPushInterval = %v, want 1h", InventoryMaxPushInterval)
	}
	if StreamPingInterval != 25*time.Second {
		t.Errorf("StreamPingInterval = %v, want 25s", StreamPingInterval)
	}
}

// TestV2Constants pins the string values of the V2 handshake, stream and
// doctor vocabularies, which a server and a client must agree on.
func TestV2Constants(t *testing.T) {
	for _, c := range []struct{ want, got string }{
		{"fleet", MetaModeFleet}, {"local", MetaModeLocal},
		{"bus", CapabilityBus}, {"memory", CapabilityMemory}, {"memory.search.fts", CapabilityMemorySearchFTS},
		{"stream.typed", CapabilityStreamTyped}, {"fleet.nodes", CapabilityFleetNodes}, {"fleet.index", CapabilityFleetIndex}, {"rooms", CapabilityRooms},
		{"relay", StreamEventRelay}, {"fleet-index", StreamEventFleetIndex}, {"fleet-nodes", StreamEventFleetNodes}, {"bus", StreamEventBus},
		{"pass", DoctorStatusPass}, {"warn", DoctorStatusWarn}, {"fail", DoctorStatusFail}, {"skip", DoctorStatusSkip},
		{"absent", MechanismAbsent}, {"present-inert", MechanismPresentInert}, {"armed", MechanismArmed}, {"live", MechanismLive},
		{"cursor", QueryCursor},
		{"since_seq", QuerySinceSeq}, {"before_seq", QueryBeforeSeq},
		{"rooms.owner", CapabilityRoomsOwner}, {"rooms", StreamEventRooms}, {"owner", OwnerMention},
		{"t3", WakeKindT3}, {"poll", WakeKindPoll},
		{"open", RoomStatusOpen}, {"paused", RoomStatusPaused}, {"closed", RoomStatusClosed},
		{"closed", RoomStateClosed}, {"paused", RoomStatePaused}, {"waiting", RoomStateWaiting}, {"working", RoomStateWorking}, {"quiet", RoomStateQuiet},
		{"muted", SeatStateMuted}, {"working", SeatStateWorking}, {"waking", SeatStateWaking}, {"unreachable", SeatStateUnreachable}, {"empty", SeatStateEmpty}, {"idle", SeatStateIdle},
		{"daemon not answering", SeatDetailDaemonSilent}, {"not checking", SeatDetailNotChecking},
		{"queued", TurnQueued}, {"running", TurnRunning}, {"replied", TurnReplied}, {"silent", TurnSilent}, {"failed", TurnFailed}, {"skipped", TurnSkipped}, {"cancelled", TurnCancelled},
		{"mention", TurnTriggerMention}, {"owner", TurnTriggerOwner},
		{"owner", MessageKindOwner}, {"seat", MessageKindSeat}, {"system", MessageKindSystem},
		{"open", AskOpen}, {"answered", AskAnswered}, {"dismissed", AskDismissed},
		{"ask", PromptAsk}, {"failed", PromptFailed}, {"budget", PromptBudget},
		{"join", RequestKindJoin}, {"create", RequestKindCreate},
		{"pending", RequestStatusPending}, {"approved", RequestStatusApproved}, {"denied", RequestStatusDenied}, {"expired", RequestStatusExpired},
		{"create", RoomOwnerCreate}, {"add_member", RoomOwnerAddMember}, {"remove_member", RoomOwnerRemoveMember}, {"send", RoomOwnerSend},
		{"force_turn", RoomOwnerForceTurn}, {"pause", RoomOwnerPause}, {"close", RoomOwnerClose}, {"mute", RoomOwnerMute},
		{"delete_seat", RoomOwnerDeleteSeat}, {"set_budget", RoomOwnerSetBudget}, {"dismiss", RoomOwnerDismiss},
		{"confirm_request", RoomOwnerConfirmRequest}, {"deny_request", RoomOwnerDenyRequest},
		{"rooms.invites", CapabilityRoomsInvites}, {"invite", RequestKindInvite},
		{"invite", RoomOwnerInvite}, {"show_invite", RoomOwnerShowInvite}, {"revoke_invite", RoomOwnerRevokeInvite}, {"set_lead", RoomOwnerSetLead},
		{"pending", InvitePending}, {"open", InviteOpen}, {"accepted", InviteAccepted}, {"expired", InviteExpired}, {"revoked", InviteRevoked},
		{"waiting", StartWaiting}, {"starting", StartStarting}, {"started", StartStarted}, {"failed", StartFailed},
		{"rooms.discussion", CapabilityRoomsDiscussion}, {"rooms.alias", CapabilityRoomsAlias}, {"rooms.all", CapabilityRoomsAll},
		{"discuss", RoomOwnerDiscuss}, {"set_alias", RoomOwnerSetAlias}, {"all", AllMention}, {"here", HereMention},
		{"time", DiscussionEndedTime}, {"away", DiscussionEndedAway}, {"turns", DiscussionEndedTurns},
		{"off", DiscussionEndedOff}, {"paused", DiscussionEndedPaused}, {"closed", DiscussionEndedClosed},
		{"approvals", CapabilityApprovals}, {"approvals", StreamEventApprovals}, {"machine_id", QueryMachineID}, {"state", QueryState},
		{"pending", ApprovalStatePending}, {"approved", ApprovalStateApproved}, {"denied", ApprovalStateDenied},
		{"applied", ApprovalStateApplied}, {"consumed", ApprovalStateConsumed}, {"expired", ApprovalStateExpired}, {"rejected", ApprovalStateRejected},
		{"person", ApprovalByPerson}, {"machine", ApprovalByMachine}, {"time", ApprovalByTime},
		{"pending", ApprovalListPending}, {"decided", ApprovalListDecided}, {"all", ApprovalListAll},
		{"open", EnrolmentOpen}, {"completed", EnrolmentCompleted}, {"expired", EnrolmentExpired},
	} {
		if c.got != c.want {
			t.Errorf("constant = %q, want %q", c.got, c.want)
		}
	}
}

// TestStreamEventDataIgnoresUnknownKeys pins that a consumer reads the id and
// ignores any other key of a wake event's data object.
func TestStreamEventDataIgnoresUnknownKeys(t *testing.T) {
	var d StreamEventData
	if err := json.Unmarshal([]byte(`{"id":"r1","future":{"x":1}}`), &d); err != nil || d.ID != "r1" {
		t.Fatalf("decoded %+v, err %v", d, err)
	}
}

// TestRoomOwnerRequestKeysAreSorted pins the rule of the package comment for a
// request body: fields are declared in sorted JSON-key order.
func TestRoomOwnerRequestKeysAreSorted(t *testing.T) {
	keys := jsonKeys(t, RoomOwnerRequest{})
	if len(keys) < 10 {
		t.Fatalf("keys = %v", keys)
	}
	for i := 1; i < len(keys); i++ {
		if keys[i-1] >= keys[i] {
			t.Errorf("key %q is declared before %q: request fields are in sorted key order", keys[i-1], keys[i])
		}
	}
}

// TestRoomOwnerActionsAreDistinct: nineteen actions (four of contract 1.7, two
// of 1.8), each its own path segment.
func TestRoomOwnerActionsAreDistinct(t *testing.T) {
	actions := []string{RoomOwnerCreate, RoomOwnerAddMember, RoomOwnerRemoveMember, RoomOwnerSend, RoomOwnerForceTurn,
		RoomOwnerPause, RoomOwnerClose, RoomOwnerMute, RoomOwnerDeleteSeat, RoomOwnerSetBudget, RoomOwnerDismiss,
		RoomOwnerConfirmRequest, RoomOwnerDenyRequest,
		RoomOwnerInvite, RoomOwnerShowInvite, RoomOwnerRevokeInvite, RoomOwnerSetLead,
		RoomOwnerDiscuss, RoomOwnerSetAlias}
	seen := map[string]bool{}
	for _, a := range actions {
		if a == "" || strings.ContainsAny(a, "/? ") || seen[a] {
			t.Errorf("owner action %q is empty, not a path segment, or repeated", a)
		}
		seen[a] = true
	}
	if len(actions) != 19 {
		t.Errorf("%d owner actions, want 19", len(actions))
	}
}

func TestReservedHandles(t *testing.T) {
	for _, h := range []string{OwnerMention, "all", "here", "you"} {
		if !ReservedHandle(h) {
			t.Errorf("%q must be reserved", h)
		}
	}
	for _, h := range []string{"", "owners", "you-2", "You", "alpha"} {
		if ReservedHandle(h) {
			t.Errorf("%q must not be reserved", h)
		}
	}
}

// TestAliasPassesFor pins the alias rule of contract 1.8: a reserved handle, or
// another seat's handle, alone or followed by "-" and more; the longest such
// handle wins; anything else passes for nothing.
func TestAliasPassesFor(t *testing.T) {
	others := []string{"claude", "claude-ops", "rev", ""}
	for alias, want := range map[string]string{
		"owner": OwnerMention, "owner-helper": OwnerMention, "all-hands": AllMention, "here-x": HereMention, "you-2": "you",
		"claude": "claude", "claude-2": "claude", "claude-ops": "claude-ops", "claude-ops-reviewer": "claude-ops",
		"rev-1":    "rev",
		"reviewer": "", "owners": "", "allx": "", "claudette": "", "my-claude": "", "": "", "-": "",
	} {
		if got := AliasPassesFor(alias, others); got != want {
			t.Errorf("AliasPassesFor(%q) = %q, want %q", alias, got, want)
		}
	}
	if got := AliasPassesFor("claude-2", nil); got != "" {
		t.Errorf("with no other seat, claude-2 passes for %q", got)
	}
}
