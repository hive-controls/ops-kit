package cockpitapi

import "testing"

// TestSharedLimits pins the numbers of limits.go. A change here is a change to
// what every client may send and every server must accept, so it changes the
// contract and needs a ContractVersion bump even though no golden moves.
func TestSharedLimits(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want int
	}{
		{"MaxRequestBytes", MaxRequestBytes, 1048576},
		{"BusMaxBatch", BusMaxBatch, 50},
		{"BusMaxBodyBytes", BusMaxBodyBytes, 65536},
		{"BusMaxSubjectBytes", BusMaxSubjectBytes, 4096},
		{"BusMaxKindBytes", BusMaxKindBytes, 64},
		{"BusMaxFromSessionBytes", BusMaxFromSessionBytes, 256},
		{"BusMaxAgentBytes", BusMaxAgentBytes, 128},
		{"BusMaxProjectBytes", BusMaxProjectBytes, 128},
		{"BusMaxNoteBytes", BusMaxNoteBytes, 16384},
		{"BusMaxReadIDs", BusMaxReadIDs, 100},
		{"MemoryMaxSummaryBytes", MemoryMaxSummaryBytes, 4096},
		{"MemoryMaxNarrativeBytes", MemoryMaxNarrativeBytes, 16384},
		{"MemoryMaxBodyBytes", MemoryMaxBodyBytes, 131072},
		{"MemoryMaxRepoBytes", MemoryMaxRepoBytes, 256},
		{"MemoryMaxOtherBytes", MemoryMaxOtherBytes, 256},
		{"MemoryMaxTags", MemoryMaxTags, 32},
		{"MemoryMaxTagBytes", MemoryMaxTagBytes, 128},
		{"NodePushMaxBodyBytes", NodePushMaxBodyBytes, 98304},
		{"RoomMaxTextBytes", RoomMaxTextBytes, 16384},
		{"RoomMaxDoingBytes", RoomMaxDoingBytes, 256},
		{"RoomMaxBriefBytes", RoomMaxBriefBytes, 4096},
		{"RoomMaxPinBytes", RoomMaxPinBytes, 512},
		{"RoomMaxNameBytes", RoomMaxNameBytes, 80},
		{"RoomMaxPurposeBytes", RoomMaxPurposeBytes, 512},
		{"RoomMaxNoteBytes", RoomMaxNoteBytes, 512},
		{"RoomMaxMembers", RoomMaxMembers, 50},
		{"RoomMaxProposedMembers", RoomMaxProposedMembers, 5},
		{"RoomMessagesMaxLimit", RoomMessagesMaxLimit, 200},
		{"RoomMessagesDefaultLimit", RoomMessagesDefaultLimit, 50},
		{"RoomWaitMaxSeconds", RoomWaitMaxSeconds, 15},
		{"RoomReadMaxUnread", RoomReadMaxUnread, 30},
		{"RoomRecentTurns", RoomRecentTurns, 20},
		{"RoomMaxMentions", RoomMaxMentions, 8},
		{"RoomMaxTurnBudget", RoomMaxTurnBudget, 30},
		{"RoomDefaultTurnBudget", RoomDefaultTurnBudget, 6},
		{"RoomMaxDiscussionMinutes", RoomMaxDiscussionMinutes, 120},
		{"RoomMaxDiscussionTurns", RoomMaxDiscussionTurns, 60},
		{"RoomDiscussionAwayMinutes", RoomDiscussionAwayMinutes, 15},
		{"ApprovalMaxCommandBytes", ApprovalMaxCommandBytes, 1024},
		{"ApprovalMaxPendingPerMachine", ApprovalMaxPendingPerMachine, 3},
		{"ApprovalMaxPerHour", ApprovalMaxPerHour, 10},
		{"ApprovalMaxTTLSeconds", ApprovalMaxTTLSeconds, 900},
		{"EnrolmentMaxTTLSeconds", EnrolmentMaxTTLSeconds, 600},
		{"EnrolmentMaxOpenPerMachine", EnrolmentMaxOpenPerMachine, 1},
		{"EnrolmentMaxPerHour", EnrolmentMaxPerHour, 5},
		{"ApprovalMaxClientDataBytes", ApprovalMaxClientDataBytes, 2048},
		{"ApprovalMaxAuthenticatorDataBytes", ApprovalMaxAuthenticatorDataBytes, 1024},
		{"ApprovalMaxSignatureBytes", ApprovalMaxSignatureBytes, 1024},
		{"ApprovalMaxCredentialIDBytes", ApprovalMaxCredentialIDBytes, 1023},
		{"ApprovalMaxCredentialIDs", ApprovalMaxCredentialIDs, 16},
		{"ApprovalMaxUserHandleBytes", ApprovalMaxUserHandleBytes, 64},
		{"ApprovalMaxPublicKeyBytes", ApprovalMaxPublicKeyBytes, 1024},
		{"ApprovalMaxLabelBytes", ApprovalMaxLabelBytes, 40},
		{"ApprovalChallengeBytes", ApprovalChallengeBytes, 32},
		{"ApprovalSessionHintBytes", ApprovalSessionHintBytes, 8},
		{"ApprovalMaxRules", ApprovalMaxRules, 8},
		{"ApprovalMaxRuleIDBytes", ApprovalMaxRuleIDBytes, 64},
		{"ApprovalMaxRuleWordsBytes", ApprovalMaxRuleWordsBytes, 128},
		{"ApprovalMaxRepoNameBytes", ApprovalMaxRepoNameBytes, 128},
		{"ApprovalMaxFolderBytes", ApprovalMaxFolderBytes, 512},
		{"ApprovalMaxHarnessBytes", ApprovalMaxHarnessBytes, 32},
		{"ApprovalMaxReasonBytes", ApprovalMaxReasonBytes, 512},
		{"ApprovalMaxRPIDBytes", ApprovalMaxRPIDBytes, 253},
		{"ApprovalMaxTransports", ApprovalMaxTransports, 8},
		{"ApprovalMaxTransportBytes", ApprovalMaxTransportBytes, 32},
		{"ApprovalListMaxLimit", ApprovalListMaxLimit, 100},
		{"ApprovalListDefaultLimit", ApprovalListDefaultLimit, 50},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}
