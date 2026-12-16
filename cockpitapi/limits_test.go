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
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", c.name, c.got, c.want)
		}
	}
}
