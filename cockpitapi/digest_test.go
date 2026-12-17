package cockpitapi

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The golden files in testdata pin the wire format. Changing any of them
// changes the digest below, so the change shows up in review next to the
// contract version it belongs to.
const (
	recordedContractVersion = "1.6"
	recordedGoldenDigest    = "112f48e236347c40f964f549a8a02c17bca64967d31864e57b40f59ba21e7663"
)

func TestGoldensMatchRecordedDigest(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.golden"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no golden files found (err=%v)", err)
	}
	h := sha256.New()
	for _, f := range files { // Glob returns files in lexical order
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		h.Write([]byte(filepath.Base(f) + "\n" + strings.ReplaceAll(string(raw), "\r\n", "\n")))
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != recordedGoldenDigest || recordedContractVersion != ContractVersion {
		t.Fatalf("goldens or ContractVersion changed without updating the recorded pair.\n"+
			"golden digest: %s (recorded %s)\ncontract version: %s (recorded %s)\n"+
			"A wire change needs a ContractVersion bump; then record both values here.",
			got, recordedGoldenDigest, ContractVersion, recordedContractVersion)
	}
}
