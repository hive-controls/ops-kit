package syncer

import (
	"testing"

	"github.com/hive-controls/ops-kit/internal/harness"
)

// TestPublicGuardEmptyOriginIsPrivate: a document no source stamped (Origin "") is private, so a
// new source added to the compiler without an origin is refused rather than published.
func TestPublicGuardEmptyOriginIsPrivate(t *testing.T) {
	g := &publicGuard{bundle: harness.IRBundle{Rules: []harness.RuleDoc{{Name: "new-source.md", Content: "Unstamped rule text.\n"}}}}

	found := map[string]bool{}
	g.addOrigin(found, "")
	if !found[originLabel("")] {
		t.Fatalf("an empty origin was treated as public: %v", found)
	}

	found = map[string]bool{}
	g.instructionSources(harness.PlannedChange{Mode: harness.ModeFile, NewContent: []byte("# Rules\n\nUnstamped rule text.\n")}, found)
	if !found[originLabel("")] {
		t.Fatalf("a rule with an empty origin was treated as public: %v", found)
	}

	found = map[string]bool{}
	g.addOrigin(found, harness.OriginKit)
	if len(found) != 0 {
		t.Fatalf("kit content was treated as private: %v", found)
	}
}
