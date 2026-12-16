package formats

import (
	"strings"
	"testing"
)

// IsServerIDShape is the one definition of the shape the Cockpit accepts for an
// identifier; SafeID and cockpit.ValidMachineID build on it.
func TestIsServerIDShapeIsTheSharedDefinition(t *testing.T) {
	for _, ok := range []string{"a", "mac-1", "A.b_c:d@e+f~g-h", "-leading-hyphen", ".", "..", strings.Repeat("a", 128)} {
		if !IsServerIDShape(ok) {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "a b", "a/b", "é", "a\n", strings.Repeat("a", 129)} {
		if IsServerIDShape(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	// SafeID adds the kit's own refusals on top of the shape.
	for _, id := range []string{"-x", ".", "..", "a b", "a/b", ""} {
		if SafeID(id) == nil {
			t.Errorf("SafeID accepted %q", id)
		}
	}
}
