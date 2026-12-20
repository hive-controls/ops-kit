package policy_test

import (
	"slices"
	"testing"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// The gate tests judge their positive corpus against the rules a phone may approve; that list is the real one.
func TestPlainGatePhoneRulesAreApprovals(t *testing.T) {
	if got, want := policy.PlainPhoneRulesForTest, approvals.PhoneRules(); !slices.Equal(got, want) {
		t.Errorf("the gate tests' phone rules are %v, approvals.PhoneRules() is %v", got, want)
	}
}
