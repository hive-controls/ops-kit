package policy

import "testing"

// Every item a repository can ask for has its own sentence in the approval prompt.
func TestEveryWeakeningHasADescription(t *testing.T) {
	items := []string{WeakenAllowDirectMain, WeakenGitGateOff}
	for _, m := range ruleTable {
		if weakensWhenDisabled(m.ID) {
			items = append(items, weakenDisabledPrefix+m.ID)
		}
	}
	for _, it := range items {
		if _, ok := weakeningDescriptions[it]; !ok {
			t.Errorf("weakening %q has no description for opskit git-gate trust --policy", it)
		}
	}
}
