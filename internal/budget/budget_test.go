package budget

import (
	"strings"
	"testing"
)

func TestBudgetNegativeControls(t *testing.T) {
	if _, err := CheckRules(nil); err == nil {
		t.Fatal("expected empty rules to fail")
	}
	if _, err := CheckSkillMetadata(nil); err == nil {
		t.Fatal("expected empty skills to fail")
	}

	// Build a rule exceeding 1,500 estimated tokens while keeping bytes around ~5,400.
	overTokens := strings.Repeat("a ", 1501)
	if EstimateTokens(overTokens) <= MaxCoreRuleTokens {
		t.Fatalf("test fixture did not exceed token cap: got %d", EstimateTokens(overTokens))
	}
	if _, err := CheckRules([]Item{{Name: "bloated.md", Text: overTokens}}); err == nil {
		t.Fatal("expected >1500 estimated tokens to fail rule budget")
	}

	// Build skill metadata exceeding 600 estimated tokens.
	overSkill := strings.Repeat("b ", 601)
	if _, err := CheckSkillMetadata([]Item{{Name: "bloated", Text: overSkill}}); err == nil {
		t.Fatal("expected >600 estimated tokens to fail skill metadata budget")
	}

	// Byte ceiling enforcement even if short tokens.
	overBytes := strings.Repeat("x", MaxCoreRuleBytes+1)
	if _, err := CheckRules([]Item{{Name: "wide.md", Text: overBytes}}); err == nil {
		t.Fatal("expected >5500 bytes to fail rule budget")
	}
}

func TestBudgetValidPasses(t *testing.T) {
	rules := []Item{{Name: "01.md", Text: "Read code before editing. Never commit secrets."}}
	rep, err := CheckRules(rules)
	if err != nil {
		t.Fatalf("CheckRules unexpected error: %v", err)
	}
	if rep.EstimatedTokens == 0 || rep.TotalBytes == 0 {
		t.Fatalf("expected non-zero report, got %+v", rep)
	}

	skills := []Item{{Name: "orient", Text: "orient: Load compact session context and repo orientation."}}
	if _, err := CheckSkillMetadata(skills); err != nil {
		t.Fatalf("CheckSkillMetadata unexpected error: %v", err)
	}
}

func TestCheckCoreMCPTools(t *testing.T) {
	if _, err := CheckCoreMCPTools([]byte(`{"tools":[]}`), 0); err == nil {
		t.Fatal("expected empty tool count to fail")
	}
	small := []byte(`{"tools":[{"name":"ops_context","description":"Get context","inputSchema":{"type":"object"}}]}`)
	rep, err := CheckCoreMCPTools(small, 1)
	if err != nil {
		t.Fatalf("expected small core tools schema to pass, got %v", err)
	}
	if rep.ItemCount != 1 || rep.TotalBytes != len(small) || rep.EstimatedTokens == 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	bloated := []byte(strings.Repeat(`{"name":"tool","description":"word word word"},`, 150))
	if _, err := CheckCoreMCPTools(bloated, 12); err == nil {
		t.Fatal("expected >MaxCoreMCPToolTokens payload to fail")
	}
}
