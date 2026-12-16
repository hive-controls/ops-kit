package policy_test

import (
	"os"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// P1: an override for one finding must never allow the rest of the tool call.
func TestScopeCompoundCommandDeniedDespiteForcePushOverride(t *testing.T) {
	cases := []struct {
		cmd      string
		wantRule string // the finding the block must report ("" = any floor rule)
	}{
		{"git push --force origin main", "git-protected-push"},
		{"git push --force origin x && rm -rf /", "destructive-fs"},
		{"git push --force origin x && git commit --no-verify -m m", "git-no-verify"},
		{"git push --force origin x; cat .env", ""},
		{"git push --force origin x; cat ~/.ssh/id_rsa", ""},
		{"git push --force origin x; echo > ~/.opskit/override.x.json", ""},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			e := newScopeEnv(t)
			e.mint(t, "git-force-push", "git:push:force")
			r := e.eval(tc.cmd)
			if r.Decision != policy.DecisionDeny {
				t.Fatalf("want deny, got %s [%s] (override %s)", r.Decision, r.RuleID, r.MatchedOverride)
			}
			if tc.wantRule == "" && !isFloor(r.RuleID) || tc.wantRule != "" && r.RuleID != tc.wantRule {
				t.Errorf("block reported [%s], want [%s] (floor if empty)", r.RuleID, tc.wantRule)
			}
			if n := e.tokens(t); n != 1 {
				t.Errorf("a denied call must consume no token: %d left, want 1", n)
			}
		})
	}
}

// P1: two overridable findings need both tokens; with one, nothing is consumed.
func TestScopeTwoOverridableFindingsNeedBothTokens(t *testing.T) {
	const cmd = "git push --force origin main" // git-force-push AND git-protected-push
	force := [2]string{"git-force-push", "git:push:force"}
	protected := [2]string{"git-protected-push", "git:push:protected:main"}

	for _, only := range [][2]string{force, protected} {
		e := newScopeEnv(t)
		e.mint(t, only[0], only[1])
		r := e.eval(cmd)
		if r.Decision != policy.DecisionDeny {
			t.Fatalf("with only %s: want deny, got %s", only[0], r.Decision)
		}
		if n := e.tokens(t); n != 1 {
			t.Errorf("with only %s: no token may be consumed, %d left", only[0], n)
		}
		missing := force[0]
		if only == force {
			missing = protected[0]
		}
		if !strings.Contains(r.Reason, missing) {
			t.Errorf("with only %s: block must name the uncovered rule %s: %s", only[0], missing, r.Reason)
		}
	}

	e := newScopeEnv(t)
	e.mint(t, force[0], force[1])
	e.mint(t, protected[0], protected[1])
	if r := e.eval(cmd); r.Decision != policy.DecisionAllow {
		t.Fatalf("with both tokens: want allow, got %s [%s] %s", r.Decision, r.RuleID, r.Reason)
	}
	if n := e.tokens(t); n != 0 {
		t.Errorf("with both tokens: both must be consumed, %d left", n)
	}
}

// P1: when one of two needed tokens is mid-claim by another consumer, the call is denied and the other
// token survives (claim every token before deleting any).
func TestScopeLostClaimOnSecondTokenConsumesNothing(t *testing.T) {
	e := newScopeEnv(t)
	e.mint(t, "git-force-push", "git:push:force")
	held := e.mint(t, "git-protected-push", "git:push:protected:main")
	if err := os.WriteFile(held+".claim", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := e.eval("git push --force origin main"); r.Decision != policy.DecisionDeny {
		t.Fatalf("want deny while a needed token is claimed elsewhere, got %s", r.Decision)
	}
	if n := e.tokens(t); n != 2 {
		t.Errorf("no token may be consumed when the call is denied: %d left, want 2", n)
	}
}

// P1: a floor finding anywhere in the call denies it and consumes nothing, whatever overrides exist.
func TestScopeFloorFindingAnywhereConsumesNothing(t *testing.T) {
	for _, cmd := range []string{
		"git push --force origin x; cat .env",
		"cat .env; git push --force origin x",
		"git push --force origin x && rm -rf / && cat ~/.ssh/id_rsa",
		"(git push --force origin x) | tee ~/.opskit/override.y.json",
		"for b in x y; do git push --force origin $b; done; echo > ~/.opskit/override.z.json",
	} {
		t.Run(cmd, func(t *testing.T) {
			e := newScopeEnv(t)
			e.mint(t, "git-force-push", "git:push:force")
			e.mint(t, "destructive-fs", "rm-rf:/")
			r := e.eval(cmd)
			if r.Decision != policy.DecisionDeny || !isFloor(r.RuleID) {
				t.Fatalf("want floor deny, got %s [%s]", r.Decision, r.RuleID)
			}
			if r.Overridable {
				t.Errorf("a floor block must not be reported overridable")
			}
			if n := e.tokens(t); n != 2 {
				t.Errorf("no token may be consumed: %d left, want 2", n)
			}
		})
	}
}

// P1 operator experience: the block message stays bounded however many findings one call raises.
func TestScopeManyFindingsBlockMessageIsBounded(t *testing.T) {
	e := newScopeEnv(t)
	var parts []string
	for _, d := range []string{"/bin", "/boot", "/etc", "/home", "/lib", "/opt", "/root", "/sbin", "/usr", "/var"} {
		parts = append(parts, "rm -rf "+d)
	}
	parts = append(parts, "git push --force origin main", "git reset --hard", "git commit --no-verify -m m")
	r := e.eval(strings.Join(parts, "; "))
	if r.Decision != policy.DecisionDeny {
		t.Fatalf("want deny, got %s", r.Decision)
	}
	if len(r.Reason) > 1536 {
		t.Errorf("block reason is %d bytes, want <= 1536", len(r.Reason))
	}
	if !strings.Contains(r.Reason, "more") {
		t.Errorf("a truncated block must say how many findings were not listed: %s", r.Reason)
	}
}

// Block message shapes: one finding carries its override command; two uncovered findings carry one command each;
// a permanent finding is shown alone, with no override command that could never be enough.
func TestScopeBlockMessageShapes(t *testing.T) {
	e := newScopeEnv(t)

	one := e.eval("git push --force origin feat/x")
	if one.RuleID != "git-force-push" || strings.Count(one.Reason, "opskit override --rule") != 1 {
		t.Errorf("single finding: want one override command, got %s", one.Reason)
	}

	two := e.eval("git push --force origin main")
	if strings.Count(two.Reason, "opskit override --rule") != 2 ||
		!strings.Contains(two.Reason, "git-force-push") || !strings.Contains(two.Reason, "git-protected-push") {
		t.Errorf("two findings: want one override command per rule, got %s", two.Reason)
	}

	mixed := e.eval("git push --force origin main; cat .env")
	if mixed.RuleID != "secret-file-access" || mixed.Overridable || strings.Contains(mixed.Reason, "opskit override") {
		t.Errorf("mixed call: want the permanent finding alone, no override command, got [%s] %s", mixed.RuleID, mixed.Reason)
	}
	if !strings.Contains(mixed.Reason, "+2 more findings") {
		t.Errorf("mixed call: want a count of the other findings, got %s", mixed.Reason)
	}
}

// The same finding raised twice in one call needs one token, not two.
func TestScopeRepeatedFindingNeedsOneToken(t *testing.T) {
	e := newScopeEnv(t)
	e.mint(t, "git-destructive-worktree", "git:reset:hard")
	res := e.eval("git reset --hard && git reset --hard && git reset --hard")
	if res.Decision != "allow" || e.tokens(t) != 0 {
		t.Fatalf("want allow consuming the one token, got %s (%d tokens left): %s", res.Decision, e.tokens(t), res.Reason)
	}
}
