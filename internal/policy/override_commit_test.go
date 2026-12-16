package policy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

func commitNeed(action, scope string) OverrideNeed {
	return OverrideNeed{RuleID: "destructive-fs", ActionKey: action, ScopeRoot: scope}
}

func mintCommit(t testing.TB, dir, scope, action string) {
	t.Helper()
	if _, _, err := CreateOverride(dir, "destructive-fs", action, scope, "test", 10*time.Minute, time.Time{}); err != nil {
		t.Fatal(err)
	}
}

// Every consumer claims in ascending token-key order, whatever order its findings came in: two consumers of the
// same set listed in opposite orders must not each hold one claim the other needs.
func TestCommitClaimsInGlobalKeyOrder(t *testing.T) {
	for _, order := range [][]string{{"a", "b", "c"}, {"c", "b", "a"}, {"b", "c", "a"}} {
		dir, scope := t.TempDir(), t.TempDir()
		needs := make([]OverrideNeed, len(order))
		for i, a := range order {
			mintCommit(t, dir, scope, a)
			needs[i] = commitNeed(a, scope)
		}
		cands, _ := scanTokens(dir, time.Now().UTC())
		pathKey := map[string]string{}
		for k, cs := range cands {
			pathKey[cs[0].path] = k
		}
		p, missing := CheckOverrides(dir, needs)
		if len(missing) != 0 {
			t.Fatalf("missing %v", missing)
		}
		var claimed []string
		p.hooks.beforeClaim = func(path string) { claimed = append(claimed, pathKey[path]) }
		if _, err := p.Commit(); err != nil {
			t.Fatal(err)
		}
		if len(claimed) != len(order) || !sort.StringsAreSorted(claimed) {
			t.Fatalf("order %v: claims taken in key order %q, want ascending", order, claimed)
		}
	}
}

// A hand-built Pending in finding order is still claimed in key order.
func TestCommitSortsHandBuiltPending(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	mintCommit(t, dir, scope, "a")
	mintCommit(t, dir, scope, "b")
	cands, _ := scanTokens(dir, time.Now().UTC())
	ka := tokenKey("destructive-fs", ActionDigest("destructive-fs", "a", scope))
	kb := tokenKey("destructive-fs", ActionDigest("destructive-fs", "b", scope))
	pathKey := map[string]string{cands[ka][0].path: ka, cands[kb][0].path: kb}
	hi, lo := ka, kb
	if lo > hi {
		hi, lo = lo, hi
	}
	need := map[string]OverrideNeed{ka: commitNeed("a", scope), kb: commitNeed("b", scope)}
	p := Pending{dir: dir, needs: []OverrideNeed{need[hi], need[lo]}, keys: []string{hi, lo}}
	var got []string
	p.hooks.beforeClaim = func(path string) { got = append(got, pathKey[path]) }
	if _, err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != lo || got[1] != hi {
		t.Fatalf("claim order %q, want ascending [%q %q]", got, lo, hi)
	}
}

// Two consumers of {a,b} and {b,a} racing for one token each: exactly one may win, and with a global claim
// order one always does (no livelock where both lose). 200 rounds, goroutines.
func TestCommitOppositeOrdersNeverBothLose(t *testing.T) {
	const rounds = 200
	bothLost := 0
	for r := 0; r < rounds; r++ {
		dir, scope := t.TempDir(), t.TempDir()
		mintCommit(t, dir, scope, "a")
		mintCommit(t, dir, scope, "b")
		sets := [][]string{{"a", "b"}, {"b", "a"}}
		wins := make([]bool, len(sets))
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i, set := range sets {
			wg.Add(1)
			go func(i int, set []string) {
				defer wg.Done()
				<-start
				needs := []OverrideNeed{commitNeed(set[0], scope), commitNeed(set[1], scope)}
				p, missing := CheckOverrides(dir, needs)
				if len(missing) > 0 {
					return
				}
				_, err := p.Commit()
				wins[i] = err == nil
			}(i, set)
		}
		close(start)
		wg.Wait()
		switch {
		case wins[0] && wins[1]:
			t.Fatalf("round %d: both consumers allowed with one token each", r)
		case !wins[0] && !wins[1]:
			bothLost++
		}
	}
	// A loser that read the tokens after the winner deleted them reports them missing, which is correct; both
	// losing needs each to hold a claim the other wants, which a global order rules out. Allow the Windows
	// pending-delete window a small margin.
	if bothLost > rounds/20 {
		t.Fatalf("%d/%d rounds denied both consumers", bothLost, rounds)
	}
}

// Windows refuses to create a claim whose name is still pending delete ("Access is denied"). That means another
// consumer holds or just released it: try the next token, never fail the whole commit with a raw OS error.
func TestCommitClaimPermissionDeniedTriesNextToken(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	mintCommit(t, dir, scope, "a")
	mintCommit(t, dir, scope, "a")
	p, _ := CheckOverrides(dir, []OverrideNeed{commitNeed("a", scope)})
	calls := 0
	p.hooks.claimErr = func(path string) error {
		calls++
		if calls == 1 {
			return &fs.PathError{Op: "open", Path: path + claimSuffix, Err: fs.ErrPermission}
		}
		return nil
	}
	ids, err := p.Commit()
	if err != nil || len(ids) != 1 {
		t.Fatalf("commit with two tokens: ids=%v err=%v", ids, err)
	}

	// Injected permission error on every claim: unavailable, nothing consumed, no path in the message.
	dir2, scope2 := t.TempDir(), t.TempDir()
	mintCommit(t, dir2, scope2, "a")
	p2, _ := CheckOverrides(dir2, []OverrideNeed{commitNeed("a", scope2)})
	p2.hooks.claimErr = func(path string) error {
		return &fs.PathError{Op: "open", Path: path + claimSuffix, Err: fs.ErrPermission}
	}
	if _, err := p2.Commit(); !errors.Is(err, ErrOverrideUnavailable) {
		t.Fatalf("permission-denied claim: got %v, want ErrOverrideUnavailable", err)
	}
	if n := countTokens(t, dir2); n != 1 {
		t.Fatalf("permission-denied claim consumed a token: %d left", n)
	}
}

// Any other claim error fails the commit, and its text carries no absolute path.
func TestCommitErrorsCarryNoPath(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	mintCommit(t, dir, scope, "a")
	p, _ := CheckOverrides(dir, []OverrideNeed{commitNeed("a", scope)})
	p.hooks.claimErr = func(path string) error {
		return &fs.PathError{Op: "open", Path: path + claimSuffix, Err: errors.New("disk on fire")}
	}
	_, err := p.Commit()
	if err == nil {
		t.Fatal("want an error")
	}
	if strings.Contains(err.Error(), filepath.ToSlash(dir)) || strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "override.") {
		t.Fatalf("error text leaks a path: %v", err)
	}
	if !strings.Contains(err.Error(), "disk on fire") {
		t.Fatalf("error text lost the cause: %v", err)
	}
}

func countTokens(t *testing.T, dir string) int {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range es {
		if strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n
}
