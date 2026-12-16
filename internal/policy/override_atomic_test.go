package policy

import (
	"errors"
	"io/fs"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func claimFiles(t testing.TB, dir string) int {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "override.*"+claimSuffix))
	if err != nil {
		t.Fatal(err)
	}
	return len(m)
}

// An error while claiming the third of three needed tokens leaves all three in place, with no claim file kept:
// nothing is consumed until every claim is held.
func TestCommitErrorOnLaterClaimConsumesNothing(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	needs := make([]OverrideNeed, 0, 3)
	for _, a := range []string{"a", "b", "c"} {
		mintCommit(t, dir, scope, a)
		needs = append(needs, commitNeed(a, scope))
	}
	p, missing := CheckOverrides(dir, needs)
	if len(missing) != 0 {
		t.Fatalf("missing %v", missing)
	}
	calls := 0
	p.hooks.claimErr = func(path string) error {
		calls++
		if calls == 3 {
			return &fs.PathError{Op: "open", Path: path + claimSuffix, Err: errors.New("disk on fire")}
		}
		return nil
	}
	if ids, err := p.Commit(); err == nil || len(ids) != 0 {
		t.Fatalf("want an error and no consumed ids, got ids=%v err=%v", ids, err)
	}
	if n := countTokens(t, dir); n != 3 {
		t.Fatalf("an error on the third claim consumed tokens: %d left, want 3", n)
	}
	if n := claimFiles(t, dir); n != 0 {
		t.Fatalf("claims taken before the error must be released: %d left", n)
	}
	// Control: without the error the same Pending consumes all three.
	p.hooks.claimErr = nil
	if ids, err := p.Commit(); err != nil || len(ids) != 3 {
		t.Fatalf("control: want 3 consumed, got ids=%v err=%v", ids, err)
	}
	if n := countTokens(t, dir); n != 0 {
		t.Fatalf("control: %d tokens left, want 0", n)
	}
}

// A token that expires while the others are being claimed spends none: the expiry check runs after every claim is
// held, before any delete.
func TestCommitExpiryAfterClaimsConsumesNothing(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	mintCommit(t, dir, scope, "a")
	mintCommit(t, dir, scope, "b")
	p, missing := CheckOverrides(dir, []OverrideNeed{commitNeed("a", scope), commitNeed("b", scope)})
	if len(missing) != 0 {
		t.Fatalf("missing %v", missing)
	}
	now := time.Now().UTC()
	reads := 0
	clock := func() time.Time {
		reads++
		if reads == 1 {
			return now // the scan: both tokens are usable
		}
		return now.Add(defaultOverrideTTL + time.Minute) // after the claims: both are expired
	}
	if _, err := commitAt(p, clock, consumeHooks{}); !errors.Is(err, ErrOverrideUnavailable) {
		t.Fatalf("want ErrOverrideUnavailable, got %v", err)
	}
	if n := claimFiles(t, dir); n != 0 {
		t.Fatalf("claims must be released: %d left", n)
	}
}

// A crash (here a panic) after every claim is held and before the first delete leaves every token in place. A
// process killed there would also leave its claims, which keeps the tokens unusable until they expire (fail
// closed); the panic runs the deferred release, so the tokens stay usable.
func TestCommitCrashBeforeFirstDeleteConsumesNothing(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	mintCommit(t, dir, scope, "a")
	mintCommit(t, dir, scope, "b")
	needs := []OverrideNeed{commitNeed("a", scope), commitNeed("b", scope)}
	p, _ := CheckOverrides(dir, needs)
	p.hooks.beforeDelete = func(string) { panic("crash") }
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the injected crash did not happen")
			}
		}()
		_, _ = p.Commit()
	}()
	if n := countTokens(t, dir); n != 2 {
		t.Fatalf("a crash before the first delete consumed tokens: %d left, want 2", n)
	}
	p2, missing := CheckOverrides(dir, needs)
	if len(missing) != 0 {
		t.Fatalf("tokens must still be present: missing %v", missing)
	}
	if ids, err := p2.Commit(); err != nil || len(ids) != 2 {
		t.Fatalf("the tokens survive the crash and are still usable: ids=%v err=%v", ids, err)
	}
}

// Many consumers of the same two overrides, each listing them in its own order: exactly one is allowed and both
// tokens are spent exactly once. Run with -race.
func TestCommitConcurrentSameOverridesExactlyOnce(t *testing.T) {
	for round := 0; round < 25; round++ {
		dir, scope := t.TempDir(), t.TempDir()
		mintCommit(t, dir, scope, "a")
		mintCommit(t, dir, scope, "b")
		const consumers = 16
		var wins atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < consumers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				set := []string{"a", "b"}
				if i%2 == 1 {
					set = []string{"b", "a"}
				}
				needs := []OverrideNeed{commitNeed(set[0], scope), commitNeed(set[1], scope)}
				<-start
				p, missing := CheckOverrides(dir, needs)
				if len(missing) > 0 {
					return
				}
				if ids, err := p.Commit(); err == nil && len(ids) == 2 {
					wins.Add(1)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		if w := wins.Load(); w != 1 {
			t.Fatalf("round %d: %d consumers were allowed with one token each, want exactly 1", round, w)
		}
		if n := countTokens(t, dir); n != 0 {
			t.Fatalf("round %d: %d tokens left, want both spent", round, n)
		}
		if n := claimFiles(t, dir); n != 0 {
			t.Fatalf("round %d: %d claim files left", round, n)
		}
	}
}

// Needs for the same rule and action are one need: a repeated finding takes one token, and Commit consumes that
// one only.
func TestCheckOverridesDeduplicatesNeeds(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	mintCommit(t, dir, scope, "a")
	mintCommit(t, dir, scope, "a")
	p, missing := CheckOverrides(dir, []OverrideNeed{commitNeed("a", scope), commitNeed("a", scope)})
	if len(missing) != 0 || len(p.needs) != 1 {
		t.Fatalf("want one need and none missing, got needs=%d missing=%v", len(p.needs), missing)
	}
	if ids, err := p.Commit(); err != nil || len(ids) != 1 {
		t.Fatalf("want one token consumed, got ids=%v err=%v", ids, err)
	}
	if n := countTokens(t, dir); n != 1 {
		t.Fatalf("the second token must stay: %d left, want 1", n)
	}
}
