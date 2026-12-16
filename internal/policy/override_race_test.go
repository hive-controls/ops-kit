package policy

import (
	"encoding/json"
	"math/rand"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const raceRule = "git-force-push"

// fakeClock is a monotonic wall clock the test advances by hand.
type fakeClock struct{ ns atomic.Int64 }

func newFakeClock(t time.Time) *fakeClock { c := &fakeClock{}; c.ns.Store(t.UnixNano()); return c }
func (c *fakeClock) now() time.Time       { return time.Unix(0, c.ns.Load()).UTC() }
func (c *fakeClock) advance(d time.Duration) {
	c.ns.Add(int64(d))
}

func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

func newRaceToken(t *testing.T, dir, scope string, now time.Time) (OverrideToken, string, string) {
	t.Helper()
	tok, path, err := CreateOverride(dir, raceRule, "git:push:force", scope, "race test", 5*time.Minute, now)
	if err != nil {
		t.Fatalf("CreateOverride: %v", err)
	}
	return tok, path, ActionDigest(raceRule, "git:push:force", scope)
}

func expiryOf(t *testing.T, tok OverrideToken) time.Time {
	t.Helper()
	exp, err := time.Parse(time.RFC3339, tok.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	return exp
}

func touch(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Deterministic seam: another consumer spends the token between our read and our claim.
// The loser must not be allowed.
func TestConsumeOverrideLostRaceIsNotAllowed(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	now := time.Now().UTC()
	_, path, digest := newRaceToken(t, dir, scope, now)

	id, ok, err := consumeOverrideAt(dir, raceRule, digest, false, fixedClock(now), consumeHooks{beforeClaim: func(p string) {
		if err := os.Remove(p); err != nil {
			t.Errorf("simulated winner remove: %v", err)
		}
	}})
	if ok || id != "" || err != nil {
		t.Fatalf("lost race must deny without error, got id=%q ok=%v err=%v", id, ok, err)
	}
	if exists(path) {
		t.Fatal("token should be gone")
	}
}

// Another consumer is mid-claim (holds the exclusive claim file): this consumer must not be allowed,
// and must leave the token and the other consumer's claim untouched.
func TestConsumeOverrideHeldClaimIsNotAllowed(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	now := time.Now().UTC()
	_, path, digest := newRaceToken(t, dir, scope, now)

	id, ok, err := consumeOverrideAt(dir, raceRule, digest, false, fixedClock(now), consumeHooks{beforeClaim: func(p string) { touch(t, p+claimSuffix) }})
	if ok || id != "" || err != nil {
		t.Fatalf("held claim must deny without error, got id=%q ok=%v err=%v", id, ok, err)
	}
	for _, p := range []string{path, path + claimSuffix} {
		if !exists(p) {
			t.Fatalf("%s must be untouched", p)
		}
	}
}

// A lost race on one token must not stop the scan from consuming a second valid token.
func TestConsumeOverrideLostRaceFallsThroughToNextToken(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	now := time.Now().UTC()
	tokA, pathA, digest := newRaceToken(t, dir, scope, now)
	tokB, pathB, _ := newRaceToken(t, dir, scope, now)

	calls := 0
	var stolen string
	id, ok, err := consumeOverrideAt(dir, raceRule, digest, false, fixedClock(now), consumeHooks{beforeClaim: func(p string) {
		calls++
		if calls == 1 {
			stolen = p
			if err := os.Remove(p); err != nil {
				t.Errorf("simulated winner remove: %v", err)
			}
		}
	}})
	if err != nil || !ok {
		t.Fatalf("expected the surviving token to be consumed, got id=%q ok=%v err=%v", id, ok, err)
	}
	want := tokB.ID
	if stolen == pathB {
		want = tokA.ID
	} else if stolen != pathA {
		t.Fatalf("hook saw unexpected path %q", stolen)
	}
	if id != want || calls != 2 {
		t.Fatalf("got id=%q after %d claim attempts, want id=%q after 2", id, calls, want)
	}
}

// A successful consume leaves neither the token nor a claim file behind.
func TestConsumeOverrideSuccessLeavesNoLitter(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	now := time.Now().UTC()
	tok, _, digest := newRaceToken(t, dir, scope, now)

	id, ok, err := consumeOverrideAt(dir, raceRule, digest, false, fixedClock(now), consumeHooks{})
	if err != nil || !ok || id != tok.ID {
		t.Fatalf("expected consume of %s, got id=%q ok=%v err=%v", tok.ID, id, ok, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("expected empty override dir, got %v (err=%v)", entries, err)
	}
}

// Invariant (1)+(2) end to end, deterministically. Holder A takes the claim, passes the expiry check, and is
// paused before deleting the token (a suspended process). Meanwhile the clock moves past expiry, the claim is
// taken from A (as a scan does once the token is expired), and consumer C, which read the token before expiry,
// tries to claim. C must be refused; A resumes and is the single allow.
func TestStalledHolderLosingItsClaimCannotDoubleAllow(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	clock := newFakeClock(time.Now().UTC())
	tok, path, _ := newRaceToken(t, dir, scope, clock.now())
	exp := expiryOf(t, tok)

	var cAllowed bool
	stolen := false
	aAllowed, err := claimToken(path, exp, clock.now, func(p string) {
		clock.advance(30 * time.Minute) // far past expiry
		if err := os.Remove(p + claimSuffix); err != nil {
			t.Errorf("simulated claim theft: %v", err)
		}
		stolen = true
		var cErr error
		cAllowed, cErr = claimToken(path, exp, clock.now, nil)
		if cErr != nil {
			t.Errorf("consumer C: %v", cErr)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !stolen {
		t.Fatal("scenario did not run")
	}
	if cAllowed {
		t.Fatal("consumer that acquired a claim after the theft must be refused")
	}
	if !aAllowed {
		t.Fatal("holder A, which passed the check before expiry, should be the single allow")
	}
	if exists(path) {
		t.Fatal("token should have been deleted by A")
	}
}

// A forward clock step between reading the token and claiming it must refuse the claim.
func TestForwardClockJumpBetweenReadAndClaimIsRefused(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	clock := newFakeClock(time.Now().UTC())
	_, path, digest := newRaceToken(t, dir, scope, clock.now())

	id, ok, err := consumeOverrideAt(dir, raceRule, digest, false, clock.now, consumeHooks{beforeClaim: func(string) {
		clock.advance(10 * time.Minute) // resume from sleep / NTP step past the 5 minute expiry
	}})
	if ok || id != "" || err != nil {
		t.Fatalf("token that expired before the claim must be refused, got id=%q ok=%v err=%v", id, ok, err)
	}
	if exists(path + claimSuffix) {
		t.Fatal("refused consumer must release its own claim")
	}
}

// Expiry observed by a scan reaps the token and its claim: removing a claim whose token is expired is what
// invariant (2) permits.
func TestScanReapsExpiredTokenAndItsClaim(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	created := time.Now().UTC()
	_, path, digest := newRaceToken(t, dir, scope, created)
	touch(t, path+claimSuffix)

	if _, ok, err := consumeOverrideAt(dir, raceRule, digest, false, fixedClock(created.Add(10*time.Minute)), consumeHooks{}); ok || err != nil {
		t.Fatalf("expired token must not be consumable, ok=%v err=%v", ok, err)
	}
	if exists(path) || exists(path+claimSuffix) {
		t.Fatal("expired token and its claim should both be gone")
	}
}

func TestClaimsAreOnlyRemovedByNonHoldersWhenTokenExpiredOrGone(t *testing.T) {
	now := time.Now().UTC()
	t.Run("orphan claim (token gone) is removed", func(t *testing.T) {
		dir := t.TempDir()
		claim := dir + string(os.PathSeparator) + "override.deadbeef.json" + claimSuffix
		touch(t, claim)
		if _, _, err := consumeOverrideAt(dir, raceRule, "x", false, fixedClock(now), consumeHooks{}); err != nil {
			t.Fatal(err)
		}
		if exists(claim) {
			t.Fatal("orphan claim should be removed")
		}
	})
	t.Run("claim on an unexpired token is never removed, however old", func(t *testing.T) {
		dir, scope := t.TempDir(), t.TempDir()
		_, path, digest := newRaceToken(t, dir, scope, now)
		touch(t, path+claimSuffix)
		old := now.Add(-48 * time.Hour)
		if err := os.Chtimes(path+claimSuffix, old, old); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := consumeOverrideAt(dir, raceRule, digest, false, fixedClock(now), consumeHooks{}); ok || err != nil {
			t.Fatalf("token with someone else's claim must not be consumable, ok=%v err=%v", ok, err)
		}
		if !exists(path) || !exists(path+claimSuffix) {
			t.Fatal("token and claim must be left for expiry to resolve")
		}
	})
}

func TestScanRejectsAndReapsTokensBeyondTheLifetimeCap(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	now := time.Now().UTC()
	// Simulate a token minted by an older binary: expiry far beyond the cap.
	tok, path, digest := newRaceToken(t, dir, scope, now)
	long := tok
	long.ExpiresAt = now.Add(100 * 365 * 24 * time.Hour).UTC().Format(time.RFC3339)
	writeToken(t, path, long)

	if _, ok, err := consumeOverrideAt(dir, raceRule, digest, false, fixedClock(now), consumeHooks{}); ok || err != nil {
		t.Fatalf("over-lifetime token must be rejected, ok=%v err=%v", ok, err)
	}
	if exists(path) {
		t.Fatal("over-lifetime token should be reaped")
	}

	// Positive control: exactly at the cap (plus slack) is still usable.
	tok2, path2, digest2 := newRaceToken(t, dir, scope, now)
	edge := tok2
	edge.ExpiresAt = now.Add(maxOverrideTTL).UTC().Format(time.RFC3339)
	writeToken(t, path2, edge)
	if id, ok, err := consumeOverrideAt(dir, raceRule, digest2, false, fixedClock(now), consumeHooks{}); err != nil || !ok || id != tok2.ID {
		t.Fatalf("token at the cap must be usable, id=%q ok=%v err=%v", id, ok, err)
	}
}

func TestCreateOverrideCapsTTL(t *testing.T) {
	dir, scope := t.TempDir(), t.TempDir()
	now := time.Now().UTC()
	for _, ttl := range []time.Duration{maxOverrideTTL + time.Second, 24 * time.Hour, 100 * 365 * 24 * time.Hour} {
		_, path, err := CreateOverride(dir, raceRule, "k", scope, "why", ttl, now)
		if err == nil || !strings.Contains(err.Error(), "maximum") {
			t.Fatalf("ttl %s must be refused with a clear message, got err=%v", ttl, err)
		}
		if path != "" {
			t.Fatalf("refused ttl %s must not write a token", ttl)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("no token may be written for refused TTLs, found %v", entries)
	}
	if tok, _, err := CreateOverride(dir, raceRule, "k", scope, "why", maxOverrideTTL, now); err != nil {
		t.Fatalf("ttl at the cap must be allowed: %v", err)
	} else if exp, _ := time.Parse(time.RFC3339, tok.ExpiresAt); exp.Sub(now) > maxOverrideTTL {
		t.Fatalf("expiry %s exceeds cap", tok.ExpiresAt)
	}
}

// Real concurrency, real clock: many consumers race for one token. At most one may ever win. On Windows a
// consumer that still has the file open makes the winner's delete fail with a sharing violation; that fails closed
// (error, token kept), so a round may end with zero winners. The token must then still be spendable exactly once.
func TestConsumeOverrideConcurrentExactlyOnce(t *testing.T) {
	const consumers, rounds = 32, 25
	failedClosed := 0
	defer func() {
		t.Logf("%d/%d rounds failed closed with zero winners (token kept, spent on retry)", failedClosed, rounds)
	}()
	for round := 0; round < rounds; round++ {
		dir, scope := t.TempDir(), t.TempDir()
		now := time.Now().UTC()
		_, path, digest := newRaceToken(t, dir, scope, now)

		var wins, errs atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < consumers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, ok, err := ConsumeOverride(dir, raceRule, digest, false)
				if ok {
					wins.Add(1)
				}
				if err != nil {
					errs.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()

		switch w := wins.Load(); {
		case w > 1:
			t.Fatalf("round %d: %d consumers consumed one single-use token", round, w)
		case w == 1:
			if exists(path) {
				t.Fatalf("round %d: winner left token behind", round)
			}
			if _, ok, _ := ConsumeOverride(dir, raceRule, digest, false); ok {
				t.Fatalf("round %d: token consumed twice", round)
			}
		default:
			failedClosed++
			if errs.Load() == 0 {
				t.Fatalf("round %d: zero winners and zero errors; token silently lost", round)
			}
			if !exists(path) {
				t.Fatalf("round %d: failed-closed round must keep token", round)
			}
			if _, ok, err := ConsumeOverride(dir, raceRule, digest, false); !ok || err != nil {
				t.Fatalf("round %d: kept token must be spendable once, ok=%v err=%v", round, ok, err)
			}
			if _, ok, _ := ConsumeOverride(dir, raceRule, digest, false); ok {
				t.Fatalf("round %d: token consumed twice", round)
			}
		}
	}
}

// Smoke test (it cannot force a real delete overlap, which the deterministic tests above pin): consumers, scanners, a claim thief and a clock that jumps forward in big steps all run at once, with holders
// randomly stalled at both seams. Whatever the interleaving, a single-use token is allowed at most once.
func TestConsumeOverrideChaosNeverDoubleAllows(t *testing.T) {
	const rounds, consumers, scanners = 100, 6, 3
	rng := rand.New(rand.NewSource(1))
	for round := 0; round < rounds; round++ {
		dir, scope := t.TempDir(), t.TempDir()
		clock := newFakeClock(time.Now().UTC())
		tok, tokPath, digest := newRaceToken(t, dir, scope, clock.now())
		exp := expiryOf(t, tok)
		seed := rng.Int63()

		stall := func(r *rand.Rand) {
			switch r.Intn(4) {
			case 0:
				time.Sleep(time.Duration(r.Intn(3)) * time.Millisecond)
			case 1:
				for i := r.Intn(50); i > 0; i-- {
					_ = os.Getpid() // spin a little
				}
			}
		}
		var wins atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < consumers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				r := rand.New(rand.NewSource(seed + int64(i)))
				h := consumeHooks{
					beforeClaim:  func(string) { stall(r) },
					beforeDelete: func(string) { stall(r) },
				}
				<-start
				if _, ok, _ := consumeOverrideAt(dir, raceRule, digest, false, clock.now, h); ok {
					wins.Add(1)
				}
			}(i)
		}
		for i := 0; i < scanners; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				r := rand.New(rand.NewSource(seed + 100 + int64(i)))
				<-start
				for k := 0; k < 4; k++ {
					stall(r)
					_, _, _ = consumeOverrideAt(dir, "other-rule", digest, true, clock.now, consumeHooks{})
				}
			}(i)
		}
		wg.Add(1)
		go func() { // claim thief: once the token is expired, take claims directly (as a scan whose token delete failed does)
			defer wg.Done()
			r := rand.New(rand.NewSource(seed + 300))
			<-start
			for k := 0; k < 30; k++ {
				if !clock.now().Before(exp) {
					_ = os.Remove(tokPath + claimSuffix)
				}
				stall(r)
			}
		}()
		wg.Add(1)
		go func() { // clock driver: forward-only, jumping past the 5 minute expiry mid-flight
			defer wg.Done()
			r := rand.New(rand.NewSource(seed + 200))
			<-start
			for k := 0; k < 4; k++ {
				stall(r)
				clock.advance(time.Duration(r.Intn(4)) * time.Minute)
			}
		}()
		close(start)
		wg.Wait()
		if w := wins.Load(); w > 1 {
			t.Fatalf("round %d (seed %d): single-use token allowed %d times", round, seed, w)
		}
	}
}

func writeToken(t *testing.T, path string, tok OverrideToken) {
	t.Helper()
	raw, err := jsonMarshalIndent(tok)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func jsonMarshalIndent(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
