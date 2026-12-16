package policy

import (
	"errors"
	"time"
)

// Test-only single-token consumers, kept for the race tests that predate Decide/Commit. Production consumes
// through Pending.Commit only.

// ConsumeOverride finds and atomically consumes a valid, unexpired override matching ruleID and actionDigest.
// Expired tokens found during scanning are reaped.
func ConsumeOverride(dir, ruleID, actionDigest string, dryRun bool) (string, bool, error) {
	return consumeOverrideAt(dir, ruleID, actionDigest, dryRun, func() time.Time { return time.Now().UTC() }, consumeHooks{})
}

func claimToken(path string, exp time.Time, clock func() time.Time, beforeDelete func(path string)) (bool, error) {
	held, err := acquireClaim(path)
	if err != nil || !held {
		return false, err
	}
	defer releaseClaim(path) // may remove a successor's claim only after expiry or deletion, which (2) permits

	if !usable(exp, clock()) { // clock read AFTER acquiring: invariant (1)
		return false, nil
	}
	if beforeDelete != nil {
		beforeDelete(path)
	}
	return removeHeld(path)
}

// consumeOverrideAt consumes one token matching ruleID/actionDigest through the same all-or-nothing path as
// Commit, reading the wall clock through clock so tests can control it.
func consumeOverrideAt(dir, ruleID, actionDigest string, dryRun bool, clock func() time.Time, hooks consumeHooks) (string, bool, error) {
	cands, err := scanTokens(dir, clock())
	if err != nil {
		return "", false, err
	}
	k := tokenKey(ruleID, actionDigest)
	if len(cands[k]) == 0 {
		return "", false, nil
	}
	if dryRun {
		return cands[k][0].id, true, nil
	}
	ids, err := commitAt(Pending{dir: dir, needs: []OverrideNeed{{RuleID: ruleID}}, keys: []string{k}}, clock, hooks)
	if errors.Is(err, ErrOverrideUnavailable) {
		return "", false, nil // lost the race or the token expired meanwhile
	}
	if err != nil {
		return "", false, err
	}
	return ids[0], true, nil
}
