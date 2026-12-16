package policy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

const (
	defaultOverrideTTL = 10 * time.Minute
	// maxOverrideTTL caps every override token, whichever caller mints it.
	maxOverrideTTL = time.Hour
	overridePrefix = "override."
)

// OverrideToken represents a single-use, rule- and action-bound override grant stored in ~/.opskit.
type OverrideToken struct {
	ID           string `json:"id"`
	RuleID       string `json:"rule_id"`
	ActionDigest string `json:"action_digest"`
	ActionKey    string `json:"action_key"`
	Reason       string `json:"reason"`
	CreatedByPID int    `json:"created_by_pid"`
	Hostname     string `json:"hostname"`
	CreatedAt    string `json:"created_at"`
	ExpiresAt    string `json:"expires_at"`
}

// ActionDigest computes the canonical SHA-256 hex digest binding an override token
// strictly to its rule ID, normalized action key, and working directory scope.
func ActionDigest(ruleID, actionKey, scopeRoot string) string {
	normRoot := filepath.ToSlash(filepath.Clean(strings.TrimSpace(scopeRoot)))
	if abs, err := filepath.Abs(normRoot); err == nil && strings.TrimSpace(scopeRoot) != "" {
		normRoot = filepath.ToSlash(filepath.Clean(abs))
	}
	payload := strings.TrimSpace(ruleID) + "\x00" + strings.TrimSpace(actionKey) + "\x00" + strings.ToLower(normRoot)
	sum := sha256.Sum256([]byte(payload))
	return hex.EncodeToString(sum[:])
}

// CreateOverride writes a new CSPRNG-named single-use override token file (0600) in dir.
func CreateOverride(dir, ruleID, actionKey, scopeRoot, reason string, ttl time.Duration, now time.Time) (OverrideToken, string, error) {
	if strings.TrimSpace(dir) == "" {
		return OverrideToken{}, "", fmt.Errorf("override directory is required")
	}
	if strings.TrimSpace(ruleID) == "" {
		return OverrideToken{}, "", fmt.Errorf("rule id is required")
	}
	if strings.TrimSpace(reason) == "" {
		return OverrideToken{}, "", fmt.Errorf("explicit --reason is required")
	}
	if meta, known := lookupRule(ruleID); known && !meta.Overridable {
		return OverrideToken{}, "", fmt.Errorf("rule %q cannot be overridden", strings.TrimSpace(ruleID))
	}
	if ttl > maxOverrideTTL {
		return OverrideToken{}, "", fmt.Errorf("override ttl %s exceeds the maximum of %s", ttl, maxOverrideTTL)
	}
	if ttl <= 0 {
		ttl = defaultOverrideTTL
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return OverrideToken{}, "", fmt.Errorf("generate nonce: %w", err)
	}
	id := hex.EncodeToString(nonce[:])
	host, _ := os.Hostname()

	tok := OverrideToken{
		ID:           id,
		RuleID:       strings.TrimSpace(ruleID),
		ActionDigest: ActionDigest(ruleID, actionKey, scopeRoot),
		ActionKey:    strings.TrimSpace(actionKey),
		Reason:       strings.TrimSpace(reason),
		CreatedByPID: os.Getpid(),
		Hostname:     host,
		CreatedAt:    now.UTC().Format(time.RFC3339),
		ExpiresAt:    now.Add(ttl).UTC().Format(time.RFC3339),
	}
	raw, err := json.MarshalIndent(tok, "", "  ")
	if err != nil {
		return OverrideToken{}, "", fmt.Errorf("marshal override: %w", err)
	}
	raw = append(raw, '\n')

	if info, err := os.Lstat(dir); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return OverrideToken{}, "", fmt.Errorf("override dir %s is a symlink (disallowed)", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return OverrideToken{}, "", fmt.Errorf("create override dir: %w", err)
	}

	target := filepath.Join(dir, overridePrefix+id+".json")
	if err := atomicfile.WriteAtomic(target, raw, 0o600, atomicfile.WriteOptions{}); err != nil {
		return OverrideToken{}, "", fmt.Errorf("write override token: %w", err)
	}
	return tok, target, nil
}

const (
	claimSuffix        = ".claim"
	claimRemoveRetries = 25
	claimRemoveBackoff = 2 * time.Millisecond
	// lifetimeSlack is how far beyond maxOverrideTTL a token's remaining life may be before the scan rejects it.
	lifetimeSlack = time.Minute
)

// consumeHooks are test seams so tests can interleave consumers deterministically. All fields are nil in production.
type consumeHooks struct {
	// beforeClaim runs after a matching token was read, before the claim is attempted.
	beforeClaim func(path string)
	// beforeDelete runs once the claim is held and expiry has been re-checked, before the token is deleted.
	beforeDelete func(path string)
	// claimErr, when it returns an error, replaces the result of creating a claim with it (simulating OS refusals).
	claimErr func(path string) error
}

// usable reports whether a token expiring at exp may be consumed at clock reading now: unexpired, and not
// claiming more remaining life than the one-hour cap allows (tokens minted by an older binary with a longer
// lifetime are rejected and must be re-minted).
func usable(exp, now time.Time) bool {
	return now.Before(exp) && exp.Sub(now) <= maxOverrideTTL+lifetimeSlack
}

// The claim protocol (used by commitAt).
//
// # CLAIM PROTOCOL AND ITS INVARIANT
//
// Deleting the token cannot be the claim: on Windows, DeleteFile opens the file with FILE_SHARE_DELETE, so
// several concurrent os.Remove calls on one path can all return nil (measured: 2-3 of 32), and atomic rename
// is not exclusive there either. Ownership is instead an exclusive create (O_CREATE|O_EXCL, atomic on every OS)
// of "<token>.claim". The owner deletes the token and releases the claim.
//
//	(1) A consumer may allow only if it holds the claim AND the token is unexpired at a clock reading taken
//	    AFTER the claim was acquired.
//	(2) A claim is removed by anyone other than its holder only when the token is expired or already gone.
//
// Why this is safe. Two allows would need two consumers to delete the token with overlapping successful
// removes, so the first holder's claim must have been taken from it while it was still holding. By (2) that
// happened at a clock reading >= the token's expiry. Any consumer that acquires a claim after that removal
// takes its post-acquire clock reading at or after the removal, hence at or after expiry, and (1) refuses it.
// A claim cannot be re-acquired before the removal, because the O_EXCL create fails while the file exists.
// So every claim removal is either harmless (token gone: no one can delete it again) or leaves at most the
// original holder able to allow. The age of a claim never matters for safety, so none is consulted; a crashed
// holder's claim on an unexpired token simply keeps that token unusable (fail closed) until it expires.
//
// The one assumption is that the wall clock never steps backwards between a holder's check and a later
// consumer's check. A forward step is safe: it only makes tokens look expired sooner.

// removeHeld deletes a token whose claim the caller holds. deleted=false with a nil error means the token was
// already gone; a delete that keeps failing (a Windows sharing violation while a reader has the file open)
// returns the error with the token intact.
func removeHeld(path string) (deleted bool, err error) {
	for attempt := 0; ; attempt++ {
		err = os.Remove(path)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if _, statErr := os.Lstat(path); errors.Is(statErr, os.ErrNotExist) {
			return false, nil
		}
		if attempt >= claimRemoveRetries {
			return false, err
		}
		time.Sleep(claimRemoveBackoff)
	}
}

// acquireClaim creates "<path>.claim" exclusively. held=false with a nil error means someone else holds it.
func acquireClaim(path string) (held bool, err error) {
	f, err := os.OpenFile(path+claimSuffix, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, err
	}
	_ = f.Close()
	return true, nil
}

func releaseClaim(path string) { _ = os.Remove(path + claimSuffix) }

// reapExpired deletes a token already seen expired at the scan's clock reading, and its claim. Removing the
// claim of an expired token is exactly what invariant (2) permits: nobody who acquires a claim from now on
// can pass the post-acquire expiry check.
func reapExpired(path string) {
	_ = os.Remove(path)
	releaseClaim(path)
}

// OverrideNeed names one single-use override a decision requires.
type OverrideNeed struct {
	RuleID    string
	ActionKey string
	ScopeRoot string
}

func (n OverrideNeed) digest() string { return ActionDigest(n.RuleID, n.ActionKey, n.ScopeRoot) }

// Pending is a set of overrides that were found present but not consumed. Commit consumes all of them or none.
type Pending struct {
	dir   string
	needs []OverrideNeed
	keys  []string // tokenKey per need, aligned with needs, in ascending key order
	hooks consumeHooks
}

func tokenKey(ruleID, digest string) string { return ruleID + "\x00" + digest }

// Empty reports whether nothing needs consuming.
func (p Pending) Empty() bool { return len(p.needs) == 0 }

// ErrOverrideUnavailable reports that a needed override was taken by a concurrent consumer, expired, or could
// not be claimed: nothing was consumed.
var ErrOverrideUnavailable = errors.New("override unavailable")

// SpentOverridesError reports a Commit that consumed some tokens and then failed to consume the rest: those
// already consumed are spent, the call is denied, and the human must mint the overrides again.
type SpentOverridesError struct {
	Spent []OverrideNeed
	Err   error
}

func (e *SpentOverridesError) Error() string {
	rules := make([]string, 0, len(e.Spent))
	for _, n := range e.Spent {
		rules = append(rules, n.RuleID)
	}
	return fmt.Sprintf("override for %s was spent but the call could not be authorized (%v); mint the overrides again", strings.Join(rules, ", "), e.Err)
}

// CheckOverrides reports which of needs have a usable token in dir, without claiming or consuming anything.
// Expired tokens met on the way are reaped. The returned Pending covers the present needs (deduplicated).
func CheckOverrides(dir string, needs []OverrideNeed) (Pending, []OverrideNeed) {
	return checkOverridesAt(dir, needs, func() time.Time { return time.Now().UTC() })
}

func checkOverridesAt(dir string, needs []OverrideNeed, clock func() time.Time) (Pending, []OverrideNeed) {
	p := Pending{dir: dir}
	var missing []OverrideNeed
	seen := map[string]bool{}
	var cands map[string][]tokenCandidate
	if strings.TrimSpace(dir) != "" {
		cands, _ = scanTokens(dir, clock())
	}
	for _, n := range needs {
		k := tokenKey(n.RuleID, n.digest())
		if seen[k] {
			continue
		}
		seen[k] = true
		if len(cands[k]) == 0 {
			missing = append(missing, n)
			continue
		}
		p.needs = append(p.needs, n)
		p.keys = append(p.keys, k)
	}
	return p, missing
}

// sortByKey orders the needs by token key. Every consumer claims in that one global order, so two consumers
// needing overlapping sets never each hold one claim the other needs (measured on Windows: claiming in finding
// order denied both of two consumers of {a,b} and {b,a} in about half the races).
func (p *Pending) sortByKey() {
	idx := make([]int, len(p.keys))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return p.keys[idx[a]] < p.keys[idx[b]] })
	needs, keys := make([]OverrideNeed, len(idx)), make([]string, len(idx))
	for i, j := range idx {
		needs[i], keys[i] = p.needs[j], p.keys[j]
	}
	p.needs, p.keys = needs, keys
}

// Commit consumes one token per need, all or nothing, and returns the consumed token IDs.
//
// Order: (A) take the exclusive claim of a token for every need; (B) re-read the clock and check every held token
// is still usable (claim protocol invariant (1)); (C) delete them. A need with no claimable token, or a token
// expired at (B), releases every claim taken and returns ErrOverrideUnavailable with nothing consumed. Holding
// several claims at once does not change the claim protocol's per-token argument. The one partial outcome
// is a delete that keeps failing in (C) after earlier deletes succeeded: SpentOverridesError, fail closed.
func (p Pending) Commit() ([]string, error) {
	if len(p.needs) == 0 {
		return nil, nil
	}
	return commitAt(p, func() time.Time { return time.Now().UTC() }, p.hooks)
}

type tokenCandidate struct {
	id   string
	path string
	exp  time.Time
}

// scanTokens lists usable tokens in dir keyed by rule ID + "\x00" + action digest, reaping expired tokens,
// over-long tokens and orphaned claims as it goes.
func scanTokens(dir string, now time.Time) (map[string][]tokenCandidate, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, overridePrefix) {
			continue
		}
		switch {
		case strings.HasSuffix(name, ".json"):
			names = append(names, name)
		case strings.HasSuffix(name, ".json"+claimSuffix):
			// A claim whose token is gone guards nothing: no one can delete the token again, so (2) permits removal.
			full := filepath.Join(dir, name)
			if _, statErr := os.Lstat(strings.TrimSuffix(full, claimSuffix)); errors.Is(statErr, os.ErrNotExist) {
				_ = os.Remove(full)
			}
		}
	}
	sort.Strings(names)

	out := map[string][]tokenCandidate{}
	for _, name := range names {
		full := filepath.Join(dir, name)
		info, err := os.Lstat(full)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var tok OverrideToken
		if err := json.Unmarshal(raw, &tok); err != nil {
			continue
		}
		exp, err := time.Parse(time.RFC3339, tok.ExpiresAt)
		if err != nil || !now.Before(exp) {
			reapExpired(full)
			continue
		}
		if !usable(exp, now) {
			// Remaining life beyond the cap: reject and delete the token. Its claim is NOT touched, because the
			// token is not expired, so (2) does not allow it; the claim becomes an orphan once the token is gone.
			_ = os.Remove(full)
			continue
		}
		k := tokenKey(tok.RuleID, tok.ActionDigest)
		out[k] = append(out[k], tokenCandidate{id: tok.ID, path: full, exp: exp})
	}
	return out, nil
}

func commitAt(p Pending, clock func() time.Time, hooks consumeHooks) ([]string, error) {
	cands, err := scanTokens(p.dir, clock())
	if err != nil {
		return nil, err
	}
	p.sortByKey() // the one place claims are ordered: every consumer claims in the same global order
	var held []tokenCandidate
	defer func() {
		for _, h := range held {
			releaseClaim(h.path)
		}
	}()
	// (A) claim one token per need.
	for _, k := range p.keys {
		got := false
		for _, c := range cands[k] {
			if hooks.beforeClaim != nil {
				hooks.beforeClaim(c.path)
			}
			ok, err := acquireClaim(c.path)
			if hooks.claimErr != nil {
				if injected := hooks.claimErr(c.path); injected != nil {
					if ok {
						releaseClaim(c.path)
					}
					ok, err = false, injected
				}
			}
			if errors.Is(err, os.ErrPermission) {
				// Windows refuses to create a file whose name is still held by a pending delete (another consumer
				// releasing its claim): the token is held by someone else, try the next one.
				ok, err = false, nil
			}
			if err != nil {
				return nil, fmt.Errorf("claim override token: %w", pathless(err))
			}
			if !ok {
				continue // another consumer is mid-claim on this token
			}
			if _, statErr := os.Lstat(c.path); statErr != nil {
				releaseClaim(c.path) // the token was consumed before we claimed it
				continue
			}
			held = append(held, c)
			got = true
			break
		}
		if !got {
			return nil, ErrOverrideUnavailable
		}
	}
	// (B) clock read AFTER every claim is held: invariant (1) for each token.
	now := clock()
	for _, h := range held {
		if !usable(h.exp, now) {
			return nil, ErrOverrideUnavailable
		}
	}
	// (C) delete.
	ids := make([]string, 0, len(held))
	for i, h := range held {
		if hooks.beforeDelete != nil {
			hooks.beforeDelete(h.path)
		}
		deleted, err := removeHeld(h.path)
		if err == nil && !deleted {
			err = errors.New("override token disappeared while claimed")
		}
		if err != nil {
			if i == 0 {
				return nil, fmt.Errorf("consume override token (nothing was consumed): %w", pathless(err))
			}
			return nil, &SpentOverridesError{Spent: p.needs[:i], Err: pathless(err)}
		}
		ids = append(ids, h.id)
	}
	return ids, nil
}

// pathless drops the file path from a filesystem error: errors from Commit reach block messages and logs, which
// must not carry the machine's home directory.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", pe.Op, pe.Err)
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return fmt.Errorf("%s: %w", le.Op, le.Err)
	}
	return err
}
