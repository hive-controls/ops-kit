// Package approvals is the machine side of phone approval (ADR-0008 and its 2026-12-20 amendment): the trust
// file, the plain-text eligibility of a refused command, the local request inbox and its records.
//
// The state (StateOf, StateOfMachine) is armed only with a trust file that is on, lists a rule and names a usable
// passkey, and a recent report from the daemon; only then does the hook write a request. The daemon uploads
// requests, verifies a phone's answer and writes the token the hook spends once.
package approvals

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// TrustFileName is the phone-approval trust file in the machine data directory. It is a guard file
// (internal/policy guardFileNames): an agent's command may not write, move or delete it.
const TrustFileName = "approvals-trust.json"

// TrustVersion is the newest trust-file version this opskit reads and writes. A file with a higher version is not
// used, and is never rewritten with a lower one.
const TrustVersion = 1

// Limits and their defaults (ADR-0008 Decision 9.3 and the amendment).
const (
	DefaultRequestTTL      = 300 * time.Second
	MinRequestTTL          = 60 * time.Second
	MaxRequestTTL          = 900 * time.Second
	DefaultTokenTTL        = 120 * time.Second
	MinTokenTTL            = 30 * time.Second
	MaxTokenTTL            = 300 * time.Second
	DefaultMaxPerHour      = 10
	MaxPerHourCeiling      = 10
	RefusalCooldown        = 15 * time.Minute
	MaxPendingPerMachine   = 1
	trustKeyVersion        = "version"
	trustKeyEnabled        = "enabled"
	trustKeyRules          = "rules"
	trustKeyRequestTTL     = "request_ttl_seconds"
	trustKeyTokenTTL       = "token_ttl_seconds"
	trustKeyMaxPerHour     = "max_requests_per_hour"
	trustKeyCredentials    = "credentials"
	trustKeyUpdatedAt      = "updated_at"
	maxTrustFileBytes      = 1 << 20
	credentialKeyRevokedAt = "revoked_at"
)

// TrustPath is the trust file's path.
func TrustPath(dataDir string) string { return filepath.Join(dataDir, TrustFileName) }

// Trust is the trust file as read. Raw keeps every key, known or not, so a rewrite keeps the keys this opskit
// does not know.
type Trust struct {
	Present     bool
	Version     int
	Enabled     bool
	Rules       []string
	RequestTTL  time.Duration
	TokenTTL    time.Duration
	MaxPerHour  int
	Credentials []json.RawMessage
	Raw         map[string]json.RawMessage
	SHA256      string // of the bytes read, for the compare-and-swap write
}

// ActiveCredentials counts the enrolled credentials that are not revoked. Their shape is fixed by the enrolment
// slice; here an entry counts unless it carries a revoked_at.
func (t Trust) ActiveCredentials() int {
	n := 0
	for _, c := range t.Credentials {
		var m map[string]json.RawMessage
		if json.Unmarshal(c, &m) != nil {
			continue
		}
		if v, ok := m[credentialKeyRevokedAt]; ok && string(v) != "null" && string(v) != `""` {
			continue
		}
		n++
	}
	return n
}

// HasRule reports whether the trust file lists rule.
func (t Trust) HasRule(rule string) bool {
	for _, r := range t.Rules {
		if r == rule {
			return true
		}
	}
	return false
}

// LoadTrust reads the trust file. A missing file is Trust{Present: false} with no error. Any other problem (a
// symbolic link on the way, an unreadable or malformed file, a newer version, a rule that may not be listed) is an
// error, and the file is then not used at all.
func LoadTrust(dataDir string) (Trust, error) {
	if strings.TrimSpace(dataDir) == "" {
		return Trust{}, nil
	}
	path := TrustPath(dataDir)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return Trust{}, nil
	} else if err != nil {
		return Trust{Present: true}, fmt.Errorf("%s cannot be read: %w", TrustFileName, cause(err))
	}
	if err := paths.RejectSymlinks(dataDir, path); err != nil {
		return Trust{Present: true}, errLinkOnTheWay(TrustFileName)
	}
	data, sha, exists, err := readRegular(path, maxTrustFileBytes)
	if err != nil {
		return Trust{Present: true}, err
	}
	if !exists {
		return Trust{}, nil
	}
	t, err := parseTrust(data)
	t.Present, t.SHA256 = true, sha
	return t, err
}

func parseTrust(b []byte) (Trust, error) {
	t := Trust{RequestTTL: DefaultRequestTTL, TokenTTL: DefaultTokenTTL, MaxPerHour: DefaultMaxPerHour}
	if len(b) > maxTrustFileBytes {
		return t, fmt.Errorf("trust file is larger than %d bytes", maxTrustFileBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var raw map[string]json.RawMessage
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return t, fmt.Errorf("trust file is not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return t, fmt.Errorf("trust file holds more than one JSON value")
	}
	t.Raw = raw
	v, err := intField(raw, trustKeyVersion, 0)
	if err != nil {
		return t, err
	}
	if v < 1 {
		return t, fmt.Errorf("trust file has no version")
	}
	t.Version = v
	if v > TrustVersion {
		return t, fmt.Errorf("trust file version %d was written by a newer opskit (this one reads version %d)", v, TrustVersion)
	}
	if e, ok := raw[trustKeyEnabled]; ok {
		if err := json.Unmarshal(e, &t.Enabled); err != nil {
			return t, fmt.Errorf("trust file: enabled is not true or false")
		}
	}
	if r, ok := raw[trustKeyRules]; ok && string(r) != "null" {
		if err := json.Unmarshal(r, &t.Rules); err != nil {
			return t, fmt.Errorf("trust file: rules is not a list of rule ids")
		}
	}
	if err := ValidateRules(t.Rules); err != nil {
		return t, err
	}
	reqTTL, err := intField(raw, trustKeyRequestTTL, int(DefaultRequestTTL/time.Second))
	if err != nil {
		return t, err
	}
	tokTTL, err := intField(raw, trustKeyTokenTTL, int(DefaultTokenTTL/time.Second))
	if err != nil {
		return t, err
	}
	perHour, err := intField(raw, trustKeyMaxPerHour, DefaultMaxPerHour)
	if err != nil {
		return t, err
	}
	t.RequestTTL, t.TokenTTL, t.MaxPerHour = time.Duration(reqTTL)*time.Second, time.Duration(tokTTL)*time.Second, perHour
	if t.RequestTTL < MinRequestTTL || t.RequestTTL > MaxRequestTTL {
		return t, fmt.Errorf("trust file: %s must be %d to %d", trustKeyRequestTTL, int(MinRequestTTL/time.Second), int(MaxRequestTTL/time.Second))
	}
	if t.TokenTTL < MinTokenTTL || t.TokenTTL > MaxTokenTTL {
		return t, fmt.Errorf("trust file: %s must be %d to %d", trustKeyTokenTTL, int(MinTokenTTL/time.Second), int(MaxTokenTTL/time.Second))
	}
	if t.MaxPerHour < 1 || t.MaxPerHour > MaxPerHourCeiling {
		return t, fmt.Errorf("trust file: %s must be 1 to %d", trustKeyMaxPerHour, MaxPerHourCeiling)
	}
	if c, ok := raw[trustKeyCredentials]; ok && string(c) != "null" {
		if err := json.Unmarshal(c, &t.Credentials); err != nil {
			return t, fmt.Errorf("trust file: credentials is not a list")
		}
	}
	return t, nil
}

// errLinkOnTheWay is the error for a file reached through a symbolic link or outside the data directory. It names
// the file by its name only.
func errLinkOnTheWay(name string) error {
	return fmt.Errorf("%s: a symbolic link, or a path outside the data directory, is on the way", name)
}

func intField(raw map[string]json.RawMessage, key string, def int) (int, error) {
	v, ok := raw[key]
	if !ok || string(v) == "null" {
		return def, nil
	}
	// json.Number also takes a quoted string; a trust file must hold a real JSON number.
	var n json.Number
	if v[0] == '"' {
		return 0, fmt.Errorf("trust file: %s is not a number", key)
	}
	if err := json.Unmarshal(v, &n); err != nil {
		return 0, fmt.Errorf("trust file: %s is not a number", key)
	}
	i, err := n.Int64()
	if err != nil || i < 0 || i > 1<<31 {
		return 0, fmt.Errorf("trust file: %s is not a whole number", key)
	}
	return int(i), nil
}

// ValidateRules checks a list of rules for the trust file: each is one a phone may approve (PhoneRules). A rule on
// the never list makes the whole list, and so the whole file, refused.
func ValidateRules(rules []string) error {
	for _, r := range rules {
		if never, why := OnNeverList(r); never {
			return fmt.Errorf("trust file lists %q, which can never be approved by phone (%s); the file is not used", r, why)
		}
		if !phoneRules[r] {
			return fmt.Errorf("trust file lists %q, which is not a rule a phone may approve (allowed: %s); the file is not used", r, strings.Join(PhoneRules(), ", "))
		}
	}
	return nil
}

// TrustEdit is what `opskit approvals trust` sets.
type TrustEdit struct {
	Enabled bool
	Rules   []string
}

// WriteTrust sets enabled and rules in the trust file by compare-and-swap: it keeps every other key, never lowers
// the version, refuses a symbolic link on the way, and fails with atomicfile.ErrConcurrentModification when the
// file changed since expectedSHA256 was read ("" for a file that did not exist). A file this opskit cannot read is
// not rewritten. It holds the trust file's lock (LockTrust) from the read to the rename. Only the human-gated
// `opskit approvals trust` calls it.
func WriteTrust(dataDir string, edit TrustEdit, expectedSHA256 string, now time.Time) (Trust, error) {
	if strings.TrimSpace(dataDir) == "" {
		return Trust{}, fmt.Errorf("no data directory")
	}
	if err := ValidateRules(edit.Rules); err != nil {
		return Trust{}, err
	}
	release, err := LockTrust(dataDir)
	if err != nil {
		return Trust{}, err
	}
	defer release()
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return Trust{}, err
	}
	path := TrustPath(dataDir)
	if err := paths.RejectSymlinks(dataDir, path); err != nil {
		return Trust{}, errLinkOnTheWay(TrustFileName)
	}
	data, _, exists, err := readRegular(path, maxTrustFileBytes)
	if err != nil {
		return Trust{}, fmt.Errorf("%w; it was not changed (fix or remove it first)", err)
	}
	raw := map[string]json.RawMessage{}
	version := TrustVersion
	if exists {
		cur, perr := parseTrust(data)
		if perr != nil {
			return Trust{}, fmt.Errorf("%w; it was not changed (fix or remove it first)", perr)
		}
		raw = cur.Raw
		version = max(cur.Version, TrustVersion)
	}
	rules := append([]string{}, edit.Rules...)
	sort.Strings(rules)
	rules = dedupe(rules)
	set := func(k string, v any) {
		b, _ := json.Marshal(v)
		raw[k] = b
	}
	set(trustKeyVersion, version)
	set(trustKeyEnabled, edit.Enabled)
	set(trustKeyRules, rules)
	set(trustKeyUpdatedAt, now.UTC().Format(time.RFC3339))
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return Trust{}, err
	}
	out = append(out, '\n')
	if err := writeFile(path, out, true, expectedSHA256); err != nil {
		return Trust{}, trustWriteErr(err)
	}
	t, err := LoadTrust(dataDir)
	if err != nil || !edit.Enabled {
		return t, err
	}
	// Switching phone approval on is how a person clears a missing or unusable limits file (LimitsClear); a usable
	// one is kept as it is, so this never resets the limits.
	if _, err := EnsureLimits(dataDir, now); err != nil {
		return t, fmt.Errorf("phone approval is on, but %v; nothing is offered until it can be written", err)
	}
	return t, nil
}

func dedupe(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// phoneRules are the rules a trust file may list (owner decision O5: none by default; the owner may list these).
var phoneRules = map[string]bool{
	"git-force-push":           true,
	"git-protected-push":       true,
	"git-destructive-worktree": true,
	"git-no-verify":            true,
	"destructive-fs":           true,
}

// PhoneRules returns the rules a trust file may list, sorted.
func PhoneRules() []string {
	out := make([]string, 0, len(phoneRules))
	for r := range phoneRules {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// neverRules are never approved by phone, whatever a trust file says (amendment A3): analysis-budget is a
// permanent deny with no action key; unparsed-shell and indirect-shell-exec mark text the checker could not read;
// pipe-to-shell runs downloaded text the checker never sees. Every permanent rule is on the list as well
// (OnNeverList). It is code, not configuration.
var neverRules = map[string]string{
	"analysis-budget":     "a command too large to read in full",
	"unparsed-shell":      "text the checker could not parse",
	"indirect-shell-exec": "text the checker could not read",
	"pipe-to-shell":       "downloaded text the checker never reads",
}

// OnNeverList reports whether rule can never be approved by phone, and why: it is on the never list, or it is not
// a registered rule that an override may release (the permanent rules, and any unknown id).
func OnNeverList(rule string) (bool, string) {
	if why, ok := neverRules[rule]; ok {
		return true, why
	}
	if !policy.RuleOverridable(rule) {
		return true, "it is permanent, or not a rule this opskit knows: no override can release it"
	}
	return false, ""
}

// NeverRules returns the rules named on the never list, sorted (the permanent rules are on it too).
func NeverRules() []string {
	out := make([]string, 0, len(neverRules))
	for r := range neverRules {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}
