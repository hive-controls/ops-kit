package approvals

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The limits (review M3): the hourly count of requests and the refusal cooldown per command are state of their own,
// approvals/limits.json, not a reading of the audit log (which an agent can fill with refused calls until a refusal
// falls out of what is read). Only a holder of the records lock writes it, through the one writer, and every write
// first drops what is past its window, so the file stays small: at most MaxPerHourCeiling requests (the hourly
// limit can never let more in) and at most MaxCooldownKeys cooldowns. A refusal that comes while the cooldown list is
// full is not forgotten: it makes FullUntil the end of its cooldown, and until then no command is offered.
//
// While phone approval is on, a missing limits file, or one that cannot be read or does not hold what it may, means
// nothing is offered; it is never taken as "no limits". A person at the terminal clears it by switching phone
// approval on again (`opskit approvals trust` with the rules), which writes a fresh limits file when there is no
// usable one (LimitsClear). An agent cannot run that command: the policy floor refuses every form of it.

// LimitsFileName is the limits file, in the approvals folder (a guard folder).
const LimitsFileName = "limits.json"

// LimitsVersion is the version of the limits file.
const LimitsVersion = 1

// MaxCooldownKeys bounds the commands the limits file holds a refusal cooldown for at once.
const MaxCooldownKeys = 32

const maxLimitsBytes = 16 << 10

// LimitsClear says what a person does when the limits file is missing or cannot be read.
const LimitsClear = "a person at the terminal switches phone approval on again (`opskit approvals trust` with the rules), which writes a fresh one"

// LimitsPath is the limits file's path.
func LimitsPath(dataDir string) string { return filepath.Join(Dir(dataDir), LimitsFileName) }

// Limits is approvals/limits.json.
type Limits struct {
	Version int `json:"version"`
	// Requested are the requests made in the last hour, for the hourly limit.
	Requested []RequestedAt `json:"requested"`
	// Cooldowns are the commands refused within RefusalCooldown, by their cooldown key.
	Cooldowns []Cooldown `json:"cooldowns"`
	// FullUntil is set when a refusal came while Cooldowns was full: no command is offered before it.
	FullUntil string `json:"full_until,omitempty"`
}

// RequestedAt is one request made, by id and creation time.
type RequestedAt struct {
	RequestID string `json:"request_id"`
	At        string `json:"at"`
}

// Cooldown is a command refused, by its cooldown key, and the end of its cooldown.
type Cooldown struct {
	Key   string `json:"key"`
	Until string `json:"until"`
}

// LimitsClockSkew is how far after now an entry of the limits file may be dated (review S-4). This opskit dates
// each entry by the machine's clock when it writes it, so an entry from further ahead was not written by it, or
// the clock went back. Such a file is unusable (nothing is offered), never kept counting for ever.
const LimitsClockSkew = 2 * time.Minute

// ErrNoLimits is returned when there is no limits file.
var ErrNoLimits = errors.New(LimitsFileName + " is missing")

// loadLimits reads the limits file and its digest. A missing file is ErrNoLimits; a file that is not a regular file
// of at most maxLimitsBytes, does not parse, or holds more entries than the bounds or a value of the wrong shape,
// is an error: such a file is unusable, never taken as empty. So is a file with an entry dated later than this
// opskit could have written it by now (LimitsClockSkew).
func loadLimits(dataDir string, now time.Time) (Limits, string, error) {
	path := LimitsPath(dataDir)
	if err := checkFolder(dataDir, Dir(dataDir), approvalsFolderName); err != nil {
		return Limits{}, "", err
	}
	data, sha, exists, err := readRegular(path, maxLimitsBytes)
	if err != nil {
		return Limits{}, "", err
	}
	if !exists {
		return Limits{}, "", ErrNoLimits
	}
	var l Limits
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return Limits{}, "", fmt.Errorf("%s does not parse", LimitsFileName)
	}
	if why := l.problem(now); why != "" {
		return Limits{}, "", fmt.Errorf("%s %s", LimitsFileName, why)
	}
	return l, sha, nil
}

// problem says why l is unusable at now, "" when it is usable.
func (l Limits) problem(now time.Time) string {
	// The latest time each kind of entry can carry when this opskit wrote it at a moment up to now.
	latestAt, latestUntil := now.Add(LimitsClockSkew), now.Add(RefusalCooldown+LimitsClockSkew)
	switch {
	case l.Version != LimitsVersion:
		return "has another version"
	case len(l.Requested) > MaxPerHourCeiling:
		return fmt.Sprintf("holds more than %d requests", MaxPerHourCeiling)
	case len(l.Cooldowns) > MaxCooldownKeys:
		return fmt.Sprintf("holds more than %d cooldowns", MaxCooldownKeys)
	}
	for _, r := range l.Requested {
		at, err := time.Parse(time.RFC3339, r.At)
		if err != nil || !ValidRequestID(r.RequestID) {
			return "holds a request that is not an id and a time"
		}
		if at.After(latestAt) {
			return "holds a request dated in the future"
		}
	}
	for _, c := range l.Cooldowns {
		until, err := time.Parse(time.RFC3339, c.Until)
		if err != nil || !cooldownKeyShape(c.Key) {
			return "holds a cooldown that is not a key and a time"
		}
		if until.After(latestUntil) {
			return "holds a cooldown that ends later than a refusal now could"
		}
	}
	if l.FullUntil != "" {
		full, err := time.Parse(time.RFC3339, l.FullUntil)
		if err != nil {
			return "holds a full_until that is not a time"
		}
		if full.After(latestUntil) {
			return "holds a full_until later than a refusal now could set"
		}
	}
	return ""
}

// cooldownKeyShape reports whether k has the shape of CooldownDigest: 64 lowercase hex characters.
func cooldownKeyShape(k string) bool {
	b, err := hex.DecodeString(k)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == k
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

// prune drops every entry past its window at now: a request an hour old or older, a cooldown that ended, a
// full_until that passed.
func (l *Limits) prune(now time.Time) {
	req := l.Requested[:0:0]
	for _, r := range l.Requested {
		if now.Sub(parseTime(r.At)) < time.Hour {
			req = append(req, r)
		}
	}
	cds := l.Cooldowns[:0:0]
	for _, c := range l.Cooldowns {
		if now.Before(parseTime(c.Until)) {
			cds = append(cds, c)
		}
	}
	l.Requested, l.Cooldowns = req, cds
	if l.FullUntil != "" && !now.Before(parseTime(l.FullUntil)) {
		l.FullUntil = ""
	}
}

// local fills in the limits part of what Check reads, at now, for the command whose cooldown key is key, leaving
// out request except (its own count, for the daemon's second check of an inbox file).
func (l Limits) local(local *Local, now time.Time, key, except string) {
	for _, r := range l.Requested {
		if r.RequestID != except && now.Sub(parseTime(r.At)) < time.Hour {
			local.RequestedLastHour++
		}
	}
	for _, c := range l.Cooldowns {
		if c.Key == key {
			if until := parseTime(c.Until); until.After(local.CooledUntil) {
				local.CooledUntil = until
			}
		}
	}
	if l.FullUntil != "" {
		local.FullUntil = parseTime(l.FullUntil)
	}
}

// addCooldown starts (or lengthens) the cooldown of key until until. When the list is full the refusal goes into
// FullUntil instead: it is never dropped.
func (l *Limits) addCooldown(key string, until time.Time, now time.Time) {
	l.prune(now)
	stamp := until.UTC().Format(time.RFC3339)
	for i := range l.Cooldowns {
		if l.Cooldowns[i].Key == key {
			if until.After(parseTime(l.Cooldowns[i].Until)) {
				l.Cooldowns[i].Until = stamp
			}
			return
		}
	}
	if len(l.Cooldowns) < MaxCooldownKeys {
		l.Cooldowns = append(l.Cooldowns, Cooldown{Key: key, Until: stamp})
		return
	}
	if until.After(parseTime(l.FullUntil)) {
		l.FullUntil = stamp
	}
}

// writeLimitsLocked writes l, pruned at now, for a holder of the records lock, by compare-and-swap against sha.
func writeLimitsLocked(dataDir string, l Limits, sha string, now time.Time) error {
	l.prune(now)
	l.Version = LimitsVersion
	if l.Requested == nil {
		l.Requested = []RequestedAt{}
	}
	if l.Cooldowns == nil {
		l.Cooldowns = []Cooldown{}
	}
	if why := l.problem(now); why != "" {
		return fmt.Errorf("%s would be unusable: it %s", LimitsFileName, why)
	}
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if err := ensureDir(dataDir, Dir(dataDir)); err != nil {
		return err
	}
	return writeFile(LimitsPath(dataDir), append(b, '\n'), true, sha)
}

// LimitsProblem says why the limits file cannot be used at now, "" when it can.
func LimitsProblem(dataDir string, now time.Time) string {
	_, _, err := loadLimits(dataDir, now)
	if err == nil {
		return ""
	}
	return oneLine(err.Error())
}

// EnsureLimits writes an empty limits file when there is no usable one, and keeps a usable one as it is; fresh says
// whether it wrote one. Only switching phone approval on (WriteTrust, the human-gated `opskit approvals trust`)
// calls it: that is how a person clears a missing or broken limits file.
func EnsureLimits(dataDir string, now time.Time) (fresh bool, err error) {
	err = withRecords(dataDir, recordsLockWait, func() error {
		if _, _, lerr := loadLimits(dataDir, now); lerr == nil {
			return nil
		}
		sha := ""
		if _, s, exists, rerr := readRegular(LimitsPath(dataDir), maxLimitsBytes); rerr == nil && exists {
			sha = s
		} else if info, lerr := os.Lstat(LimitsPath(dataDir)); lerr == nil {
			if !info.Mode().IsRegular() {
				return fmt.Errorf("%s is not a regular file; remove it and switch phone approval on again", LimitsFileName)
			}
			return fmt.Errorf("%s cannot be read; remove it and switch phone approval on again", LimitsFileName)
		}
		if werr := writeLimitsLocked(dataDir, Limits{}, sha, now); werr != nil {
			return werr
		}
		fresh = true
		return nil
	})
	return fresh, err
}

// Deny records request id refused (from pending, or from no record for a request still in the inbox) and starts
// the refusal cooldown of its command in the limits file, under one hold of the records lock. set fills in the
// record as Transition's does. It is how a person's refusal is kept: on the phone (the daemon's pull) and at this
// machine (`opskit approvals deny`).
func Deny(dataDir, id, from string, now time.Time, set func(*Request) error) (Record, error) {
	var out Record
	err := withRecords(dataDir, recordsLockWait, func() error {
		var err error
		if out, err = transitionLocked(dataDir, id, from, StateDenied, now, set); err != nil {
			return err
		}
		l, sha, lerr := loadLimits(dataDir, now)
		if lerr != nil {
			// Nothing is offered while the file is unusable, and a person who clears it chooses to start afresh.
			return fmt.Errorf("the request is refused, but its cooldown cannot be kept: %v", lerr)
		}
		l.addCooldown(out.CooldownKey, now.Add(RefusalCooldown), now)
		return writeLimitsLocked(dataDir, l, sha, now)
	})
	return out, err
}
