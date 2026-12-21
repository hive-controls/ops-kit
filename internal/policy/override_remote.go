package policy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Phone-approval tokens (ADR-0008 Decision 7). The daemon writes override-remote.<request id>.json beside the
// terminal's override tokens once a person's passkey answer passed every check. The policy floor knows nothing of
// what they hold: Request.Remote (internal/approvals.RemoteChecker) decides whether one covers a call, and spends it.
// Without Request.Remote no such file is ever read, so a decision is exactly what it was. An older opskit reads only
// files named override.* (scanTokens), so it never reads one.

// RemoteTokenPrefix names a phone-approval token file.
const RemoteTokenPrefix = "override-remote."

// MaxRemoteTokens bounds how many phone-approval token files one decision reads; MaxRemoteTokenBytes bounds each.
const (
	MaxRemoteTokens     = 8
	MaxRemoteTokenBytes = 64 << 10
)

// RemoteTokens checks and spends phone-approval tokens for one call.
type RemoteTokens interface {
	// Check says whether the token bytes raw cover the call, whose findings are findings, at now, and returns the
	// request id the token names.
	Check(raw []byte, findings []Finding, now time.Time) (string, error)
	// Spend uses the approval of the request id once.
	Spend(id string, now time.Time) error
}

// remoteGrant is a phone-approval token a decision relies on.
type remoteGrant struct {
	checker  RemoteTokens
	path     string
	raw      []byte
	id       string
	findings []Finding
}

// readRemoteToken reads one token file: a regular file, not a link, of at most MaxRemoteTokenBytes.
func readRemoteToken(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !os.SameFile(info, st) || !st.Mode().IsRegular() || st.Size() > MaxRemoteTokenBytes {
		return nil, errors.New("not a regular file of at most the size cap")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxRemoteTokenBytes+1))
	if err != nil || len(b) > MaxRemoteTokenBytes {
		return nil, errors.New("not a file of at most the size cap")
	}
	return b, nil
}

// findRemote returns the first phone-approval token in dir that covers the call, or nil. It reads at most
// MaxRemoteTokens files, in name order.
func findRemote(dir string, checker RemoteTokens, findings []Finding, now time.Time) *remoteGrant {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, RemoteTokenPrefix) && strings.HasSuffix(name, ".json") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > MaxRemoteTokens {
		names = names[:MaxRemoteTokens]
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		raw, err := readRemoteToken(path)
		if err != nil {
			continue
		}
		id, err := checker.Check(raw, findings, now)
		if err != nil || RemoteTokenPrefix+id+".json" != name {
			continue
		}
		return &remoteGrant{checker: checker, path: path, raw: raw, id: id, findings: findings}
	}
	return nil
}

// commit spends the grant: it reads the token again, checks it again at a clock reading taken now, and spends the
// approval once (the request's record moves from applied to consumed; a second use finds it consumed). The token
// file is then removed; its removal is tidying only, as the record is the authority.
func (g *remoteGrant) commit(rules []string) Result {
	deny := func(why string) Result {
		return Result{Decision: DecisionDeny, RuleID: rules[0], Reason: fmt.Sprintf("[override] the phone approval for %s could not be used: %s. This call was not allowed.", strings.Join(rules, ", "), why)}
	}
	raw, err := readRemoteToken(g.path)
	if err != nil || string(raw) != string(g.raw) {
		return deny("the approval's token changed or is gone")
	}
	now := time.Now().UTC()
	id, err := g.checker.Check(raw, g.findings, now)
	if err != nil || id != g.id {
		return deny("it no longer covers this call")
	}
	if err := g.checker.Spend(id, now); err != nil {
		return deny(err.Error())
	}
	_ = os.Remove(g.path)
	return Result{Decision: DecisionAllow, RuleID: rules[0], MatchedOverride: "phone:" + id}
}
