package approvals

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The digests below are pure functions with fixed test vectors (digest_test.go), so the daemon, the verifier and
// the server-side display can be checked against them. LP(x) = uint32_be(len(x)) ‖ x.

// Domain strings of the digests.
const (
	CommandDigestDomain  = "opskit-command/v1"
	CooldownDigestDomain = "opskit-command-cooldown/v1"
	ChallengeDomain      = "opskit-remote-approval/v1"
)

// LP is the length-prefixed encoding every digest uses.
func LP(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

// NormalizePath is the spelling a path has in a digest: surrounding spaces trimmed, backslashes as slashes, cleaned
// lexically (path.Clean, a leading "//" of a network path kept), and a Windows drive letter in upper case. The empty path stays empty. It reads no file.
func NormalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, `\`, "/")
	unc := strings.HasPrefix(p, "//") // a network path keeps its two leading slashes
	p = path.Clean(p)
	if unc {
		p = "/" + p
	}
	if len(p) >= 2 && p[1] == ':' && (p[0] >= 'a' && p[0] <= 'z') {
		p = string(p[0]-'a'+'A') + p[1:]
	}
	return p
}

// CommandInput is the exact call a request is for.
type CommandInput struct {
	Tool      string
	Command   string // the exact bytes the agent sent
	Paths     []string
	Cwd       string
	RepoRoot  string
	Harness   string
	SessionID string
}

func joinedPaths(ps []string) string {
	n := make([]string, 0, len(ps))
	for _, p := range ps {
		n = append(n, NormalizePath(p))
	}
	sort.Strings(n)
	return strings.Join(n, "\x00")
}

// CommandDigest is ADR-0008 Decision 6 with the amendment's A5 fields, as lowercase hex:
//
//	SHA-256( LP("opskit-command/v1") ‖ LP(tool) ‖ LP(command) ‖ LP(join(sorted(normalised paths), NUL))
//	         ‖ LP(normalised cwd) ‖ LP(normalised repo_root) ‖ LP(harness) ‖ LP(session_id) )
//
// It refuses an input with a NUL in any field or path (ErrNULInInput): the paths are joined with NUL, so a path
// holding one would give the digest of another list of paths. No operating system accepts NUL in a path.
func CommandDigest(in CommandInput) (string, error) {
	if err := checkNoNUL(in); err != nil {
		return "", err
	}
	h := sha256.New()
	for _, f := range []string{CommandDigestDomain, in.Tool, in.Command, joinedPaths(in.Paths), NormalizePath(in.Cwd), NormalizePath(in.RepoRoot), in.Harness, in.SessionID} {
		h.Write(LP([]byte(f)))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ErrNULInInput is returned for a command input or a request field that holds a NUL byte.
var ErrNULInInput = errors.New("a field of the request holds a NUL byte")

func checkNoNUL(in CommandInput) error {
	for _, f := range append([]string{in.Tool, in.Command, in.Cwd, in.RepoRoot, in.Harness, in.SessionID}, in.Paths...) {
		if strings.IndexByte(f, 0) >= 0 {
			return ErrNULInInput
		}
	}
	return nil
}

var (
	safeRuleID      = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	hexActionDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// checkCovers refuses a covered finding whose rule id is not safe kebab case or whose action digest is not 64
// lowercase hex characters. The challenge joins each list with NUL, so only such values keep it one-to-one; every
// rule id and every policy.ActionDigest has this shape.
func checkCovers(covers []Covered) error {
	for _, c := range covers {
		if !safeRuleID.MatchString(c.RuleID) {
			return errors.New("a covered rule id is not lower-case kebab case")
		}
		if !hexActionDigest.MatchString(c.ActionDigest) {
			return errors.New("a covered action digest is not 64 lower-case hex characters")
		}
	}
	return nil
}

// CooldownDigest names a command for the refusal cooldown: CommandDigest without the harness and the session, so a
// refused command stays refused for RefusalCooldown in every session on the machine.
//
//	SHA-256( LP("opskit-command-cooldown/v1") ‖ LP(tool) ‖ LP(command) ‖ LP(join(sorted(normalised paths), NUL))
//	         ‖ LP(normalised cwd) ‖ LP(normalised repo_root) )
func CooldownDigest(in CommandInput) string {
	h := sha256.New()
	for _, f := range []string{CooldownDigestDomain, in.Tool, in.Command, joinedPaths(in.Paths), NormalizePath(in.Cwd), NormalizePath(in.RepoRoot)} {
		h.Write(LP([]byte(f)))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Covered is one finding a request covers.
type Covered struct {
	RuleID       string `json:"rule_id"`
	ActionKey    string `json:"action_key"`
	ActionDigest string `json:"action_digest"`
}

// ChallengeInput is what the challenge binds.
type ChallengeInput struct {
	RequestID     string
	MachineID     string
	Covers        []Covered
	CommandDigest string
	ExpiresAt     time.Time
	Nonce         []byte // 16 random bytes
}

// Challenge is ADR-0008 Decision 2 for a request that covers every finding of one command (amendment A9):
//
//	SHA-256( LP("opskit-remote-approval/v1") ‖ LP(request_id) ‖ LP(machine_id) ‖ LP(rule_ids) ‖ LP(action_digests)
//	         ‖ LP(command_digest) ‖ LP(expires_at) ‖ LP(nonce) )
//
// rule_ids and action_digests are the covered findings sorted by (rule_id, action_digest), each list joined with
// NUL in that one order; command_digest is CommandDigest's hex text; expires_at is RFC 3339 in UTC, whole seconds;
// nonce is the 16 raw bytes.
func Challenge(in ChallengeInput) [32]byte {
	covers := append([]Covered(nil), in.Covers...)
	sort.Slice(covers, func(i, j int) bool {
		if covers[i].RuleID != covers[j].RuleID {
			return covers[i].RuleID < covers[j].RuleID
		}
		return covers[i].ActionDigest < covers[j].ActionDigest
	})
	ids := make([]string, len(covers))
	digests := make([]string, len(covers))
	for i, c := range covers {
		ids[i], digests[i] = c.RuleID, c.ActionDigest
	}
	h := sha256.New()
	for _, f := range [][]byte{
		[]byte(ChallengeDomain), []byte(in.RequestID), []byte(in.MachineID),
		[]byte(strings.Join(ids, "\x00")), []byte(strings.Join(digests, "\x00")),
		[]byte(in.CommandDigest), []byte(in.ExpiresAt.UTC().Format(time.RFC3339)), in.Nonce,
	} {
		h.Write(LP(f))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ApprovalCode is the 8-character code a person compares: the first 4 bytes of the challenge, lowercase hex.
func ApprovalCode(challenge [32]byte) string { return hex.EncodeToString(challenge[:4]) }

// ChallengeText is the challenge as the authenticator receives it: base64url without padding.
func ChallengeText(challenge [32]byte) string {
	return base64.RawURLEncoding.EncodeToString(challenge[:])
}
