package gitgate

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/hive-controls/ops-kit/internal/denylist"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const (
	lsRemoteTimeout = 10 * time.Second
	maxLsRemoteRefs = 20000
	maxProbeBytes   = 1 << 20
)

// PushUpdate is one line of the pre-push hook's stdin:
// `<local ref> <local sha> <remote ref> <remote sha>`.
type PushUpdate struct {
	LocalRef  string
	LocalSHA  string
	RemoteRef string
	RemoteSHA string
}

func (u PushUpdate) isDelete() bool { return u.LocalSHA == zeroSHA || u.LocalSHA == "" }

func parsePushUpdates(raw []byte) []PushUpdate {
	var out []PushUpdate
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) >= 4 {
			out = append(out, PushUpdate{LocalRef: f[0], LocalSHA: f[1], RemoteRef: f[2], RemoteSHA: f[3]})
		}
	}
	return out
}

// remoteTips asks the remote itself what it has: one bounded `git ls-remote` of the URL the
// hook received. Local remote-tracking refs are never consulted for this: they go stale after
// a `git remote set-url`, and a stale one would skip history the remote does not have. An
// unreachable remote returns nothing, so only the old tips are excluded (scan more, never less).
func remoteTips(repoRoot, url string) []string {
	if strings.TrimSpace(url) == "" || strings.HasPrefix(url, "-") {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), lsRemoteTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "ls-remote", "--", url)
	cmd.Env = gitEnv()
	cmd.WaitDelay = time.Second
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil
	}
	var oids []string
	sc := bufio.NewScanner(io.LimitReader(out, 16<<20))
	for sc.Scan() && len(oids) < maxLsRemoteRefs {
		if oid, _, ok := strings.Cut(sc.Text(), "\t"); ok && len(oid) >= 40 {
			oids = append(oids, oid)
		}
	}
	if cmd.Wait() != nil {
		return nil
	}
	return oids
}

// gitLines runs one bounded git command with stdin and returns its stdout.
func gitLines(repoRoot string, stdin []byte, limit int, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repoRoot}, args...)...)
	cmd.Env = gitEnv()
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s failed", args[0])
	}
	if len(out) > limit {
		return nil, fmt.Errorf("git %s output larger than %d bytes", args[0], limit)
	}
	return out, nil
}

// existing returns the commit and tag ids among oids that this repository has. An error means
// git could not answer: callers treat that as "cannot tell", never as "none".
func existing(repoRoot string, oids []string) ([]string, error) {
	var in bytes.Buffer
	for _, o := range oids {
		if o != zeroSHA && validRev(o) {
			in.WriteString(o + "\n")
		}
	}
	if in.Len() == 0 {
		return nil, nil
	}
	out, err := gitLines(repoRoot, in.Bytes(), 64<<20, "cat-file", "--batch-check")
	if err != nil {
		return nil, err
	}
	var keep []string
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) == 3 && (f[1] == "commit" || f[1] == "tag") {
			keep = append(keep, f[0])
		}
	}
	return keep, nil
}

// publicBySignals reports whether any of the given objects carries a .opskit.yaml that says
// public. If git cannot even list them there is no way to tell, so the answer is yes (scan).
func publicBySignals(repoRoot string, signals []string) bool {
	have, err := existing(repoRoot, signals)
	return err != nil || anyPublicAt(repoRoot, have)
}

// anyPublicAt reports whether .opskit.yaml at any of the given commits says public_repo: true.
// A file that cannot be parsed counts as public: scanning more is the safe error.
func anyPublicAt(repoRoot string, oids []string) bool {
	var in bytes.Buffer
	for _, o := range oids {
		if o != zeroSHA && validRev(o) {
			in.WriteString(o + ":.opskit.yaml\n")
		}
	}
	if in.Len() == 0 {
		return false
	}
	out, err := gitLines(repoRoot, in.Bytes(), 16<<20, "cat-file", "--batch")
	if err != nil {
		return true // cannot tell: scan
	}
	return probeSaysPublic(out)
}

// probeSaysPublic reads `cat-file --batch` output for .opskit.yaml blobs. Anything it cannot
// read (a truncated body, a bad size, YAML that does not parse) counts as public.
func probeSaysPublic(out []byte) bool {
	r := bufio.NewReader(bytes.NewReader(out))
	for {
		head, err := r.ReadString('\n')
		if err != nil {
			return head != "" // a clean end of output has nothing left; a cut-off header does
		}
		f := strings.Fields(head)
		if len(f) != 3 {
			continue // "<rev> missing": no .opskit.yaml at that commit
		}
		size, perr := strconv.Atoi(f[2])
		if perr != nil || size < 0 || size > maxProbeBytes {
			return true
		}
		body := make([]byte, size+1)
		if _, err := io.ReadFull(r, body); err != nil {
			return true
		}
		var probe struct {
			PublicRepo bool `yaml:"public_repo"`
		}
		if yaml.Unmarshal(body[:size], &probe) != nil || probe.PublicRepo {
			return true
		}
	}
}

// scanRefNames applies the universal scrubs and the terms to the ref names being pushed.
func scanRefNames(refs []string, opts RangeOptions) []RangeFinding {
	so := denylist.Options{Terms: opts.Terms, StrictCredentials: true, IgnoreMarker: true}
	var out []RangeFinding
	for _, ref := range refs {
		for _, h := range denylist.ScanBytesWithOptions(ChanRefName, []byte(ref), so) {
			out = append(out, RangeFinding{Channel: ChanRefName, Scrub: h.Scrub, Message: "ref name: " + h.Message + " (name withheld)"})
		}
	}
	return out
}

// ParseRange splits `A..B` into the tip B and the known boundary A; a lone revision is a tip
// with no boundary (everything reachable from it).
func ParseRange(rng string) (tips, known []string, err error) {
	rng = strings.TrimSpace(rng)
	if strings.Contains(rng, "...") {
		return nil, nil, errors.New("symmetric ranges (A...B) are not supported; use A..B")
	}
	a, b, isRange := strings.Cut(rng, "..")
	if !isRange {
		a, b = "", rng
	}
	if b == "" {
		b = "HEAD"
	}
	if !validRev(b) || (a != "" && !validRev(a)) {
		return nil, nil, errors.New("unsupported revision in range")
	}
	if a != "" {
		known = []string{a}
	}
	return []string{b}, known, nil
}

// ScanRefs scans the ref names and every object reachable from tips that none of known
// reaches: the whole of what pushing those tips publishes.
func ScanRefs(repoRoot string, refs, tips, known []string, opts RangeOptions) (RangeReport, error) {
	names := scanRefNames(refs, opts)
	rep, err := ScanObjects(repoRoot, tips, known, opts)
	rep.Findings = append(names, rep.Findings...)
	return rep, err
}

// scanPushPrivacy is the pre-push gate for everything a push publishes. It runs for a
// repository that is public (the checked-out .opskit.yaml, the one at any pushed tip or old
// tip, or the one on the remote's default branch says public_repo: true, so one push cannot
// switch it off by flipping the flag) and for any repository when OPSKIT_DENYLIST_LITERALS is
// set. Any other repository behaves as before. With armedOnly (the repository set
// git_gate: false) it runs only when a private list is loaded, and does not ask the remote.
func scanPushPrivacy(repoRoot string, cfg formats.OpskitConfig, updates []PushUpdate, opts PrePushOptions, armedOnly bool) error {
	var tips, refs, oldTips []string
	for _, u := range updates {
		if u.isDelete() {
			continue
		}
		tips, refs = append(tips, u.LocalSHA), append(refs, u.RemoteRef)
		if u.RemoteSHA != zeroSHA {
			oldTips = append(oldTips, u.RemoteSHA)
		}
	}
	if len(tips) == 0 {
		return nil
	}
	resolver := paths.Default()
	envSet := false
	if v, ok := lookupEnv(resolver, denylist.EnvTermsFile); ok && strings.TrimSpace(v) != "" {
		envSet = true
	}
	// Public if any of these says so. Every signal is local: asking the remote would put a network
	// round trip in every push of every private repository. The remote's default branch is
	// read from the local tracking refs; a stale or missing one only means less scanning, and
	// the old tips cover the push that updates that branch. Stated limit: a new branch pushed
	// with the flag off at its tip, to a remote with no local tracking ref, is not recognised.
	signals := append(append([]string{}, tips...), oldTips...)
	if opts.RemoteName != "" {
		for _, d := range []string{"HEAD", "main", "master"} {
			signals = append(signals, "refs/remotes/"+opts.RemoteName+"/"+d)
		}
	}
	public := cfg.PublicRepo || publicBySignals(repoRoot, signals)
	if !public && !envSet {
		return nil
	}
	terms, status, err := ResolveTerms(resolver, repoRoot, public)
	if err != nil {
		return fmt.Errorf("git-gate pre-push refused: private terms list unavailable: %w", err)
	}
	if armedOnly && !status.Loaded {
		return nil
	}
	// A scan is going to run: ask the remote what it already has. If git cannot list them,
	// nothing is excluded (scan more).
	known, _ := existing(repoRoot, append(append([]string{}, oldTips...), remoteTips(repoRoot, opts.RemoteURL)...))
	ro := rangeOptionsFor(cfg, terms, opts.SkillPrefixes)
	ro.PublicRepo = public
	rep, err := ScanRefs(repoRoot, refs, tips, known, ro)
	if err != nil {
		return fmt.Errorf("git-gate pre-push refused: %w", err)
	}
	if len(rep.Findings) > 0 {
		return BlockedError("git-gate pre-push blocked", rep)
	}
	return nil
}

// ScanText scans free text that is published but is not a file or a commit, such as a
// pull request title and body. It applies the private terms and the universal scrubs, and
// the suppression marker suppresses nothing. It does not apply the AI-attribution rule: that
// rule guards commit history through policy.allow_ai_attribution, and the hosting platform's
// own attribution footer in a PR description is not history. Findings carry the line only.
func ScanText(raw []byte, opts RangeOptions) []RangeFinding {
	if bytes.IndexByte(raw, 0) >= 0 {
		return []RangeFinding{{Channel: ChanText, Scrub: "binary", Message: "text contains a NUL byte and was not scanned"}}
	}
	so := denylist.Options{Terms: opts.Terms, StrictCredentials: true, AllowAIAttribution: true, IgnoreMarker: true}
	var out []RangeFinding
	for _, h := range denylist.ScanBytesWithOptions(ChanText, raw, so) {
		out = append(out, RangeFinding{Channel: ChanText, Line: h.Line, Scrub: h.Scrub, Message: h.Message})
	}
	return out
}

// ReadScanText reads stdin for ScanText with a size bound.
func ReadScanText(r io.Reader) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, maxScanTextBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxScanTextBytes {
		return nil, fmt.Errorf("text larger than %d bytes", maxScanTextBytes)
	}
	return raw, nil
}

// rangeOptionsFor builds the scan options one repository gets from its config and the
// resolved private terms.
func rangeOptionsFor(cfg formats.OpskitConfig, terms *denylist.Terms, skillPrefixes []string) RangeOptions {
	var pol formats.PolicyConfig
	if cfg.Policy != nil {
		pol = *cfg.Policy
	}
	ro := RangeOptions{Terms: terms, PublicRepo: cfg.PublicRepo, AllowAIAttribution: pol.AllowAIAttribution}
	if !cfg.PublicRepo && len(pol.DenylistIgnore) > 0 {
		ro.IgnorePatterns = denylist.ExpandLocalSkillIgnorePatterns(pol.DenylistIgnore, skillPrefixes)
	}
	return ro
}

// BlockedError renders findings (at most ten lines) as one error; it never holds a value.
func BlockedError(prefix string, rep RangeReport) error {
	var b strings.Builder
	more := ""
	if rep.Truncated {
		more = "+"
	}
	fmt.Fprintf(&b, "%s: %d%s finding(s) in %d new commit(s)", prefix, len(rep.Findings), more, rep.Commits)
	for i, f := range rep.Findings {
		if i == 10 {
			fmt.Fprintf(&b, "\n  ... and %d more", len(rep.Findings)-10)
			break
		}
		b.WriteString("\n  " + f.String())
	}
	b.WriteString("\n(matched values are never printed; fix the commit identity, message, path or content and amend or rewrite before pushing)")
	return errors.New(b.String())
}
