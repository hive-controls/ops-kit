package gitgate

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/internal/denylist"
)

// Bounds for one scan. A scan that would exceed them fails (and so refuses the push)
// instead of passing on a partial look.
const (
	DefaultRangeTimeout = 2 * time.Minute
	DefaultMaxCommits   = 20000
	DefaultMaxObjects   = 500000
	DefaultMaxFindings  = 100
	maxStderrBytes      = 4 << 10
	maxScanTextBytes    = 4 << 20
)

// Channels name where in a push a finding sits. They never carry the matched value.
const (
	ChanAuthorName     = "author-name"
	ChanAuthorEmail    = "author-email"
	ChanCommitterName  = "committer-name"
	ChanCommitterEmail = "committer-email"
	ChanMessage        = "message"
	ChanHeader         = "commit-header"
	ChanPath           = "path"
	ChanContent        = "content"
	ChanObject         = "object"
	ChanRefName        = "ref-name"
	ChanTagName        = "tag-name"
	ChanTagTaggerName  = "tag-tagger-name"
	ChanTagTaggerEmail = "tag-tagger-email"
	ChanTagMessage     = "tag-message"
	ChanText           = "text"
)

// RangeOptions configures ScanObjects.
type RangeOptions struct {
	Terms              *denylist.Terms // private terms; nil means universal scrubs only
	PublicRepo         bool            // enables the metadata email rule (non-placeholder email refused)
	AllowAIAttribution bool            // policy.allow_ai_attribution
	IgnorePatterns     []string        // expanded policy.denylist_ignore (private repos only); never hides credentials or terms
	Timeout            time.Duration   // DefaultRangeTimeout when zero
	MaxCommits         int             // DefaultMaxCommits when zero
	MaxObjects         int             // DefaultMaxObjects when zero
	MaxFindings        int             // DefaultMaxFindings when zero
}

// RangeFinding is one hit. It says where, never what: no matched text, no term, no
// identity value. File is empty when the path itself was the hit.
type RangeFinding struct {
	Commit  string `json:"commit,omitempty"` // first commit that brings the object in
	Object  string `json:"object,omitempty"` // blob or tree id (shortened)
	Channel string `json:"channel"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Scrub   string `json:"scrub"`
	Message string `json:"message"`
}

// String renders the finding as `<commit7> <channel> <file>:<line> [scrub] message`.
func (f RangeFinding) String() string {
	var b strings.Builder
	if f.Commit != "" {
		b.WriteString(shortSHA(f.Commit) + " ")
	}
	b.WriteString(f.Channel)
	switch {
	case f.File != "":
		b.WriteString(" " + f.File)
		if f.Line > 0 {
			b.WriteString(":" + strconv.Itoa(f.Line))
		}
	case f.Object != "":
		b.WriteString(" object " + f.Object)
		if f.Line > 0 {
			b.WriteString(":" + strconv.Itoa(f.Line))
		}
	case f.Line > 0:
		b.WriteString(" line " + strconv.Itoa(f.Line))
	}
	return b.String() + " [" + f.Scrub + "] " + f.Message
}

func shortSHA(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

// RangeReport is the result of a scan.
type RangeReport struct {
	Commits   int            `json:"commits"`
	Findings  []RangeFinding `json:"findings"`
	Truncated bool           `json:"truncated,omitempty"` // MaxFindings reached; more may exist
}

func (o RangeOptions) withDefaults() RangeOptions {
	if o.Timeout <= 0 {
		o.Timeout = DefaultRangeTimeout
	}
	if o.MaxCommits <= 0 {
		o.MaxCommits = DefaultMaxCommits
	}
	if o.MaxObjects <= 0 {
		o.MaxObjects = DefaultMaxObjects
	}
	if o.MaxFindings <= 0 {
		o.MaxFindings = DefaultMaxFindings
	}
	return o
}

var errStopScan = errors.New("finding limit reached")

// gitEnv is the environment every scan-side git process runs in: replace refs are ignored
// (a `git replace` must not hide an object from the scan), and nothing prompts.
func gitEnv() []string {
	return append(os.Environ(), "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0")
}

func validRev(r string) bool {
	return r != "" && !strings.HasPrefix(r, "-") && !strings.HasPrefix(r, "^") && !strings.ContainsAny(r, " \t\x00\r\n")
}

// ScanObjects scans every object reachable from tips and not from known, reading the git
// objects themselves (`rev-list --objects` piped to one `cat-file --batch`), not a log:
//   - commit and tag objects whole: every header (author, committer, tagger, gpgsig, mergetag,
//     unknown ones) and the message;
//   - trees: each entry name, reported by position with the name withheld;
//   - blobs whole, with real line numbers. A blob with a NUL byte gets the private terms only,
//     matched on its raw bytes and on its UTF-16 readings. A blob over MaxStagedBlobBytes is a
//     finding, never a silent skip.
//
// Each object is reported once, with the first commit that brings it in.
func ScanObjects(repoRoot string, tips, known []string, opts RangeOptions) (RangeReport, error) {
	opts = opts.withDefaults()
	if len(tips) == 0 {
		return RangeReport{}, errors.New("scan: no revision given")
	}
	var revs bytes.Buffer
	for _, t := range tips {
		if !validRev(t) {
			return RangeReport{}, errors.New("scan: unsupported revision argument")
		}
		revs.WriteString(t + "\n")
	}
	for _, k := range known {
		if !validRev(k) {
			return RangeReport{}, errors.New("scan: unsupported revision argument")
		}
		revs.WriteString("^" + k + "\n")
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.Timeout)
	defer cancel()
	list, err := listObjects(ctx, repoRoot, revs.Bytes(), opts.MaxObjects)
	if err != nil {
		return RangeReport{}, deadlineAware(ctx, opts, err)
	}
	// IgnoreMarker: commit and tag objects and names never honour the suppression marker;
	// blob content turns it back on for the universal scrubs (blobObject).
	s := &objScanner{opts: opts, scan: denylist.Options{Terms: opts.Terms, StrictCredentials: true, AllowAIAttribution: opts.AllowAIAttribution, IgnoreMarker: true}}
	err = s.catFile(ctx, repoRoot, list)
	switch {
	case errors.Is(err, errStopScan):
		s.report.Truncated = true
		err = nil
	case err != nil:
		return s.report, deadlineAware(ctx, opts, err)
	}
	return s.report, nil
}

func deadlineAware(ctx context.Context, opts RangeOptions, err error) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("scan exceeded %s; refusing rather than passing a partial scan", opts.Timeout)
	}
	return fmt.Errorf("scan: %w", err)
}

type objRef struct{ oid, path string }

// listObjects runs `git rev-list --objects --in-commit-order --stdin`: commits first-seen
// order, each followed by the trees and blobs it first brings in.
func listObjects(ctx context.Context, repoRoot string, revs []byte, maxObjects int) ([]objRef, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "rev-list", "--objects", "--in-commit-order", "--stdin")
	cmd.Env = gitEnv()
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdin = bytes.NewReader(revs)
	var stderr limitedBuffer
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start git: %w", err)
	}
	var list []objRef
	var readErr error
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		oid, path, _ := strings.Cut(sc.Text(), " ")
		if list = append(list, objRef{oid, path}); len(list) > maxObjects {
			readErr = fmt.Errorf("more than %d new objects; refusing rather than passing a partial scan (push in smaller steps)", maxObjects)
			break
		}
	}
	if readErr == nil {
		readErr = sc.Err()
	}
	if readErr != nil {
		_ = cmd.Cancel()
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, readErr
	}
	if waitErr != nil {
		return nil, fmt.Errorf("git rev-list failed: %v: %s", waitErr, strings.TrimSpace(stderr.String()))
	}
	return list, nil
}

type objScanner struct {
	opts   RangeOptions
	scan   denylist.Options
	report RangeReport
	commit string // last commit seen: the one that first brings in the objects after it
}

func (s *objScanner) emit(f RangeFinding) error {
	if f.Commit == "" {
		f.Commit = s.commit
	}
	s.report.Findings = append(s.report.Findings, f)
	if len(s.report.Findings) >= s.opts.MaxFindings {
		return errStopScan
	}
	return nil
}

// catFile streams every listed object through one `git cat-file --batch`.
func (s *objScanner) catFile(ctx context.Context, repoRoot string, list []objRef) error {
	if len(list) == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, "git", "-C", repoRoot, "cat-file", "--batch")
	cmd.Env = gitEnv()
	cmd.WaitDelay = 2 * time.Second
	var stderr limitedBuffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start git: %w", err)
	}
	go func() {
		w := bufio.NewWriterSize(in, 64<<10)
		for _, o := range list {
			if _, err := w.WriteString(o.oid + "\n"); err != nil {
				break
			}
		}
		_ = w.Flush()
		_ = in.Close()
	}()

	r := bufio.NewReaderSize(out, 1<<20)
	var runErr error
	for _, o := range list {
		if runErr = s.object(r, o); runErr != nil {
			break
		}
	}
	if runErr != nil {
		_ = cmd.Cancel()
	}
	waitErr := cmd.Wait()
	switch {
	case runErr != nil:
		return runErr
	case waitErr != nil:
		return fmt.Errorf("git cat-file failed: %v: %s", waitErr, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// object reads one `cat-file --batch` response and scans it.
func (s *objScanner) object(r *bufio.Reader, o objRef) error {
	head, err := r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("read object header: %w", err)
	}
	f := strings.Fields(head)
	if len(f) != 3 {
		return fmt.Errorf("object %s is missing from this repository; refusing rather than skipping it", shortSHA(o.oid))
	}
	typ := f[1]
	size, err := strconv.ParseInt(f[2], 10, 64)
	if err != nil || size < 0 {
		return errors.New("unexpected cat-file output")
	}
	oid := f[0]
	if size > MaxStagedBlobBytes {
		if _, err := io.CopyN(io.Discard, r, size+1); err != nil {
			return err
		}
		if typ == "commit" {
			s.commit = oid
			s.report.Commits++
		}
		return s.emit(RangeFinding{Object: shortSHA(oid), Channel: ChanObject, File: s.shownPath(o.path), Scrub: "oversized-object",
			Message: fmt.Sprintf("%s larger than %d bytes was not scanned", typ, MaxStagedBlobBytes)})
	}
	data := make([]byte, size+1)
	if _, err := io.ReadFull(r, data); err != nil {
		return fmt.Errorf("read object: %w", err)
	}
	data = data[:size]
	switch typ {
	case "commit":
		s.commit = oid
		s.report.Commits++
		if s.report.Commits > s.opts.MaxCommits {
			return fmt.Errorf("more than %d new commits; refusing rather than passing a partial scan (push in smaller steps)", s.opts.MaxCommits)
		}
		return s.commitObject(data)
	case "tag":
		return s.tagText(data)
	case "tree":
		return s.treeObject(oid, data)
	case "blob":
		return s.blobObject(oid, o.path, data)
	}
	return nil
}

// text scans text that is not file content. The marker suppresses nothing here.
func (s *objScanner) text(channel, label string, raw []byte) error {
	if bytes.IndexByte(raw, 0) >= 0 {
		return s.emit(RangeFinding{Channel: channel, Scrub: "binary", Message: label + " contains a NUL byte and was not scanned"})
	}
	for _, h := range denylist.ScanBytesWithOptions(channel, raw, s.scan) {
		if err := s.emit(RangeFinding{Channel: channel, Line: h.Line, Scrub: h.Scrub, Message: h.Message}); err != nil {
			return err
		}
	}
	return nil
}

// splitObject splits a commit or tag object into its header block (continuation lines folded
// into their header) and message.
func splitObject(data []byte) (headers [][2]string, message []byte) {
	head, msg, _ := bytes.Cut(data, []byte("\n\n"))
	for _, line := range strings.Split(string(head), "\n") {
		if strings.HasPrefix(line, " ") && len(headers) > 0 {
			headers[len(headers)-1][1] += "\n" + line[1:]
			continue
		}
		k, v, _ := strings.Cut(line, " ")
		headers = append(headers, [2]string{k, v})
	}
	return headers, msg
}

func (s *objScanner) commitObject(data []byte) error {
	headers, msg := splitObject(data)
	for _, h := range headers {
		var err error
		switch h[0] {
		case "tree", "parent":
		case "author":
			err = s.identity("author", h[1])
		case "committer":
			err = s.identity("committer", h[1])
		case "mergetag":
			err = s.tagText([]byte(h[1]))
		default:
			err = s.text(ChanHeader, "commit header", []byte(h[0]+" "+h[1]))
		}
		if err != nil {
			return err
		}
	}
	return s.text(ChanMessage, "commit message", msg)
}

func (s *objScanner) tagText(data []byte) error {
	headers, msg := splitObject(data)
	for _, h := range headers {
		var err error
		switch h[0] {
		case "object", "type":
		case "tag":
			err = s.text(ChanTagName, "tag name", []byte(h[1]))
		case "tagger":
			err = s.identity("tagger", h[1])
		default:
			err = s.text(ChanHeader, "tag header", []byte(h[0]+" "+h[1]))
		}
		if err != nil {
			return err
		}
	}
	return s.text(ChanTagMessage, "tag message", msg)
}

// identity applies the name and email rules to `Name <email> 1700000000 +0000`.
func (s *objScanner) identity(role, ident string) error {
	name, email := splitIdent(ident)
	nameChan, emailChan := ChanAuthorName, ChanAuthorEmail
	switch role {
	case "committer":
		nameChan, emailChan = ChanCommitterName, ChanCommitterEmail
	case "tagger":
		nameChan, emailChan = ChanTagTaggerName, ChanTagTaggerEmail
	}
	if s.opts.Terms.Match(name) {
		if err := s.emit(RangeFinding{Channel: nameChan, Scrub: denylist.ScrubLiteral, Message: "name matches a private term (value withheld)"}); err != nil {
			return err
		}
	}
	if s.opts.Terms.Match(email) {
		if err := s.emit(RangeFinding{Channel: emailChan, Scrub: denylist.ScrubLiteral, Message: "email matches a private term (value withheld)"}); err != nil {
			return err
		}
	}
	if s.opts.PublicRepo { // an address typed into the name field is published all the same
		for _, h := range denylist.ScanBytesWithOptions(nameChan, []byte(name), s.scan) {
			if h.Scrub == "email" {
				return s.emit(RangeFinding{Channel: nameChan, Scrub: h.Scrub, Message: "non-placeholder email address in " + role + " name (use a noreply address; value withheld)"})
			}
		}
	}
	if s.opts.PublicRepo && strings.Contains(email, "@") && !denylist.EmailIsPlaceholder(email) {
		return s.emit(RangeFinding{Channel: emailChan, Scrub: "email", Message: "non-placeholder email address in " + role + " metadata (use a noreply address; value withheld)"})
	}
	return nil
}

// splitIdent splits `Name <email> 1700000000 +0000`.
func splitIdent(v string) (name, email string) {
	lt, gt := strings.IndexByte(v, '<'), strings.IndexByte(v, '>')
	if lt < 0 || gt < lt {
		return strings.TrimSpace(v), ""
	}
	return strings.TrimSpace(v[:lt]), v[lt+1 : gt]
}

// treeObject scans every entry name; a hit is reported by position, never by name.
func (s *objScanner) treeObject(oid string, data []byte) error {
	hashLen := 20
	if len(oid) == 64 {
		hashLen = 32
	}
	for i, rest := 1, data; len(rest) > 0; i++ {
		sp := bytes.IndexByte(rest, ' ')
		nul := bytes.IndexByte(rest, 0)
		if sp < 0 || nul < sp || len(rest) < nul+1+hashLen {
			return fmt.Errorf("malformed tree object %s", shortSHA(oid))
		}
		name := rest[sp+1 : nul]
		rest = rest[nul+1+hashLen:]
		for _, h := range denylist.ScanBytesWithOptions(ChanPath, name, s.scan) {
			if err := s.emit(RangeFinding{Object: shortSHA(oid), Channel: ChanPath, Scrub: h.Scrub,
				Message: fmt.Sprintf("tree entry #%d name: %s (name withheld)", i, h.Message)}); err != nil {
				return err
			}
		}
	}
	return nil
}

// shownPath is the path as it may be printed: empty when the path itself is a hit.
func (s *objScanner) shownPath(path string) string {
	if path == "" || len(denylist.ScanBytesWithOptions(ChanPath, []byte(path), s.scan)) > 0 {
		return ""
	}
	return path
}

func (s *objScanner) blobObject(oid, path string, data []byte) error {
	shown := s.shownPath(path)
	if bytes.IndexByte(data, 0) >= 0 {
		if s.opts.Terms.MatchBinary(data) {
			return s.emit(RangeFinding{Object: shortSHA(oid), Channel: ChanContent, File: shown, Scrub: denylist.ScrubLiteral,
				Message: "binary or UTF-16 file matches a private term, read raw or as UTF-16 (value withheld)"})
		}
		return nil
	}
	ignored := !s.opts.PublicRepo && len(s.opts.IgnorePatterns) > 0 && denylist.MatchIgnorePath(path, s.opts.IgnorePatterns)
	fileOpts := s.scan
	fileOpts.IgnoreMarker = false // file content: the marker keeps its meaning for the universal scrubs
	for _, h := range denylist.ScanBytesWithOptions(path, data, fileOpts) {
		if ignored && !denylist.IsCredentialScrub(h.Scrub) {
			continue
		}
		if err := s.emit(RangeFinding{Object: shortSHA(oid), Channel: ChanContent, File: shown, Line: h.Line, Scrub: h.Scrub, Message: h.Message}); err != nil {
			return err
		}
	}
	return nil
}

type limitedBuffer struct{ buf []byte }

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := maxStderrBytes - len(l.buf); room > 0 {
		if len(p) > room {
			l.buf = append(l.buf, p[:room]...)
		} else {
			l.buf = append(l.buf, p...)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string { return string(l.buf) }
