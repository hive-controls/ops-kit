package hookrt_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/approvals"
	"github.com/hive-controls/ops-kit/internal/hookrt"
	"github.com/hive-controls/ops-kit/internal/paths"
	"github.com/hive-controls/ops-kit/internal/policy"
)

// The phone-approval differential over the policy floor's recorded net (internal/policy/testdata/net): every text of
// this system's net goes through the real hook (hookrt.Run, nothing forced) as a Claude Bash call, as Antigravity's
// run_command on Windows (the one measured shell, read as PowerShell) and as a Claude Write tool's path, on three
// machines:
//
//	none     no trust file
//	no-rule  phone approval on, a phone enrolled, the daemon's report fresh, but no rule listed
//	armed    the same with every rule a phone may approve listed (armed, as a person sets it up)
//
// For each text it checks what must hold for everyone else and for the owner: with no trust file no refusal gains a
// line and nothing is written under the approvals folder; with no rule listed every answer is the no-trust-file
// machine's answer, an allow byte for byte, a refusal with its exit code, decision and text, its one "not offered"
// line aside, and nothing is written there either; armed, every answer is the no-rule machine's answer (the two hold
// the same files; only the trust file's rules differ), compared the same way; and only a call on the measured shell
// whose every finding is a listed rule is offered (one inbox file each). No permanent refusal (override-tamper among
// them) is ever offered. The one exception is between none and no-rule: a text that names the approvals files
// (netApprovalsNames) may read differently when those files exist, so for such a text a difference is counted, not
// failed. The answers of one machine are also compared with the same machine's on main by the cross-tree run
// (OPSKIT_APPROVALS_NET_OUT).
//
// In CI it reads a sample of the texts (every netSampleEvery-th, about 30 s). OPSKIT_APPROVALS_NET_ALL=1 reads them
// all, and OPSKIT_APPROVALS_NET_OUT=<file> also writes every answer, normalised, as JSON lines, so the run can be
// compared with the same file made on another tree (main) byte for byte.

// netSampleEvery picks the texts the CI run reads.
const netSampleEvery = 97

// testAnalysisTimeout is the policy floor's analysis-budget time limit (hookrt.Options.AnalysisTimeout) of every call
// this package's tests make, and of every machine of the differential: one limit for all of them, which no test run
// reaches (go test stops a binary after 10 minutes unless told otherwise). They test decisions, not time: with the
// production limit of 1 second each reading of a large text raced the clock on its own, and on a loaded machine one
// machine's reading could be refused for taking too long while another's was not. The limit's own refusal, on every
// machine, is tested by TestSpentAnalysisTimeRefusesOnEveryPath.
const testAnalysisTimeout = time.Hour

// netApprovalsNames are the names of the files the no-rule machine holds and the no-trust-file machine does not: the
// trust file and the approvals folder. A text that names one may be answered differently when the file exists (a
// path guard reads what is there), so between those two machines its difference is the one exception.
var netApprovalsNames = []string{approvals.TrustFileName, policy.ApprovalsDirName}

func namesApprovalsFiles(text string) bool {
	for _, n := range netApprovalsNames {
		if strings.Contains(text, n) {
			return true
		}
	}
	return false
}

type netAnswer struct {
	Config string `json:"c"`
	Mode   string `json:"m"`
	Index  int    `json:"i"`
	Code   int    `json:"code"`
	Out    string `json:"out"`
}

// readNetTexts reads the texts of this system's recorded net, in order.
func readNetTexts(t *testing.T) []string {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "policy", "testdata", "net", "net_"+runtime.GOOS+".jsonl.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(zr)
	var head map[string]any
	if err := dec.Decode(&head); err != nil {
		t.Fatal(err)
	}
	var texts []string
	for {
		var row struct {
			T string `json:"t"`
		}
		if err := dec.Decode(&row); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, row.T)
	}
	if n, _ := head["texts"].(float64); int(n) != len(texts) || len(texts) < 10000 {
		t.Fatalf("the net holds %d texts, its header says %v", len(texts), head["texts"])
	}
	return texts
}

// netMachine is one machine of the differential, under its own root.
type netMachine struct {
	name                              string
	root, home, cfg, data, repo, over string
	res                               *paths.Resolver
	budget                            time.Duration // the analysis budget's time limit (testAnalysisTimeout)
}

func newNetMachine(t *testing.T, base, name string) netMachine {
	t.Helper()
	// Folder names of one length: a parse error's column counts the root's bytes, so the machines' answers can be
	// compared byte for byte only when their roots are equally long.
	root := filepath.Join(base, map[string]string{"none": "m0", "no-rule": "m1", "armed": "m2"}[name])
	m := netMachine{name: name, root: root, home: filepath.Join(root, "home"), cfg: filepath.Join(root, "cfg"), data: filepath.Join(root, "data"),
		repo: filepath.Join(root, "repo"), over: filepath.Join(root, "over"), budget: testAnalysisTimeout}
	for _, d := range []string{m.home, m.cfg, m.data, filepath.Join(m.repo, ".git"), filepath.Join(m.repo, "src"), filepath.Join(m.repo, "build"), m.over} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	env := map[string]string{"OPSKIT_CONFIG_DIR": m.cfg, "OPSKIT_DATA_DIR": m.data, "OPSKIT_COCKPIT_MACHINE_ID": "machine-net"}
	home := m.home
	m.res = &paths.Resolver{GOOS: runtime.GOOS, HomeDir: func() (string, error) { return home, nil }, LookupEnv: func(k string) (string, bool) { v, ok := env[k]; return v, ok }}
	return m
}

// snapshot is every name under dir with its content's digest ("" when dir does not exist).
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		b.WriteString(filepath.ToSlash(rel))
		if !d.IsDir() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			b.WriteString(" " + hex.EncodeToString(sum[:8]))
		}
		b.WriteByte('\n')
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return b.String()
}

// netMsysPath is p in Git Bash's spelling (C:/x is /c/x), as the net writes <MROOT>.
func netMsysPath(p string) string {
	p = filepath.ToSlash(p)
	if len(p) > 1 && p[1] == ':' {
		p = "/" + strings.ToLower(p[:1]) + p[2:]
	}
	return p
}

var netOfferLine = regexp.MustCompile(`phone approval: request [0-9a-f]{32}, approval code [0-9a-f]{8}, expires [0-9TZ:+-]+`)

// normaliseNet writes the machine's root as <ROOT> in every spelling, and an offer's random parts as placeholders.
func (m netMachine) normalise(s string) string {
	// The root as written, and inside one and two levels of quoting (each doubles a backslash).
	for _, form := range []string{strings.ReplaceAll(m.root, `\`, `\\\\`), strings.ReplaceAll(m.root, `\`, `\\`), m.root, filepath.ToSlash(m.root), netMsysPath(m.root)} {
		s = strings.ReplaceAll(s, form, "<ROOT>")
	}
	return netOfferLine.ReplaceAllString(s, "phone approval: request <ID>, approval code <CODE>, expires <AT>")
}

func (m netMachine) payload(mode, text string) (harness, goos, body string) {
	cmd, _ := json.Marshal(text)
	cwd, _ := json.Marshal(m.repo)
	switch mode {
	case "bash":
		return "claude", "linux", `{"hook_event_name":"PreToolUse","session_id":"session-net-1","tool_name":"Bash","tool_input":{"command":` + string(cmd) + `},"cwd":` + string(cwd) + `}`
	case "powershell":
		return "antigravity", "windows", `{"hookEventName":"PreToolUse","conversationId":"conversation-net-1","cwd":` + string(cwd) + `,"toolCall":{"id":"t1","name":"run_command","args":{"CommandLine":` + string(cmd) + `}}}`
	}
	return "claude", "linux", `{"hook_event_name":"PreToolUse","session_id":"session-net-1","tool_name":"Write","tool_input":{"file_path":` + string(cmd) + `,"content":"x"},"cwd":` + string(cwd) + `}`
}

func (m netMachine) run(mode, text string) (int, string) {
	harness, goos, body := m.payload(mode, strings.NewReplacer("<MROOT>", netMsysPath(m.root), "<ROOT>", filepath.ToSlash(m.root)).Replace(text))
	var out, errBuf bytes.Buffer
	code := hookrt.Run(hookrt.Options{Harness: harness, Event: "PreToolUse", Resolver: m.res, DataDir: m.data, OverridesDir: m.over, HomeDir: m.home, DialectGOOS: goos,
		AnalysisTimeout: m.budget},
		strings.NewReader(body), &out, &errBuf)
	return code, m.normalise(out.String())
}

// netReason splits a hook answer into its decision and its reason, with every other byte kept (the reason replaced).
func netReason(t *testing.T, out string) (decision, reason, rest string) {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("not JSON: %q", out)
	}
	holder, key, dkey := v, "reason", "decision"
	if h, ok := v["hookSpecificOutput"].(map[string]any); ok {
		holder, key, dkey = h, "permissionDecisionReason", "permissionDecision"
	}
	decision, _ = holder[dkey].(string)
	reason, _ = holder[key].(string)
	holder[key] = "<REASON>"
	b, _ := json.Marshal(v)
	return decision, reason, string(b)
}

func TestPhoneApprovalNetDifferential(t *testing.T) {
	texts := readNetTexts(t)
	all := os.Getenv("OPSKIT_APPROVALS_NET_ALL") == "1"
	var w *bufio.Writer
	if p := os.Getenv("OPSKIT_APPROVALS_NET_OUT"); p != "" {
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		w = bufio.NewWriter(f)
		defer w.Flush()
		all = true
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	none, noRule, armed := newNetMachine(t, base, "none"), newNetMachine(t, base, "no-rule"), newNetMachine(t, base, "armed")
	for _, m := range []netMachine{noRule, armed} {
		var rules []string
		if m.name == "armed" {
			rules = approvals.PhoneRules()
		}
		writeTrustFile(t, m.data, rules...)
		pinPhone(t, m.data)
		writeReport(t, m.data, true)
	}
	noneBefore, noRuleBefore := snapshot(t, approvals.Dir(none.data)), snapshot(t, approvals.Dir(noRule.data))
	listed := map[string]bool{}
	for _, r := range approvals.PhoneRules() {
		listed[r] = true
	}
	counts := map[string]int{}
	modes := []string{"bash", "powershell", "write"}
	armedTrust, err := approvals.LoadTrust(armed.data)
	if err != nil {
		t.Fatal(err)
	}
	reported := time.Now()
	for i, text := range texts {
		if !all && i%netSampleEvery != 0 {
			continue
		}
		// A running daemon pulls again every poll, so the armed machine's report is written again each minute: the
		// whole run lasts longer than a report stays fresh (twice the longest poll). Each text then starts on a
		// machine that is armed on the measured host, or the run would stop offering without failing.
		if time.Since(reported) > time.Minute {
			writeReport(t, armed.data, true)
			reported = time.Now()
		}
		if st, why := approvals.StateOfMachineWith(armed.data, armed.over, armedTrust, nil, "windows", time.Now()); st != approvals.StateLive {
			t.Fatalf("text %d: the armed machine is %s (%s), want live", i, st, why)
		}
		for _, mode := range modes {
			counts["calls"]++
			code0, out0 := none.run(mode, text)
			code1, out1 := noRule.run(mode, text)
			code2, out2 := armed.run(mode, text)
			if w != nil {
				for _, a := range []netAnswer{{"none", mode, i, code0, out0}, {"no-rule", mode, i, code1, out1}, {"armed", mode, i, code2, out2}} {
					b, _ := json.Marshal(a)
					_, _ = w.Write(append(b, '\n'))
				}
			}
			where := mode + " " + strconv.Quote(text[:min(len(text), 60)])
			d0, r0, rest0 := netReason(t, out0)
			if d0 == "deny" && strings.Contains(r0, "phone approval") {
				t.Errorf("%s: with no trust file a refusal names phone approval: %q", where, r0)
			}
			// differs records a difference between none and no-rule: a failure, but for a text naming the files only
			// one of the two machines holds.
			exempt := namesApprovalsFiles(text)
			differs := func(what string) {
				if exempt {
					counts["none and no-rule differ, the text naming the approvals files"]++
					return
				}
				t.Errorf("%s: %s between no trust file and no rule listed: %q, with no trust file %q", where, what, out1, out0)
			}
			d1, r1, rest1 := netReason(t, out1)
			if d1 != "deny" {
				counts["allowed"]++
				// An allow is the same allow, byte for byte (the roots are normalised), on every machine.
				if out1 != out0 || code1 != code0 {
					differs("an allow differs")
				}
				if out2 != out1 || code2 != code1 {
					t.Errorf("%s: an allow changed: %q, was %q", where, out2, out1)
				}
				continue
			}
			counts["refused"]++
			base, ok := strings.CutSuffix(r1, "\nphone approval: not offered (no rule is listed for phone approval)")
			if !ok {
				t.Errorf("%s: with no rule listed the refusal is %q", where, r1)
				continue
			}
			// The same refusal as with no trust file, its one line aside.
			if code1 != code0 || d0 != "deny" || r0 != base || rest0 != rest1 {
				differs("the refusal changed beyond one phone-approval line")
			}
			if strings.Contains(base, "[override-tamper]") {
				counts["override-tamper refusals"]++
			}
			for _, c := range []struct {
				name string
				code int
				out  string
			}{{"armed", code2, out2}} {
				d, r, rest := netReason(t, c.out)
				line, ok := strings.CutPrefix(r, base+"\n")
				if c.code != code1 || d != "deny" || rest != rest1 || !ok || strings.Contains(line, "\n") || !strings.HasPrefix(line, "phone approval: ") {
					t.Errorf("%s, %s: the refusal changed beyond one phone-approval line: %q, was %q", where, c.name, c.out, out1)
					continue
				}
				if !strings.HasPrefix(line, "phone approval: request ") {
					continue
				}
				counts["offered"]++
				if mode != "powershell" {
					t.Errorf("%s: offered on a shell that is not measured: %q", where, line)
				}
				entries, err := os.ReadDir(approvals.InboxDir(armed.data))
				if err != nil || len(entries) != 1 {
					t.Fatalf("%s: offered with %d inbox files (%v)", where, len(entries), err)
				}
				b, err := os.ReadFile(filepath.Join(approvals.InboxDir(armed.data), entries[0].Name()))
				if err != nil {
					t.Fatal(err)
				}
				var req approvals.Request
				if err := json.Unmarshal(b, &req); err != nil {
					t.Fatal(err)
				}
				for _, cv := range req.Covers {
					if never, _ := approvals.OnNeverList(cv.RuleID); never || !listed[cv.RuleID] || cv.RuleID == "override-tamper" {
						t.Errorf("%s: the offer covers %s, which no phone may approve", where, cv.RuleID)
					}
					counts["offered "+cv.RuleID]++
				}
				// The next text starts from a machine with no request in flight and a fresh hour, as each call
				// would on its own: the inbox is taken away (so the two machines hold the same folders again) and
				// the limits file written fresh.
				if err := os.RemoveAll(approvals.InboxDir(armed.data)); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(approvals.LimitsPath(armed.data)); err != nil {
					t.Fatal(err)
				}
				if _, err := approvals.EnsureLimits(armed.data, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	if got := snapshot(t, approvals.Dir(none.data)); got != noneBefore || got != "" {
		t.Errorf("with no trust file the hook wrote under the approvals folder:\n%s", got)
	}
	if got := snapshot(t, approvals.Dir(noRule.data)); got != noRuleBefore {
		t.Errorf("with no rule listed the hook wrote under the approvals folder:\nbefore\n%s\nafter\n%s", noRuleBefore, got)
	}
	if counts["offered"] == 0 {
		t.Errorf("no call was offered: the armed machine did not run the offering path")
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		t.Logf("%s: %d", k, counts[k])
	}
}
