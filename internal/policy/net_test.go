package policy_test

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/policy"
)

// netMinRows is the fewest rows each system's net may hold: a net that shrank no longer proves what it did.
const netMinRows = 40000

// netShortEvery is the sample TestRecordedNet reads under -short (make check-fast): every 97th text. CI and
// make check read every text.
const netShortEvery = 97

// netException is one row the floor may now read differently from main, on purpose. testdata/net/exceptions.txt holds
// one per line: "<mode> <id> <prefix> <reason>", where id is the first 16 hex digits of sha256(text) and prefix is
// netTextPrefix(text) as a Go quoted string. A line may start with "[<system>,...] " to hold only on those systems
// (windows, linux, darwin): main reads some texts differently on each. Only one class of row may be listed
// (countOnly): main refused it by analysis-budget alone.
type netException struct{ mode, id, prefix, reason string }

// countOnly reports main's reading of a row that may be listed in exceptions.txt: refused by analysis-budget alone, its
// only finding. main refused some calls only at the added phase's path cap, because it counted again, as reads, the
// glob words whose listed names are all judged as writes (two full glob listings in one removal is the ordinary case;
// many glob words that list the same names is another); those calls are now read in full. No other row may be read
// differently from main.
func countOnly(was netResult) bool {
	return was.Decision == "deny" && was.Rule == "analysis-budget" && !was.Overridable && slices.Equal(was.Findings, []string{"analysis-budget|"})
}

// countOnly accepts the count refusal alone: a row main refused by analysis-budget with another finding is not one.
func TestCountOnlyAcceptsTheCountRefusalAlone(t *testing.T) {
	alone := netResult{Decision: "deny", Rule: "analysis-budget", Findings: []string{"analysis-budget|"}}
	if !countOnly(alone) {
		t.Errorf("the count refusal alone: not accepted")
	}
	more := alone
	more.Findings = []string{"analysis-budget|", "override-tamper|override-tamper:rm"}
	if countOnly(more) {
		t.Errorf("the count refusal with an override-tamper finding: accepted")
	}
}

func netTextID(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:16]
}

// netTextPrefix is the part of a text an exception line shows: its first 40 bytes, or all of it.
func netTextPrefix(text string) string { return text[:min(len(text), 40)] }

func readNetExceptions(t *testing.T) map[string]netException {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", "net", "exceptions.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]netException{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		bad := func() {
			t.Fatalf("exceptions.txt line %d: want \"[<system>,...] <mode> <16 hex digits> <quoted prefix> <reason>\", got %q", n, line)
		}
		if rest, ok := strings.CutPrefix(line, "["); ok {
			systems, rest, ok := strings.Cut(rest, "] ")
			if !ok {
				bad()
			}
			for _, goos := range strings.Split(systems, ",") {
				if !slices.Contains([]string{"windows", "linux", "darwin"}, goos) {
					bad()
				}
			}
			if !slices.Contains(strings.Split(systems, ","), runtime.GOOS) {
				continue // another system's row
			}
			line = rest
		}
		fields := strings.SplitN(line, " ", 3)
		if len(fields) < 3 || !slices.Contains(netModes, fields[0]) || len(fields[1]) != 16 {
			bad()
		}
		quoted, err := strconv.QuotedPrefix(fields[2])
		if err != nil {
			bad()
		}
		prefix, _ := strconv.Unquote(quoted)
		reason := strings.TrimSpace(strings.TrimPrefix(fields[2], quoted))
		if reason == "" {
			bad()
		}
		out[fields[0]+" "+fields[1]] = netException{fields[0], fields[1], prefix, reason}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// netLoss says how now reads less than was recorded, or "" when it refuses at least as much and keeps every finding.
func netLoss(was, now netResult) string {
	var loss []string
	if was.Decision == "deny" && now.Decision != "deny" {
		loss = append(loss, fmt.Sprintf("main refused it (%s), now %s", was.Rule, now.Decision))
	} else if was.Decision == "deny" && !was.Overridable && now.Overridable {
		loss = append(loss, fmt.Sprintf("main refused it for good (%s), now an override releases it (%s)", was.Rule, now.Rule))
	}
	for _, f := range was.Findings {
		if !slices.Contains(now.Findings, f) {
			loss = append(loss, "lost finding "+f)
		}
	}
	return strings.Join(loss, "; ")
}

// TestRecordedNetsArePresent reads the net of each of the three systems on every system: each is there, records
// netCommit for its own system, and holds every net text, at least netMinRows rows.
func TestRecordedNetsArePresent(t *testing.T) {
	for _, goos := range []string{"windows", "linux", "darwin"} {
		name := filepath.Join("testdata", "net", "net_"+goos+".jsonl.gz")
		f, err := os.Open(name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		head, rows, err := readNet(f)
		f.Close()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if head.Commit != netCommit || head.GOOS != goos || head.Texts != len(rows) || len(rows)*len(netModes) < netMinRows {
			t.Errorf("%s: header %+v with %d rows, want commit %s, system %s, at least %d rows", name, head, len(rows)*len(netModes), netCommit, goos, netMinRows)
		}
	}
}

// TestRecordedNet reads every text of the recorded net as the code reads it now and fails when it refuses less than
// main did, or loses a finding main had, for any row not listed in testdata/net/exceptions.txt. It adds nothing of
// its own reading: the expected values are main's, recorded (see net_gen_test.go for how and from which commit).
func TestRecordedNet(t *testing.T) {
	f, err := os.Open(netFile())
	if errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no net is recorded for %s: generate %s from %s on this system (see net_gen_test.go)", runtime.GOOS, netFile(), netCommit)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	head, rows, err := readNet(f)
	if err != nil {
		t.Fatal(err)
	}
	if head.Commit != netCommit || head.GOOS != runtime.GOOS || head.Texts != len(rows) {
		t.Fatalf("net header %+v does not match commit %s, system %s, %d rows", head, netCommit, runtime.GOOS, len(rows))
	}
	if got := len(rows) * len(netModes); got < netMinRows {
		t.Fatalf("the net holds %d rows, fewer than %d", got, netMinRows)
	}
	exceptions := readNetExceptions(t)
	byID := map[string]string{}
	for _, row := range rows {
		byID[netTextID(row.Text)] = row.Text
	}
	for key, e := range exceptions {
		if text, ok := byID[e.id]; !ok || netTextPrefix(text) != e.prefix {
			t.Errorf("exceptions.txt lists %s with the prefix %q, which is not the start of that row's text %q", key, e.prefix, netTextPrefix(text))
		}
	}
	root := netLayout(t)
	t.Cleanup(policy.LiftAddedDeadlineForTest(time.Hour)) // decisions, not time: see LiftAddedDeadlineForTest

	type miss struct{ key, text, loss string }
	var (
		mu     sync.Mutex
		misses []miss
		used   = map[string]bool{}
		wg     sync.WaitGroup
	)
	workers := max(1, runtime.GOMAXPROCS(0))
	next := make(chan netRow)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for row := range next {
				if len(row.Results) != len(netModes) {
					mu.Lock()
					misses = append(misses, miss{"", row.Text, "row has the wrong number of readings"})
					mu.Unlock()
					continue
				}
				for i, m := range netModes {
					loss := netLoss(row.Results[i], netRead(m, row.Text, root))
					if loss == "" {
						continue
					}
					key := m + " " + netTextID(row.Text)
					mu.Lock()
					if _, ok := exceptions[key]; ok && countOnly(row.Results[i]) {
						used[key] = true
					} else if ok {
						misses = append(misses, miss{key, row.Text, loss + " (listed in exceptions.txt, but main did not refuse it by analysis-budget alone)"})
					} else {
						misses = append(misses, miss{key, row.Text, loss})
					}
					mu.Unlock()
				}
			}
		}()
	}
	read := 0
	for i, row := range rows {
		if testing.Short() && i%netShortEvery != 0 {
			continue
		}
		next <- row
		read++
	}
	close(next)
	wg.Wait()

	slices.SortFunc(misses, func(a, b miss) int { return strings.Compare(a.key, b.key) })
	for i, m := range misses {
		if i == 50 {
			t.Errorf("... and %d more", len(misses)-50)
			break
		}
		t.Errorf("%s %q: %s", m.key, m.text, m.loss)
	}
	for key, e := range exceptions {
		if !used[key] && !testing.Short() { // a sample does not reach every listed row
			t.Errorf("exceptions.txt lists %s %s (%s), but the code reads that row as main did: remove the line", e.mode, e.id, e.reason)
		}
	}
	t.Logf("%d of %d texts, %d rows checked against main at %s", read, len(rows), read*len(netModes), netCommit)
}
