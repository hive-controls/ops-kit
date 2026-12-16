// Package doctor implements structured diagnostic checks, mechanism status reporting,
// and fail-closed CI gating for opskit doctor.
package doctor

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"sort"
	"sync"
	"time"
)

// Status classifies the outcome of a single diagnostic check.
type Status string

const (
	StatusPass Status = "pass"
	StatusWarn Status = "warn"
	StatusFail Status = "fail"
	StatusSkip Status = "skip"
)

// MechanismState stamps honest operational readiness for the computed status board.
type MechanismState string

const (
	MechAbsent       MechanismState = "absent"
	MechPresentInert MechanismState = "present-inert"
	MechArmed        MechanismState = "armed"
	MechLive         MechanismState = "live"
)

// CheckResult is one structured check outcome emitted by doctor.
type CheckResult struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Status    Status         `json:"status"`
	Mechanism MechanismState `json:"mechanism,omitempty"`
	Message   string         `json:"message"`
	Hint      string         `json:"hint,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

// Summary tallies check statuses across a doctor Report.
type Summary struct {
	Total int `json:"total"`
	Pass  int `json:"pass"`
	Warn  int `json:"warn"`
	Fail  int `json:"fail"`
	Skip  int `json:"skip"`
}

// Report is the top-level JSON and text diagnostic report.
type Report struct {
	SchemaVersion int           `json:"schema_version"`
	GeneratedAt   string        `json:"generated_at"`
	Summary       Summary       `json:"summary"`
	Checks        []CheckResult `json:"checks"`
}

// Check defines one deterministic diagnostic check registered with Runner.
type Check interface {
	ID() string
	Run(ctx context.Context) CheckResult
}

// CheckFunc adapts a plain function into a Check.
type CheckFunc struct {
	CheckID string
	Fn      func(ctx context.Context) CheckResult
}

func (f CheckFunc) ID() string                          { return f.CheckID }
func (f CheckFunc) Run(ctx context.Context) CheckResult { return f.Fn(ctx) }

// Runner executes registered checks in deterministic ID order.
type Runner struct {
	checks []Check
	Now    func() time.Time
}

// NewRunner creates a Runner for the given checks.
func NewRunner(checks ...Check) *Runner {
	return &Runner{checks: append([]Check(nil), checks...), Now: time.Now}
}

// Register adds a check to the Runner.
func (r *Runner) Register(c Check) {
	r.checks = append(r.checks, c)
}

// RunAll executes all registered checks sorted by ID and returns a Report.
func (r *Runner) RunAll(ctx context.Context) Report {
	sorted := append([]Check(nil), r.checks...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].ID() < sorted[j].ID()
	})

	nowFn := r.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	results := make([]CheckResult, len(sorted))
	if len(sorted) > 0 {
		workers := min(len(sorted), min(max(runtime.GOMAXPROCS(0), 1), 8))
		sem := make(chan struct{}, workers)
		var wg sync.WaitGroup
		for i, chk := range sorted {
			wg.Add(1)
			go func(idx int, c Check) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				res := c.Run(ctx)
				if res.ID == "" {
					res.ID = c.ID()
				}
				results[idx] = res
			}(i, chk)
		}
		wg.Wait()
	}

	rep := Report{
		SchemaVersion: 1,
		GeneratedAt:   nowFn().UTC().Format(time.RFC3339),
		Checks:        results,
	}
	for _, res := range results {
		rep.Summary.Total++
		switch res.Status {
		case StatusPass:
			rep.Summary.Pass++
		case StatusWarn:
			rep.Summary.Warn++
		case StatusFail:
			rep.Summary.Fail++
		case StatusSkip:
			rep.Summary.Skip++
		}
	}
	return rep
}

// ExitCode returns 1 if any check failed, or in ciMode if any check was skipped
// (enforcing "no silent green").
func ExitCode(rep Report, ciMode bool) int {
	if rep.Summary.Fail > 0 {
		return 1
	}
	if ciMode && rep.Summary.Skip > 0 {
		return 1
	}
	return 0
}

// SkippedWord is how a skipped check's state is worded. The UI spec (§1.3) shows a
// check with status skip as "Skipped", never as the mechanism state "Absent": a
// skipped check ran nothing, so it has no mechanism state to report.
const SkippedWord = "skipped (no mechanism state)"

// StateWord is the word every text rendering of doctor uses for a check's
// mechanism state beside its status: the mechanism state, or SkippedWord for a
// skipped check whose state is empty or the "absent" a skip is stamped with.
func StateWord(status Status, mech MechanismState) string {
	if status == StatusSkip && (mech == "" || mech == MechAbsent) {
		return SkippedWord
	}
	return string(mech)
}

// RenderTextOptions controls optional text rendering behavior.
type RenderTextOptions struct {
	Verbose          bool
	MaxFindingsShown int // default 25 when Verbose is false
}

// RenderText writes a human-readable report to w.
func RenderText(w io.Writer, rep Report) error {
	return RenderTextWithOptions(w, rep, RenderTextOptions{})
}

// RenderTextWithOptions writes a human-readable report to w, optionally expanding
// structured findings in CheckResult.Details["findings"].
func RenderTextWithOptions(w io.Writer, rep Report, opts RenderTextOptions) error {
	maxShown := opts.MaxFindingsShown
	if maxShown <= 0 {
		maxShown = 25
	}
	for _, c := range rep.Checks {
		mech := ""
		if word := StateWord(c.Status, c.Mechanism); word != "" {
			mech = " [" + word + "]"
		}
		if _, err := fmt.Fprintf(w, "%-4s %s%s: %s\n", c.Status, c.ID, mech, c.Message); err != nil {
			return err
		}
		if err := renderCheckFindings(w, c.Details, opts.Verbose, maxShown); err != nil {
			return err
		}
		if c.Hint != "" {
			if _, err := fmt.Fprintf(w, "     hint: %s\n", c.Hint); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintf(w, "summary: total=%d pass=%d warn=%d fail=%d skip=%d\n",
		rep.Summary.Total, rep.Summary.Pass, rep.Summary.Warn, rep.Summary.Fail, rep.Summary.Skip)
	return err
}

func renderCheckFindings(w io.Writer, details map[string]any, verbose bool, maxShown int) error {
	if len(details) == 0 {
		return nil
	}
	raw, ok := details["findings"]
	if !ok || raw == nil {
		return nil
	}
	var items []map[string]any
	switch v := raw.(type) {
	case []map[string]any:
		items = v
	case []any:
		for _, elem := range v {
			if m, ok := elem.(map[string]any); ok {
				items = append(items, m)
			}
		}
	default:
		return nil
	}
	if len(items) == 0 {
		return nil
	}
	limit := len(items)
	if !verbose && limit > maxShown {
		limit = maxShown
	}
	for i := 0; i < limit; i++ {
		f := items[i]
		file, _ := f["file"].(string)
		scrub, _ := f["scrub"].(string)
		msg, _ := f["message"].(string)
		sev, _ := f["severity"].(string)
		line := 0
		switch ln := f["line"].(type) {
		case int:
			line = ln
		case float64:
			line = int(ln)
		}
		prefix := "     - "
		if sev != "" {
			prefix = fmt.Sprintf("     - [%s] ", sev)
		}
		if _, err := fmt.Fprintf(w, "%s%s:%d [%s]: %s\n", prefix, file, line, scrub, msg); err != nil {
			return err
		}
	}
	if limit < len(items) {
		if _, err := fmt.Fprintf(w, "     ... and %d more finding(s) (pass --verbose or --json to list all)\n", len(items)-limit); err != nil {
			return err
		}
	}
	return nil
}
