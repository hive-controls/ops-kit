package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunnerDeterministicAndExitCodes(t *testing.T) {
	r := NewRunner(
		CheckFunc{CheckID: "z.check", Fn: func(_ context.Context) CheckResult {
			return CheckResult{Name: "Z", Status: StatusPass, Mechanism: MechLive, Message: "ok"}
		}},
		CheckFunc{CheckID: "a.check", Fn: func(_ context.Context) CheckResult {
			return CheckResult{Name: "A", Status: StatusWarn, Mechanism: MechArmed, Message: "warn"}
		}},
	)
	rep := r.RunAll(context.Background())
	if rep.Checks[0].ID != "a.check" || rep.Checks[1].ID != "z.check" {
		t.Fatalf("checks not sorted deterministically: %+v", rep.Checks)
	}
	if ExitCode(rep, false) != 0 || ExitCode(rep, true) != 0 {
		t.Fatalf("expected 0 exit code for pass+warn, got non-zero")
	}

	rawJSON, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}

	var textBuf bytes.Buffer
	if err := RenderText(&textBuf, rep); err != nil {
		t.Fatalf("RenderText: %v", err)
	}
	if !strings.Contains(textBuf.String(), "summary: total=2 pass=1 warn=1 fail=0 skip=0") {
		t.Fatalf("unexpected text report:\n%s", textBuf.String())
	}
}

func TestDoctorCINoSilentGreenNegativeControls(t *testing.T) {
	failRunner := NewRunner(CheckFunc{
		CheckID: "broken",
		Fn: func(_ context.Context) CheckResult {
			return CheckResult{Status: StatusFail, Message: "broken"}
		},
	})
	failRep := failRunner.RunAll(context.Background())
	if ExitCode(failRep, false) == 0 || ExitCode(failRep, true) == 0 {
		t.Fatal("expected StatusFail to return non-zero exit code")
	}

	skipRunner := NewRunner(CheckFunc{
		CheckID: "skipped",
		Fn: func(_ context.Context) CheckResult {
			return CheckResult{Status: StatusSkip, Message: "skipped"}
		},
	})
	skipRep := skipRunner.RunAll(context.Background())
	if ExitCode(skipRep, false) != 0 {
		t.Fatal("expected StatusSkip without --ci to return 0")
	}
	if ExitCode(skipRep, true) == 0 {
		t.Fatal("expected StatusSkip with --ci to fail closed (non-zero)")
	}
}

func TestRunnerParallelDeterminismAndConcurrency(t *testing.T) {
	var inFlight atomic.Int32
	var maxSeen atomic.Int32
	var checks []Check
	for i := 5; i >= 0; i-- {
		id := fmt.Sprintf("p.%02d", i)
		checks = append(checks, CheckFunc{
			CheckID: id,
			Fn: func(_ context.Context) CheckResult {
				cur := inFlight.Add(1)
				for {
					prev := maxSeen.Load()
					if cur <= prev || maxSeen.CompareAndSwap(prev, cur) {
						break
					}
				}
				time.Sleep(25 * time.Millisecond)
				inFlight.Add(-1)
				return CheckResult{Status: StatusPass, Mechanism: MechLive, Message: id}
			},
		})
	}
	rep := NewRunner(checks...).RunAll(context.Background())
	if rep.Summary.Total != 6 || rep.Summary.Pass != 6 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
	for i, c := range rep.Checks {
		want := fmt.Sprintf("p.%02d", i)
		if c.ID != want {
			t.Fatalf("check[%d].ID = %q, want %q", i, c.ID, want)
		}
	}
	if maxSeen.Load() < 2 {
		t.Fatalf("expected checks to execute concurrently, maxSeen=%d", maxSeen.Load())
	}
}
