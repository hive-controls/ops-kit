package hookrt

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/paths"
)

// TestEventClockDeadlinePerConfiguredTimeout pins the exact budget for each configured timeout. It
// reads the deadline instead of racing a real hook process against it: 2 s is less than a loaded
// machine can need to start one.
func TestEventClockDeadlinePerConfiguredTimeout(t *testing.T) {
	for _, c := range []struct {
		name           string
		profileSeconds int // 0: no profile
		want           time.Duration
	}{
		{"no profile: the 10 s default minus a quarter", 0, 7500 * time.Millisecond},
		{"20 s minus a quarter", 20, 15 * time.Second},
		{"3 s minus the 1 s minimum reserve", 3, 2 * time.Second},
		{"2 s acts as 3 s", 2, 2 * time.Second},
		{"1 s acts as 3 s", 1, 2 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			if c.profileSeconds > 0 {
				body := "version: 1\nhooks:\n  enabled: true\n  timeout_seconds: " + strconv.Itoa(c.profileSeconds) + "\n"
				if err := os.WriteFile(filepath.Join(dir, "profile.yaml"), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			res := paths.Default()
			res.LookupEnv = func(k string) (string, bool) { return dir, k == "OPSKIT_CONFIG_DIR" }
			started := time.Now()
			clock, cancel := newEventClock(Options{AnalysisTimeout: testAnalysisTimeout}, res, &hookConfigCache{}, started)
			defer cancel()
			deadline, ok := clock.ctx.Deadline()
			if got := deadline.Sub(started); !ok || got != c.want {
				t.Fatalf("budget = %v, want %v", got, c.want)
			}
		})
	}
}
