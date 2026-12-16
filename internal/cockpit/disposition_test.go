package cockpit_test

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/internal/cockpit"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		status int
		err    error
		want   cockpit.Disposition
	}{
		{200, nil, cockpit.Delivered},
		{204, nil, cockpit.Delivered},
		{301, nil, cockpit.RetryLater},
		{302, nil, cockpit.RetryLater},
		{401, nil, cockpit.RefreshAuth},
		{408, nil, cockpit.RetryLater},
		{429, nil, cockpit.RetryLater},
		{500, nil, cockpit.RetryLater},
		{503, nil, cockpit.RetryLater},
		{0, errors.New("dial timeout"), cockpit.RetryLater},
		{400, nil, cockpit.DeadLetter},
		{403, nil, cockpit.DeadLetter},
		{404, nil, cockpit.DeadLetter},
		{409, nil, cockpit.DeadLetter},
		{413, nil, cockpit.DeadLetter},
		{422, nil, cockpit.DeadLetter},
	}
	for _, tc := range cases {
		if got := cockpit.Classify(tc.status, tc.err); got != tc.want {
			t.Errorf("Classify(%d, %v) = %q, want %q", tc.status, tc.err, got, tc.want)
		}
	}
}

func apiErr(status int, msg string, retryAfter time.Duration) error {
	return fmt.Errorf("send: %w", &cockpit.APIError{StatusCode: status, ErrMsg: msg, RetryAfter: retryAfter})
}

// ClassifyRow is the one row-queue policy: a permanent refusal is the row's
// terminal state; everything that is not about the row stops the batch.
func TestClassifyRow(t *testing.T) {
	refused := []int{400, 405, 409, 410, 413, 415, 422}
	for _, st := range refused {
		o := cockpit.ClassifyRow(apiErr(st, "nope", 0))
		if o.Verdict != cockpit.RowRefused || o.Status != st || !strings.HasPrefix(o.Reason, fmt.Sprintf("HTTP %d: nope", st)) {
			t.Errorf("status %d: outcome = %+v, want refused with reason", st, o)
		}
	}
	// 401 is the credential, 403 the credential or its machine binding, 404 an
	// unserved route: none is a property of the row.
	for _, st := range []int{401, 403, 404, 408, 429, 500, 502, 503, 301, 302} {
		if o := cockpit.ClassifyRow(apiErr(st, "x", 0)); o.Verdict != cockpit.RowStop || o.Reason != "" {
			t.Errorf("status %d: outcome = %+v, want stop with no reason", st, o)
		}
	}
	if o := cockpit.ClassifyRow(errors.New("connection reset")); o.Verdict != cockpit.RowStop || o.Status != 0 {
		t.Errorf("transport error: %+v, want stop", o)
	}
	if o := cockpit.ClassifyRow(cockpit.ErrNoToken); o.Verdict != cockpit.RowStop {
		t.Errorf("no token: %+v, want stop", o)
	}
	if o := cockpit.ClassifyRow(nil); o.Verdict != cockpit.RowDelivered {
		t.Errorf("nil: %+v, want delivered", o)
	}
	// Retry-After is carried for 429 and 503 only.
	if o := cockpit.ClassifyRow(apiErr(503, "busy", 7*time.Second)); o.RetryAfter != 7*time.Second {
		t.Errorf("503 retry-after = %v", o.RetryAfter)
	}
	if o := cockpit.ClassifyRow(apiErr(429, "slow", 9*time.Second)); o.RetryAfter != 9*time.Second {
		t.Errorf("429 retry-after = %v", o.RetryAfter)
	}
	if o := cockpit.ClassifyRow(apiErr(500, "boom", 9*time.Second)); o.RetryAfter != 0 {
		t.Errorf("500 retry-after = %v, want 0", o.RetryAfter)
	}
}

func TestClassifyRowReasonIsTerminalSafeAndBounded(t *testing.T) {
	o := cockpit.ClassifyRow(apiErr(400, "bad\x1b[2J "+strings.Repeat("é", 500)+"‮", 0))
	if strings.ContainsAny(o.Reason, "\x1b‮") {
		t.Fatalf("reason carries a control or format character: %q", o.Reason)
	}
	if n := len([]rune(o.Reason)); n > cockpit.MaxRefusalReasonRunes+1 {
		t.Fatalf("reason is %d runes, want at most %d", n, cockpit.MaxRefusalReasonRunes+1)
	}
	if o := cockpit.ClassifyRow(&cockpit.APIError{StatusCode: http.StatusBadRequest}); o.Reason != "HTTP 400: Bad Request" {
		t.Fatalf("reason without a server message = %q", o.Reason)
	}
}
