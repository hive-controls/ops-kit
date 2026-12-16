package bus_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/bus"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

func TestWithAgentHintOnlyExplainsTheAgentRefusal(t *testing.T) {
	bare := &cockpit.APIError{StatusCode: 400, Method: "POST", Path: "/v1/bus/claim", ErrMsg: "agent is required: plain text of at most 128 bytes"}
	got := bus.WithAgentHint(bare)
	if !errors.Is(got, bare) || !strings.Contains(got.Error(), "agent is required") || !strings.Contains(got.Error(), "register_agent") {
		t.Fatalf("hinted error = %v, want the server's sentence kept and register_agent named", got)
	}
	for _, other := range []error{
		&cockpit.APIError{StatusCode: 400, ErrMsg: "id is required"},
		&cockpit.APIError{StatusCode: 409, ErrMsg: "agent is required"},
		&cockpit.APIError{StatusCode: 500, ErrMsg: "agent is required"},
		errors.New("agent is required"),
	} {
		if got := bus.WithAgentHint(other); got != other {
			t.Errorf("%v was changed to %v", other, got)
		}
	}
	if bus.WithAgentHint(nil) != nil {
		t.Error("nil must stay nil")
	}
}
