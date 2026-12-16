package bus

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// AgentRequiredHint is what to do when the Cockpit refuses a claim, completion
// or release because the message names no agent: the lifecycle actions act as an
// agent, and a session that has not registered one (and has no project name to
// default to) acts as no one.
const AgentRequiredHint = "no agent name is set for this session: register one first with bus_manage action=register_agent agent_name=<name>, then retry"

// WithAgentHint is the one reading of the Cockpit's "agent is required" refusal
// (HTTP 400): it returns err with AgentRequiredHint appended, and any other error
// unchanged. Every lifecycle action that sends an agent to the Cockpit passes its
// error through it, so no caller shows the server's bare sentence alone.
func WithAgentHint(err error) error {
	var apiErr *cockpit.APIError
	if err == nil || !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
		return err
	}
	if msg := strings.ToLower(apiErr.ErrMsg); !strings.Contains(msg, "agent") || !strings.Contains(msg, "required") {
		return err
	}
	return fmt.Errorf("%w; %s", err, AgentRequiredHint)
}
