package harness

import (
	"context"
	"errors"
)

// WakePayload carries a turn-wake message from opskit daemon to a target local runtime seat.
type WakePayload struct {
	Runtime        string `json:"runtime"`
	SeatID         string `json:"seat_id,omitempty"`
	ThreadID       string `json:"thread_id,omitempty"`
	Profile        string `json:"profile,omitempty"`
	Target         string `json:"target,omitempty"`
	RoomID         string `json:"room_id,omitempty"`
	Message        string `json:"message"`
	WorkingDir     string `json:"working_dir,omitempty"`
	Repo           string `json:"repo,omitempty"`
	Provider       string `json:"provider,omitempty"`
	Model          string `json:"model,omitempty"`
	Lane           string `json:"lane,omitempty"`
	WakeAddress    string `json:"wake_address,omitempty"`
	LaunchIfDown   bool   `json:"launch_if_down,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// WakeResult captures structured turn execution status returned by a RichWakeAdapter.
type WakeResult struct {
	OK       bool   `json:"ok"`
	Status   string `json:"status,omitempty"`
	ThreadID string `json:"thread_id,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Said     string `json:"said,omitempty"`
}

// WakeAdapter delivers a push-wake notification or turn trigger to a local agent runtime.
type WakeAdapter interface {
	Kind() string
	Available(ctx context.Context) bool
	Wake(ctx context.Context, payload WakePayload) error
}

// RichWakeAdapter extends WakeAdapter with structured result reporting (e.g., new thread IDs and turn status).
type RichWakeAdapter interface {
	WakeAdapter
	WakeRich(ctx context.Context, payload WakePayload) (WakeResult, error)
}

// StartRequest is one new agent session a daemon starts for an invite (contract
// 1.7). Message is the session's first message, the invite's start line; Title
// names the session. WorkingDir comes from the daemon's own configuration,
// never from the server.
type StartRequest struct {
	WorkingDir   string
	Repo         string
	Title        string
	Provider     string
	Model        string
	Message      string
	LaunchIfDown bool
}

// ErrStartUnknown marks a start whose outcome is not known: the harness may
// have made the session, for example when the start was cut off or its answer
// could not be read.
var ErrStartUnknown = errors.New("the start's outcome is unknown")

// SessionStarter is a WakeAdapter that can start a new session and return at
// once, with the session's id, without waiting for its first turn to end.
type SessionStarter interface {
	WakeAdapter
	StartSession(ctx context.Context, req StartRequest) (threadID string, err error)
}
