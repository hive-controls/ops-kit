package harness

import "context"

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
