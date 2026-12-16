package cockpit

import (
	"time"
)

// DeliveryStateFilename records, under <data-dir>, how delivery of the local
// queues to the Cockpit last went.
const DeliveryStateFilename = "delivery-state.json"

// Queue names in the delivery state.
const (
	QueueOutbox = "outbox"
	QueueMemory = "memory"
)

// QueueState is what the daemon last saw of one queue. StopClass is a Stop*
// class, "" while the last pass did not stop; it carries no server text.
type QueueState struct {
	LastSuccessAt time.Time // the last time a row was delivered
	StopClass     string
	StopSince     time.Time // when the current stop began; zero when none
	// Refusal is what the Cockpit said when StopClass is StopCredential.
	Refusal CredentialRefusal
}

// DeliveryState is the small record the daemon keeps per queue so doctor can say
// whether delivery is actually happening.
type DeliveryState struct {
	ServerURL string
	Outbox    QueueState
	Memory    QueueState
}

type queueStateFile struct {
	LastSuccessAt string `json:"last_success_at,omitempty"`
	StopClass     string `json:"stop_class,omitempty"`
	StopSince     string `json:"stop_since,omitempty"`
	CredentialRefusal
}

type deliveryStateFile struct {
	Version   int            `json:"version"`
	ServerURL string         `json:"server_url"`
	Outbox    queueStateFile `json:"outbox"`
	Memory    queueStateFile `json:"memory"`
}

func (q QueueState) file() queueStateFile {
	f := queueStateFile{StopClass: q.StopClass}
	if q.StopClass == StopCredential {
		f.CredentialRefusal = q.Refusal.sanitized()
	}
	if !q.LastSuccessAt.IsZero() {
		f.LastSuccessAt = q.LastSuccessAt.UTC().Format(time.RFC3339)
	}
	if !q.StopSince.IsZero() {
		f.StopSince = q.StopSince.UTC().Format(time.RFC3339)
	}
	return f
}

func (f queueStateFile) state() QueueState {
	var q QueueState
	if t, err := time.Parse(time.RFC3339, f.LastSuccessAt); err == nil {
		q.LastSuccessAt = t
	}
	if t, err := time.Parse(time.RFC3339, f.StopSince); err == nil {
		q.StopSince = t
	}
	switch f.StopClass {
	case StopConfig, StopCredential, StopNotServed, StopRedirect, StopBusy, StopUnreachable, StopLocal:
		q.StopClass = f.StopClass
	}
	if q.StopClass == StopCredential {
		q.Refusal = f.CredentialRefusal.sanitized()
	}
	return q
}

// WriteDeliveryState records st in <dataDir>/delivery-state.json (0600, atomic).
func WriteDeliveryState(dataDir string, st DeliveryState) error {
	return writeStateFile(dataDir, DeliveryStateFilename, deliveryStateFile{
		Version: stateFileVersion, ServerURL: normalizeBaseURL(st.ServerURL),
		Outbox: st.Outbox.file(), Memory: st.Memory.file(),
	})
}

// ReadDeliveryState reads the record; ok is false when it is missing, unreadable,
// of an unknown version, or was recorded for another server URL.
func ReadDeliveryState(dataDir, serverURL string) (DeliveryState, bool) {
	var f deliveryStateFile
	if !readStateFile(dataDir, DeliveryStateFilename, &f) {
		return DeliveryState{}, false
	}
	if f.Version != stateFileVersion || f.ServerURL == "" || f.ServerURL != normalizeBaseURL(serverURL) {
		return DeliveryState{}, false
	}
	return DeliveryState{ServerURL: f.ServerURL, Outbox: f.Outbox.state(), Memory: f.Memory.state()}, true
}
