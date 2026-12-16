package cockpit

import (
	"encoding/json"
	"fmt"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// NotSentError means the kit will not send something to the Cockpit, and made no
// request: it is over a contract limit (cockpitapi limits.go), or it is an entry
// this machine did not originate. Reason is a short terminal-safe sentence that
// names the limit or the rule; a row queue records it as the row's terminal
// state (see ClassifyRow).
type NotSentError struct{ Reason string }

func (e *NotSentError) Error() string { return e.Reason }

func tooLong(what, field string, got, limit int, unit, limitName string) error {
	return &NotSentError{Reason: fmt.Sprintf("%s %s is %d %s, over the limit of %d (%s)", what, field, got, unit, limit, limitName)}
}

func checkBytes(what, field, v string, limit int, limitName string) error {
	if len(v) > limit {
		return tooLong(what, field, len(v), limit, "bytes", limitName)
	}
	return nil
}

// CheckBusEnvelope reports the first contract limit a bus message is over, as a
// *NotSentError that names the field and the limit. It is the one place the bus
// limits are applied: bus.Send checks a message before storing it, and the
// transport checks every envelope it is about to send, which covers rows queued
// before the limits were enforced.
func CheckBusEnvelope(e cockpitapi.BusEnvelope) error {
	for _, f := range []struct {
		name      string
		value     string
		limit     int
		limitName string
	}{
		{"body", e.Body, cockpitapi.BusMaxBodyBytes, "BusMaxBodyBytes"},
		{"subject", e.Subject, cockpitapi.BusMaxSubjectBytes, "BusMaxSubjectBytes"},
		{"kind", e.Kind, cockpitapi.BusMaxKindBytes, "BusMaxKindBytes"},
		{"from_session", e.FromSession, cockpitapi.BusMaxFromSessionBytes, "BusMaxFromSessionBytes"},
		{"to_agent", e.ToAgent, cockpitapi.BusMaxAgentBytes, "BusMaxAgentBytes"},
		{"from_agent", e.FromAgent, cockpitapi.BusMaxAgentBytes, "BusMaxAgentBytes"},
		{"from_project", e.FromProject, cockpitapi.BusMaxProjectBytes, "BusMaxProjectBytes"},
		{"to_project", e.ToProject, cockpitapi.BusMaxProjectBytes, "BusMaxProjectBytes"},
	} {
		if err := checkBytes("bus message", f.name, f.value, f.limit, "cockpitapi."+f.limitName); err != nil {
			return err
		}
	}
	return nil
}

// CheckMemoryEntry reports the first contract limit a memory push is over, or
// that the encoded request would exceed cockpitapi.MaxRequestBytes. A local
// entry is never refused for size: this applies to the fleet push only.
func CheckMemoryEntry(e cockpitapi.MemoryPushEntry) error {
	// The push has no title field: the kit's title travels as Summary and its
	// summary as Narrative (cockpitapi limits.go).
	for _, f := range []struct {
		name      string
		value     string
		limit     int
		limitName string
	}{
		{"title", e.Summary, cockpitapi.MemoryMaxSummaryBytes, "MemoryMaxSummaryBytes"},
		{"summary", e.Narrative, cockpitapi.MemoryMaxNarrativeBytes, "MemoryMaxNarrativeBytes"},
		{"body", e.Body, cockpitapi.MemoryMaxBodyBytes, "MemoryMaxBodyBytes"},
		{"project", e.Repo, cockpitapi.MemoryMaxRepoBytes, "MemoryMaxRepoBytes"},
		{"scope", e.Scope, cockpitapi.MemoryMaxOtherBytes, "MemoryMaxOtherBytes"},
		{"runtime", e.Runtime, cockpitapi.MemoryMaxOtherBytes, "MemoryMaxOtherBytes"},
		{"thread_id", e.ThreadID, cockpitapi.MemoryMaxOtherBytes, "MemoryMaxOtherBytes"},
	} {
		if err := checkBytes("memory entry", f.name, f.value, f.limit, "cockpitapi."+f.limitName); err != nil {
			return err
		}
	}
	if len(e.Tags) > cockpitapi.MemoryMaxTags {
		return tooLong("memory entry", "tags", len(e.Tags), cockpitapi.MemoryMaxTags, "tags", "cockpitapi.MemoryMaxTags")
	}
	for _, t := range e.Tags {
		if err := checkBytes("memory entry", "tag", t, cockpitapi.MemoryMaxTagBytes, "cockpitapi.MemoryMaxTagBytes"); err != nil {
			return err
		}
	}
	// Go's encoder writes <, > and & (and control characters) as six bytes, so
	// the request can be several times the size of its text.
	if raw, err := json.Marshal([]cockpitapi.MemoryPushEntry{e}); err == nil && len(raw) > cockpitapi.MaxRequestBytes {
		return tooLong("memory entry", "request", len(raw), cockpitapi.MaxRequestBytes, "encoded bytes", "cockpitapi.MaxRequestBytes")
	}
	return nil
}

// splitBusBatches splits envelopes into POST bodies, each within
// cockpitapi.BusMaxBatch messages and cockpitapi.MaxRequestBytes of encoded
// JSON, in order. A message that alone encodes over MaxRequestBytes (only
// possible past its field limits) is a *NotSentError.
func splitBusBatches(msgs []cockpitapi.BusEnvelope) ([][]cockpitapi.BusEnvelope, error) {
	var out [][]cockpitapi.BusEnvelope
	var cur []cockpitapi.BusEnvelope
	size := 2 // [ and ]
	for _, m := range msgs {
		raw, err := json.Marshal(m)
		if err != nil {
			return nil, fmt.Errorf("marshal cockpit request: %w", err)
		}
		if len(raw)+2 > cockpitapi.MaxRequestBytes {
			return nil, tooLong("bus message", "request", len(raw), cockpitapi.MaxRequestBytes, "encoded bytes", "cockpitapi.MaxRequestBytes")
		}
		add := len(raw)
		if len(cur) > 0 {
			add++ // comma
		}
		if len(cur) >= cockpitapi.BusMaxBatch || size+add > cockpitapi.MaxRequestBytes {
			out = append(out, cur)
			cur, size, add = nil, 2, len(raw)
		}
		cur = append(cur, m)
		size += add
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out, nil
}
