package cockpit

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"strings"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// SSEEvent is one dispatched event of the wake stream: the frame between two
// blank lines that has an event type.
type SSEEvent struct {
	// Type is the "event:" field.
	Type string
	// ID is the "id:" field of this frame, and HasID says whether it had one (an
	// empty id: field is HasID with an empty ID). It is the frame's own id, not
	// the last event id the stream holds.
	ID    string
	HasID bool
	// Data is the "data:" lines joined by a newline, at most maxSSEData bytes. A
	// consumer that acts on an event acts on its Type; the daemon ignores Data.
	Data string
}

// maxSSEData bounds the data kept of one event; an event of this protocol is a
// type and at most a resource id.
const maxSSEData = 64 << 10

// ParseSSEStream reads the stream from r, the one reader of wake stream frames.
// onLine is called for every complete line received, comments and blank lines
// included, which is what keeps a quiet stream live. onEvent is called once per
// event that has a type, with its type, id and data; a block with no event type
// (the server's id-only cursor frame, a comment) is not an event. *lastEventID
// follows the stream: it is set from every block that has an id: field, an empty
// one resetting it. A byte-order mark at the start of the stream is dropped; lines
// end in LF or CRLF.
func ParseSSEStream(ctx context.Context, r io.Reader, lastEventID *string, onLine func(), onEvent func(SSEEvent)) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 16*1024), 1<<20)

	var (
		eventID   string
		idSet     bool
		eventType string
		data      []string
		dataBytes int
		first     = true
	)

	for scanner.Scan() {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		line := scanner.Bytes()
		if first {
			first = false
			line = bytes.TrimPrefix(line, utf8BOM)
		}
		if onLine != nil {
			onLine()
		}
		if len(line) == 0 {
			if idSet && lastEventID != nil {
				*lastEventID = eventID
			}
			if eventType != "" && onEvent != nil {
				onEvent(SSEEvent{Type: eventType, ID: eventID, HasID: idSet, Data: strings.Join(data, "\n")})
			}
			eventID, idSet, eventType, data, dataBytes = "", false, "", nil, 0
			continue
		}
		if line[0] == ':' {
			continue
		}
		field, val, found := bytes.Cut(line, []byte{':'})
		if found {
			val = bytes.TrimPrefix(val, []byte{' '})
		}
		switch string(field) {
		case "id":
			if bytes.IndexByte(val, 0) < 0 {
				eventID, idSet = string(val), true
			}
		case "event":
			eventType = string(val)
		case "data":
			if dataBytes+len(val) <= maxSSEData {
				data = append(data, string(val))
				dataBytes += len(val) + 1
			}
		}
	}
	return scanner.Err()
}
