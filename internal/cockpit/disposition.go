package cockpit

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/hive-controls/ops-kit/internal/redact"
)

// Disposition is how a queue treats one HTTP outcome. It is the one
// classification of Cockpit replies: the relay-done spool, the node inventory
// push, the bus outbox and the memory push all derive their decision from it.
type Disposition string

const (
	// Delivered: the server accepted the request (2xx).
	Delivered Disposition = "delivered"
	// RefreshAuth: 401, the credential is invalid; re-resolve it once.
	RefreshAuth Disposition = "refresh_auth"
	// RetryLater: a transport failure, 408, 429, 5xx, or a status that is no
	// answer to the request (1xx, 3xx). Nothing about the request is wrong.
	RetryLater Disposition = "retry_later"
	// DeadLetter: any other 4xx. The server refused this request and repeating
	// it cannot change the answer.
	DeadLetter Disposition = "dead_letter"
)

// Classify maps an attempt's HTTP status and transport error to a Disposition.
func Classify(status int, err error) Disposition {
	if err != nil {
		return RetryLater
	}
	switch {
	case status >= 200 && status < 300:
		return Delivered
	case status == http.StatusUnauthorized:
		return RefreshAuth
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests, status >= 500:
		return RetryLater
	case status >= 400 && status < 500:
		return DeadLetter
	}
	return RetryLater
}

// DispositionOf classifies the error of a Client call: nil is Delivered, an
// *APIError is Classify of its status, anything else (transport, decode, no
// token, context) is RetryLater. status is the HTTP status, 0 when there was
// none.
func DispositionOf(err error) (d Disposition, status int) {
	if err == nil {
		return Delivered, http.StatusOK
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return Classify(apiErr.StatusCode, nil), apiErr.StatusCode
	}
	return RetryLater, 0
}

// Verdict is what a row queue does with one row after a delivery attempt.
type Verdict int

const (
	// RowDelivered: mark the row synced.
	RowDelivered Verdict = iota
	// RowRefused: the server refused this row for good; move it to its terminal
	// state with Status and Reason, and go on with the next row.
	RowRefused
	// RowStop: the batch stops and is tried again on a later tick; no row is
	// marked. The cause is the connection, the server's state or the credential,
	// not the row.
	RowStop
)

// MaxRefusalReasonRunes bounds the recorded reason of a refused row.
const MaxRefusalReasonRunes = 260

// RowOutcome is the verdict of a row queue's delivery attempt.
type RowOutcome struct {
	Verdict Verdict
	// Status is the HTTP status, 0 when none.
	Status int
	// Reason is a short terminal-safe text for a RowRefused row.
	Reason string
	// RetryAfter is the server's Retry-After of a RowStop caused by 429 or 503,
	// uncapped; a caller that waits caps it.
	RetryAfter time.Duration
}

// ClassifyRow is the one row-queue policy for the bus outbox and the memory
// push, on top of Classify. A permanent 4xx refuses the row, except where the
// cause is not a property of the row: 403 (the credential or its machine
// binding: since the kit stamps the configured machine id on every row, a 403
// is the same for every row) and 404 (the route is not served) stop the batch
// instead, as 401 does. Everything else that is not a delivery stops the batch.
func ClassifyRow(err error) RowOutcome {
	var fault *ConfigFaultError
	if errors.As(err, &fault) {
		// This machine's own configuration is wrong; no row is at fault.
		return RowOutcome{Verdict: RowStop}
	}
	var notSent *NotSentError
	if errors.As(err, &notSent) {
		// The kit made no request: it is over a contract limit, or not this
		// machine's to push. That is a property of the row.
		return RowOutcome{Verdict: RowRefused, Reason: redact.Terminal(notSent.Reason, redact.TerminalOptions{MaxRunes: MaxRefusalReasonRunes, Ellipsis: true})}
	}
	disp, status := DispositionOf(err)
	switch disp {
	case Delivered:
		return RowOutcome{Verdict: RowDelivered, Status: status}
	case DeadLetter:
		if status == http.StatusForbidden || status == http.StatusNotFound {
			return RowOutcome{Verdict: RowStop, Status: status}
		}
		return RowOutcome{Verdict: RowRefused, Status: status, Reason: refusalReason(err, status)}
	}
	out := RowOutcome{Verdict: RowStop, Status: status}
	var apiErr *APIError
	if errors.As(err, &apiErr) && (status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) {
		out.RetryAfter = apiErr.RetryAfter
	}
	return out
}

// heldElsewhere is appended to the reason of a 409 on a send: the server's
// same-content check includes machine_id, so an id it already holds under another
// machine id (or with other content) is refused again however often it is sent.
const heldElsewhere = "; the Cockpit already holds this id under another machine id or with other content, so requeue will not help"

func refusalReason(err error, status int) string {
	var apiErr *APIError
	msg := ""
	if errors.As(err, &apiErr) {
		msg = apiErr.ErrMsg
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	if status == http.StatusConflict {
		return redact.Terminal(fmt.Sprintf("HTTP %d: %s", status, msg), redact.TerminalOptions{MaxRunes: 110, Ellipsis: true}) + heldElsewhere
	}
	return redact.Terminal(fmt.Sprintf("HTTP %d: %s", status, msg), redact.TerminalOptions{MaxRunes: MaxRefusalReasonRunes, Ellipsis: true})
}

// Stop classes: why a row queue stopped. A closed set, recorded in the delivery
// state and shown by doctor; none carries server text.
const (
	StopConfig      = "config"      // this machine's own configuration (machine id)
	StopCredential  = "credential"  // 401 or 403, or no token resolves: the token
	StopNotServed   = "not_served"  // 404: the route is not served
	StopRedirect    = "redirect"    // a 3xx, never followed
	StopBusy        = "busy"        // 503 or 429
	StopUnreachable = "unreachable" // transport failure, timeout, 5xx
	StopLocal       = "local"       // a local store error, not the Cockpit
)

// StopClass names why err stopped a row queue (ClassifyRow gave RowStop).
func StopClass(err error) string {
	var fault *ConfigFaultError
	if errors.As(err, &fault) {
		return StopConfig
	}
	if errors.Is(err, ErrNoToken) {
		return StopCredential
	}
	if errors.Is(err, ErrNotServed) {
		return StopNotServed
	}
	_, status := DispositionOf(err)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return StopCredential
	case status == http.StatusNotFound:
		return StopNotServed
	case status >= 300 && status < 400:
		return StopRedirect
	case status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests:
		return StopBusy
	}
	return StopUnreachable
}
