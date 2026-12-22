package cockpit_test

// A small in-memory approvals server for the negative controls of the approvals
// family, in the way of the rooms fake: it keeps the rules the cases assert, as
// cockpitapi states them, and each rule can be broken by a named switch, so a
// case is shown to fail when its rule does not hold. It serves the approval
// routes and a wake stream; every other route (the sign-in, the rooms) goes to
// a rooms fake, so one server answers the whole run.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// fkMachine2 is a second machine token, bound to fkMachine2ID, that the fake
// knows only once a self-test sets issued2: an id that gets its token after
// admin uploads were made for it.
const (
	fkMachine2   = "fake-machine-token-2"
	fkMachine2ID = "fake-machine-2"
)

// fkStamp is one stored new upload, for the hourly limit.
type fkStamp struct {
	at       time.Time
	uploader string
}

type fkApproval struct {
	a   cockpitapi.Approval
	seq int // arrival order
}

type approvalsFake struct {
	mu        sync.Mutex
	brk       map[string]bool
	origin    string
	off       bool // a server without the capability: 404 on every approval route
	reqs      map[string]*fkApproval
	seq       int
	received  map[string][]fkStamp   // stored new uploads, per machine
	issued2   bool                   // fkMachine2ID holds a machine token
	enrolRecv map[string][]time.Time // stored new enrolments, per machine
	enrolment map[string]*cockpitapi.Enrolment
	subs      map[chan string]bool
}

func newApprovalsFake(broken ...string) *approvalsFake {
	f := &approvalsFake{brk: map[string]bool{}, reqs: map[string]*fkApproval{}, received: map[string][]fkStamp{},
		enrolRecv: map[string][]time.Time{}, enrolment: map[string]*cockpitapi.Enrolment{}, subs: map[chan string]bool{}}
	for _, b := range broken {
		f.brk[b] = true
	}
	return f
}

// approvalsServer is the one server of an approvals self-test: the approval
// routes and the stream to the approvals fake, everything else to the rooms fake.
type approvalsServer struct {
	rooms *roomsFake
	ap    *approvalsFake
}

func (h approvalsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == cockpitapi.RouteFleetEventsStream:
		h.ap.stream(w, r)
	case p == cockpitapi.RouteApprovals || strings.HasPrefix(p, cockpitapi.RouteApprovals+"/") ||
		p == cockpitapi.RouteApprovalEnrolments || strings.HasPrefix(p, cockpitapi.RouteApprovalEnrolments+"/"):
		h.ap.ServeHTTP(w, r)
	default:
		h.rooms.ServeHTTP(w, r)
	}
}

func (f *approvalsFake) reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (f *approvalsFake) fail(w http.ResponseWriter, status int, msg string) {
	f.reply(w, status, cockpitapi.ErrorBody{Error: msg, Hint: "fake"})
}

// bearer is the tier of the Authorization header: whoNone with present false
// when there is none, whoNone with present true for a token the fake does not
// know.
func bearer(r *http.Request) (who fkWho, present bool) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return whoNone, false
	}
	switch strings.TrimPrefix(h, "Bearer ") {
	case fkRead:
		return whoRead, true
	case fkMachine:
		return whoMachine, true
	case fkAdmin:
		return whoAdmin, true
	}
	return whoNone, true
}

func hasSession(r *http.Request) bool { return strings.Contains(r.Header.Get("Cookie"), fkCookie) }

// machineAuth is the tier of a machine route. It returns the machine the caller
// is bound to ("" for the admin tier: any machine). The admin tier is accepted
// only on the upload (ADR-0008 A11); on status and enrolment it is 403 unless
// the route's "-admin-ok" switch is on.
func (f *approvalsFake) machineAuth(w http.ResponseWriter, r *http.Request, route string) (string, bool) {
	if f.issued2 && r.Header.Get("Authorization") == "Bearer "+fkMachine2 {
		return fkMachine2ID, true
	}
	who, present := bearer(r)
	switch {
	case !present && f.brk["approvals-accept-anonymous"]:
		return fkMachineID, true
	case !present && hasSession(r):
		f.fail(w, http.StatusForbidden, "this route needs the machine tier")
	case who == whoNone:
		f.fail(w, http.StatusUnauthorized, "credential required")
	case who == whoMachine:
		return fkMachineID, true
	case who == whoAdmin && (route == "upload" || f.brk[route+"-admin-ok"]):
		return "", true
	case who == whoRead && (f.brk["approvals-accept-read"] || f.brk[route+"-read-ok"]):
		return fkMachineID, true
	default:
		f.fail(w, http.StatusForbidden, "this route needs the machine tier")
	}
	return "", false
}

func (f *approvalsFake) readAuth(w http.ResponseWriter, r *http.Request) bool {
	who, present := bearer(r)
	switch {
	case !present && (hasSession(r) || f.brk["approvals-accept-anonymous"]):
		return true
	case who == whoNone:
		f.fail(w, http.StatusUnauthorized, "credential required")
		return false
	}
	return true
}

// person is the person tier (cockpitapi approvals.go), with the switches that
// let one bearer tier or a session without its Origin through on one route.
func (f *approvalsFake) person(w http.ResponseWriter, r *http.Request, route string) bool {
	who, present := bearer(r)
	originOK := r.Header.Get("Origin") == f.origin
	if present {
		switch {
		case who == whoNone:
			f.fail(w, http.StatusUnauthorized, "unknown credential")
			return false
		case who == whoRead && f.brk["approvals-accept-read"],
			who == whoAdmin && f.brk[route+"-admin-ok"],
			who == whoMachine && f.brk[route+"-machine-ok"],
			f.brk["bearer-with-cookie-ok"] && hasSession(r) && originOK:
			return true
		}
		f.fail(w, http.StatusForbidden, "a person decides: no bearer token, the admin token included")
		return false
	}
	switch {
	case !hasSession(r) && f.brk["approvals-accept-anonymous"]:
		return true
	case !hasSession(r):
		f.fail(w, http.StatusUnauthorized, "sign in")
		return false
	case !originOK && !f.brk["approve-no-origin-ok"]:
		f.fail(w, http.StatusForbidden, "a session needs the server's Origin")
		return false
	}
	return true
}

// expiryOf is the time a pending request or an open enrolment reads expired:
// its ExpiresAt, or its ReceivedAt plus the longest lifetime, whichever is
// earlier (cockpitapi approvals.go, the time rule).
func expiryOf(expiresAt, receivedAt string, ttlSeconds int) (time.Time, string) {
	exp, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return time.Time{}, ""
	}
	if rcv, err := time.Parse(time.RFC3339Nano, receivedAt); err == nil {
		if bound := rcv.Add(time.Duration(ttlSeconds) * time.Second); bound.Before(exp) {
			return bound, bound.UTC().Format(time.RFC3339Nano)
		}
	}
	return exp, expiresAt
}

// settle reports a pending request that has expired by the fake's clock (at
// or after its expiry) as expired, and stores it so.
func (f *approvalsFake) settle(x *fkApproval) {
	if x.a.State != cockpitapi.ApprovalStatePending || f.brk["no-time-expiry"] {
		return
	}
	if exp, at := expiryOf(x.a.ExpiresAt, x.a.ReceivedAt, cockpitapi.ApprovalMaxTTLSeconds); at != "" && !time.Now().Before(exp) {
		x.a.State, x.a.DecidedAt = cockpitapi.ApprovalStateExpired, at
	}
}

func (f *approvalsFake) settleEnrolment(e *cockpitapi.Enrolment) {
	if e.State != cockpitapi.EnrolmentOpen || f.brk["no-time-expiry"] {
		return
	}
	if exp, at := expiryOf(e.ExpiresAt, e.ReceivedAt, cockpitapi.EnrolmentMaxTTLSeconds); at != "" && !time.Now().Before(exp) {
		e.State = cockpitapi.EnrolmentExpired
	}
}

// tooFar reports an ExpiresAt more than ttlSeconds after the fake's clock.
func tooFar(expiresAt string, ttlSeconds int) bool {
	exp, err := time.Parse(time.RFC3339, expiresAt)
	return err == nil && exp.After(time.Now().Add(time.Duration(ttlSeconds)*time.Second))
}

// decode reads a request body as v; with the switch unknown-key-refused it
// refuses a key v does not have, which the contract ignores.
func (f *approvalsFake) decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	if f.brk["unknown-key-refused"] {
		dec.DisallowUnknownFields()
	}
	return dec.Decode(v)
}

func (f *approvalsFake) publish(x *fkApproval) {
	if f.brk["no-approvals-event"] {
		return
	}
	data := mustMarshal(cockpitapi.StreamEventData{ID: x.a.RequestID})
	switch {
	case f.brk["event-no-id"]:
		data = "{}"
	case f.brk["event-carries-content"]:
		data = mustMarshal(map[string]string{"id": x.a.RequestID, "command_text": x.a.CommandText})
	}
	for ch := range f.subs {
		select {
		case ch <- data:
		default:
		}
	}
}

func mustMarshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// stream is a wake stream that sends a ping at once, then the approvals events.
func (f *approvalsFake) stream(w http.ResponseWriter, r *http.Request) {
	if who, _ := bearer(r); who == whoNone {
		f.fail(w, http.StatusUnauthorized, "credential required")
		return
	}
	ch := make(chan string, 64)
	f.mu.Lock()
	f.subs[ch] = true
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		delete(f.subs, ch)
		f.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	n := 0
	write := func(frame string) {
		_, _ = fmt.Fprint(w, frame)
		if fl != nil {
			fl.Flush()
		}
	}
	write("event: " + cockpitapi.StreamEventPing + "\ndata: {}\n\n")
	for {
		select {
		case <-r.Context().Done():
			return
		case data := <-ch:
			n++
			write(fmt.Sprintf("event: %s\nid: c%d\ndata: %s\n\n", cockpitapi.StreamEventApprovals, n, data))
		}
	}
}

func (f *approvalsFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.off {
		f.fail(w, http.StatusNotFound, "no such route")
		return
	}
	p := r.URL.Path
	if p == cockpitapi.RouteApprovalEnrolments || strings.HasPrefix(p, cockpitapi.RouteApprovalEnrolments+"/") {
		f.enrolments(w, r, strings.TrimPrefix(strings.TrimPrefix(p, cockpitapi.RouteApprovalEnrolments), "/"))
		return
	}
	rest := strings.TrimPrefix(strings.TrimPrefix(p, cockpitapi.RouteApprovals), "/")
	id, action, _ := strings.Cut(rest, "/")
	switch {
	case rest == "" && r.Method == http.MethodPost:
		f.upload(w, r)
	case rest == "" && r.Method == http.MethodGet:
		f.list(w, r)
	case action == "" && r.Method == http.MethodGet:
		if !f.readAuth(w, r) {
			return
		}
		if x := f.reqs[id]; x != nil {
			f.settle(x)
			f.reply(w, http.StatusOK, f.shown(x.a, "get-drops-hints"))
			return
		}
		f.fail(w, http.StatusNotFound, "no such request")
	case "/"+action == cockpitapi.ApprovalsApproveSuffix && r.Method == http.MethodPost:
		f.decide(w, r, id, "approve")
	case "/"+action == cockpitapi.ApprovalsDenySuffix && r.Method == http.MethodPost:
		f.decide(w, r, id, "deny")
	case "/"+action == cockpitapi.ApprovalsStatusSuffix && r.Method == http.MethodPost && !f.brk["status-route-missing"]:
		f.status(w, r, id)
	default:
		f.fail(w, http.StatusNotFound, "no such route")
	}
}

// relaxed is the copy of an upload the fake judges, with the change a broken
// shape rule lets through undone; the upload itself is stored as sent.
func (f *approvalsFake) relaxed(u cockpitapi.ApprovalUpload) cockpitapi.ApprovalUpload {
	if f.brk["command-unicode-ok"] || f.brk["command-control-ok"] {
		b := []byte(u.CommandText)
		for i, c := range b {
			if f.brk["command-unicode-ok"] && c > 0x7e || f.brk["command-control-ok"] && (c < 0x20 || c == 0x7f) {
				b[i] = 'x'
			}
		}
		u.CommandText = string(b)
	}
	if f.brk["command-no-max"] && len(u.CommandText) > cockpitapi.ApprovalMaxCommandBytes {
		u.CommandText = u.CommandText[:cockpitapi.ApprovalMaxCommandBytes]
	}
	if f.brk["digest-any-length"] && u.CommandDigest != "" {
		u.CommandDigest = strings.Repeat("a", 64)
	}
	if f.brk["challenge-any-length"] && u.Challenge != "" {
		u.Challenge = base64.RawURLEncoding.EncodeToString(make([]byte, cockpitapi.ApprovalChallengeBytes))
	}
	if f.brk["ttl-unchecked"] {
		if c, err := time.Parse(time.RFC3339, u.CreatedAt); err == nil {
			u.ExpiresAt = c.Add(time.Minute).Format(time.RFC3339)
		}
	}
	return f.relaxedHints(u)
}

// relaxedHints undoes, on the judged copy, what a broken rule of RPID and
// CredentialIDs (contract 1.10) lets through. A stand-in id is unique by its
// position, so it never makes two entries equal.
func (f *approvalsFake) relaxedHints(u cockpitapi.ApprovalUpload) cockpitapi.ApprovalUpload {
	standIn := func(i int) string { return base64.RawURLEncoding.EncodeToString([]byte{0xee, byte(i)}) }
	if f.brk["rp-id-missing-ok"] && u.RPID == "" || f.brk["rp-id-unchecked"] && u.RPID != "" {
		u.RPID = "relaxed.example.test"
	}
	switch {
	case u.CredentialIDs == nil && f.brk["credential-ids-missing-ok"],
		u.CredentialIDs != nil && len(u.CredentialIDs) == 0 && f.brk["credential-ids-empty-ok"]:
		u.CredentialIDs = []string{standIn(0)}
	case len(u.CredentialIDs) > cockpitapi.ApprovalMaxCredentialIDs && f.brk["credential-ids-no-max"]:
		u.CredentialIDs = u.CredentialIDs[:cockpitapi.ApprovalMaxCredentialIDs]
	}
	ids := slices.Clone(u.CredentialIDs)
	seen := map[string]bool{}
	for i, id := range ids {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
		switch {
		case f.brk["credential-id-padded-ok"] && strings.HasSuffix(id, "="),
			f.brk["credential-id-not-base64url-ok"] && strings.ContainsAny(id, "+/"),
			f.brk["credential-id-empty-ok"] && id == "",
			f.brk["credential-id-no-max"] && err == nil && len(raw) > cockpitapi.ApprovalMaxCredentialIDBytes,
			f.brk["credential-ids-duplicates-ok"] && seen[id]:
			ids[i] = standIn(i)
		}
		seen[id] = true
	}
	u.CredentialIDs = ids
	return u
}

func (f *approvalsFake) upload(w http.ResponseWriter, r *http.Request) {
	machine, ok := f.machineAuth(w, r, "upload")
	if !ok {
		return
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		f.fail(w, http.StatusBadRequest, "not an upload")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	var u cockpitapi.ApprovalUpload
	if err := f.decode(r, &u); err != nil {
		f.fail(w, http.StatusBadRequest, "not an upload")
		return
	}
	if machine != "" && u.MachineID != machine && !f.brk["upload-unbound"] {
		f.fail(w, http.StatusForbidden, "that is another machine's")
		return
	}
	// The machine ids that hold a machine token: fkMachineID, and fkMachine2ID
	// once issued. The admin tier may not upload for them.
	if machine == "" && (u.MachineID == fkMachineID || f.issued2 && u.MachineID == fkMachine2ID) && !f.brk["admin-upload-token-machine-ok"] {
		f.fail(w, http.StatusForbidden, "that machine id holds a machine token")
		return
	}
	uploader := cockpitapi.ApprovalUploaderMachine
	if machine == "" && !f.brk["uploader-always-machine"] {
		uploader = cockpitapi.ApprovalUploaderAdmin
	}
	if f.brk["uploader-from-body"] {
		var sent struct {
			Uploader string `json:"uploader"`
		}
		if json.Unmarshal(raw, &sent) == nil && sent.Uploader != "" {
			uploader = sent.Uploader
		}
	}
	if err := cockpit.ValidMachineID(u.MachineID); err != nil {
		f.fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := f.relaxed(u).Validate(); err != nil {
		f.fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if f.brk["credential-ids-max-refused"] && len(u.CredentialIDs) == cockpitapi.ApprovalMaxCredentialIDs {
		f.fail(w, http.StatusBadRequest, "off by one")
		return
	}
	if tooFar(u.ExpiresAt, cockpitapi.ApprovalMaxTTLSeconds) && !f.brk["future-times-ok"] {
		f.fail(w, http.StatusBadRequest, "expires_at is too far after the server's clock")
		return
	}
	if c, e := time.Parse(time.RFC3339, u.CreatedAt); f.brk["command-max-refused"] && len(u.CommandText) == cockpitapi.ApprovalMaxCommandBytes ||
		f.brk["ttl-max-refused"] && e == nil && mustTime(u.ExpiresAt).Sub(c) == time.Duration(cockpitapi.ApprovalMaxTTLSeconds)*time.Second {
		f.fail(w, http.StatusBadRequest, "off by one")
		return
	}
	if f.brk["command-trimmed"] {
		u.CommandText = strings.TrimSpace(u.CommandText)
	}
	now := time.Now()
	if x := f.reqs[u.RequestID]; x != nil {
		f.settle(x)
		cmp := u
		if f.brk["retry-ignores-credential-ids"] {
			cmp.CredentialIDs = x.a.CredentialIDs
		}
		if f.brk["retry-ignores-rp-id"] {
			cmp.RPID = x.a.RPID
		}
		if f.brk["retry-credential-ids-as-set"] && len(u.CredentialIDs) == len(x.a.CredentialIDs) &&
			slices.Equal(slices.Sorted(slices.Values(u.CredentialIDs)), slices.Sorted(slices.Values(x.a.CredentialIDs))) {
			cmp.CredentialIDs = x.a.CredentialIDs
		}
		same := reflect.DeepEqual(x.a.ApprovalUpload, cmp)
		switch {
		case same && f.brk["upload-repeat-409"]:
			f.fail(w, http.StatusConflict, "held")
		case same || f.brk["upload-change-ok"]:
			if f.brk["reupload-reopens"] {
				x.a.State = cockpitapi.ApprovalStatePending
			}
			if f.brk["retry-counted"] {
				f.received[u.MachineID] = append(f.received[u.MachineID], fkStamp{now, uploader})
			}
			f.reply(w, http.StatusOK, x.a)
		default:
			f.fail(w, http.StatusConflict, "that id holds another request")
		}
		return
	}
	if f.brk["hints-checked-against-enrolments"] {
		for _, id := range u.CredentialIDs {
			enrolled := false
			for _, e := range f.enrolment {
				enrolled = enrolled || e.MachineID == u.MachineID && e.Completion != nil && e.Completion.CredentialID == id
			}
			if !enrolled {
				f.fail(w, http.StatusConflict, "a credential id that no enrolment of this machine holds")
				return
			}
		}
	}
	if f.brk["credential-ids-sorted"] {
		u.CredentialIDs = slices.Sorted(slices.Values(u.CredentialIDs))
	}
	for _, x := range f.reqs {
		if x.a.Challenge == u.Challenge && !f.brk["challenge-reused-ok"] {
			f.fail(w, http.StatusConflict, "another request holds that challenge")
			return
		}
	}
	limit := cockpitapi.ApprovalMaxPendingPerMachine
	if f.brk["pending-limit-4"] {
		limit++
	}
	pending := 0
	for _, x := range f.reqs {
		f.settle(x)
		if x.a.MachineID == u.MachineID && x.a.State == cockpitapi.ApprovalStatePending && (x.a.Uploader == uploader || f.brk["pending-counts-every-uploader"]) {
			pending++
		}
	}
	if pending >= limit && !f.brk["pending-unlimited"] {
		f.fail(w, http.StatusConflict, "this machine has as many pending requests as it may")
		return
	}
	var hour []time.Time
	for _, st := range f.received[u.MachineID] {
		if now.Sub(st.at) < time.Hour && (st.uploader == uploader || f.brk["hourly-counts-every-uploader"]) {
			hour = append(hour, st.at)
		}
	}
	if len(hour) >= cockpitapi.ApprovalMaxPerHour && !f.brk["hourly-unlimited"] {
		if !f.brk["hourly-no-retry-after"] {
			wait := int(math.Ceil(time.Until(hour[0].Add(time.Hour)).Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(max(wait, 1)))
		}
		f.fail(w, http.StatusTooManyRequests, "this machine's hourly limit is reached")
		return
	}
	f.received[u.MachineID] = append(f.received[u.MachineID], fkStamp{now, uploader})
	f.seq++
	x := &fkApproval{a: cockpitapi.Approval{ApprovalUpload: u, State: cockpitapi.ApprovalStatePending, MachineStatus: []cockpitapi.ApprovalStatus{},
		ReceivedAt: now.UTC().Format(time.RFC3339Nano), Uploader: uploader}, seq: f.seq}
	f.settle(x)
	f.reqs[u.RequestID] = x
	f.reply(w, http.StatusCreated, f.shown(x.a, "upload-reply-drops-hints"))
	f.publish(x)
}

// shown is a as a reply shows it: with the switch brk on, without its RPID and
// CredentialIDs.
func (f *approvalsFake) shown(a cockpitapi.Approval, brk string) cockpitapi.Approval {
	if f.brk[brk] {
		a.RPID, a.CredentialIDs = "", nil
	}
	return a
}

func mustTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}

func (f *approvalsFake) list(w http.ResponseWriter, r *http.Request) {
	if !f.readAuth(w, r) {
		return
	}
	q := r.URL.Query()
	machine := q.Get(cockpitapi.QueryMachineID)
	if machine != "" && cockpit.ValidMachineID(machine) != nil {
		f.fail(w, http.StatusBadRequest, "malformed machine id")
		return
	}
	state := q.Get(cockpitapi.QueryState)
	switch state {
	case "":
		state = cockpitapi.ApprovalListAll
	case cockpitapi.ApprovalListPending, cockpitapi.ApprovalListDecided, cockpitapi.ApprovalListAll:
	default:
		f.fail(w, http.StatusBadRequest, "unknown state filter")
		return
	}
	limit := cockpitapi.ApprovalListDefaultLimit
	if raw, ok := q[cockpitapi.QueryLimit]; ok {
		n, err := strconv.Atoi(raw[0])
		if err != nil || n < 1 || n > cockpitapi.ApprovalListMaxLimit && !f.brk["list-limit-uncapped"] {
			f.fail(w, http.StatusBadRequest, "limit out of range")
			return
		}
		limit = n
	}
	if f.brk["list-ignores-limit"] {
		limit = math.MaxInt
	}
	xs := make([]*fkApproval, 0, len(f.reqs))
	for _, x := range f.reqs {
		f.settle(x)
		xs = append(xs, x)
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].seq > xs[j].seq != f.brk["list-oldest-first"] })
	out := cockpitapi.ApprovalListResponse{Approvals: []cockpitapi.Approval{}}
	for _, x := range xs {
		if machine != "" && x.a.MachineID != machine && !f.brk["list-ignores-machine"] {
			continue
		}
		pending := x.a.State == cockpitapi.ApprovalStatePending
		if f.brk["list-pending-shows-decided"] {
			pending = pending || x.a.State == cockpitapi.ApprovalStateDenied
		}
		if !f.brk["list-ignores-state"] && (state == cockpitapi.ApprovalListPending && !pending || state == cockpitapi.ApprovalListDecided && pending) {
			continue
		}
		if len(out.Approvals) < limit {
			a := x.a
			if f.brk["list-drops-uploader"] {
				a.Uploader = ""
			}
			out.Approvals = append(out.Approvals, f.shown(a, "list-drops-hints"))
		}
	}
	f.reply(w, http.StatusOK, out)
}

func (f *approvalsFake) decide(w http.ResponseWriter, r *http.Request, id, route string) {
	if !f.person(w, r, route) {
		return
	}
	x := f.reqs[id]
	if x == nil {
		f.fail(w, http.StatusNotFound, "no such request")
		return
	}
	f.settle(x)
	var as cockpitapi.ApprovalAssertion
	var deny cockpitapi.ApprovalDenyRequest
	var err error
	if route == "approve" {
		if err = json.NewDecoder(r.Body).Decode(&as); err == nil {
			err = as.Validate()
		}
	} else if err = json.NewDecoder(r.Body).Decode(&deny); err == nil {
		err = deny.Validate()
	}
	if err != nil {
		f.fail(w, http.StatusBadRequest, err.Error())
		return
	}
	allowed := x.a.State == cockpitapi.ApprovalStatePending ||
		route == "approve" && x.a.State == cockpitapi.ApprovalStateDenied && f.brk["approve-after-deny-ok"] ||
		route == "deny" && x.a.State == cockpitapi.ApprovalStateApproved && f.brk["deny-after-approve-ok"]
	if !allowed {
		f.fail(w, http.StatusConflict, "already decided")
		return
	}
	if route == "approve" && f.brk["approve-unlisted-credential-refused"] && !slices.Contains(x.a.CredentialIDs, as.CredentialID) {
		f.fail(w, http.StatusConflict, "that credential is not in the request's list")
		return
	}
	x.a.DecidedAt = time.Now().UTC().Format(time.RFC3339Nano)
	if route == "approve" {
		if f.brk["assertion-reencoded"] {
			raw, _ := base64.RawURLEncoding.DecodeString(as.Signature)
			as.Signature = base64.URLEncoding.EncodeToString(raw)
		}
		x.a.State, x.a.Assertion = cockpitapi.ApprovalStateApproved, &as
	} else {
		x.a.State, x.a.Reason = cockpitapi.ApprovalStateDenied, deny.Reason
	}
	f.reply(w, http.StatusOK, x.a)
	if !f.brk["no-decision-event"] && !(route == "deny" && f.brk["no-deny-event"]) {
		f.publish(x)
	}
}

func (f *approvalsFake) status(w http.ResponseWriter, r *http.Request, id string) {
	machine, ok := f.machineAuth(w, r, "status")
	if !ok {
		return
	}
	x := f.reqs[id]
	if x == nil {
		f.fail(w, http.StatusNotFound, "no such request")
		return
	}
	if machine != "" && x.a.MachineID != machine && !f.brk["status-any-machine"] {
		f.fail(w, http.StatusForbidden, "that is another machine's request")
		return
	}
	var st cockpitapi.ApprovalStatus
	if err := json.NewDecoder(r.Body).Decode(&st); err != nil {
		f.fail(w, http.StatusBadRequest, "not a status")
		return
	}
	if err := st.Validate(); err != nil {
		f.fail(w, http.StatusBadRequest, err.Error())
		return
	}
	f.settle(x)
	if st.State == x.a.State && !f.brk["status-repeat-appends"] {
		w.WriteHeader(http.StatusNoContent)
		if f.brk["retry-publishes"] {
			f.publish(x)
		}
		return
	}
	move := x.a.State + ">" + st.State
	refused := move == "pending>denied" && f.brk["machine-denied-refused"] ||
		move == "pending>expired" && f.brk["machine-expired-refused"] ||
		move == "approved>rejected" && f.brk["machine-rejected-refused"] ||
		move == "applied>expired" && f.brk["machine-applied-expired-refused"]
	if refused || !cockpitapi.ApprovalMoveAllowed(x.a.State, st.State, cockpitapi.ApprovalByMachine) && !f.brk["status-any-move"] {
		f.fail(w, http.StatusConflict, "that move is not allowed")
		return
	}
	if x.a.State == cockpitapi.ApprovalStatePending {
		x.a.DecidedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if f.brk["rejected-check-dropped"] {
		st.Check = ""
	}
	x.a.State = st.State
	x.a.MachineStatus = append(x.a.MachineStatus, st)
	w.WriteHeader(http.StatusNoContent)
	if !f.brk["no-status-event"] && !f.brk["no-decision-event"] && (st.State == cockpitapi.ApprovalStateApplied || !f.brk["status-event-only-applied"]) {
		f.publish(x)
	}
}

func (f *approvalsFake) enrolments(w http.ResponseWriter, r *http.Request, rest string) {
	id, action, _ := strings.Cut(rest, "/")
	switch {
	case rest == "" && r.Method == http.MethodPost:
		machine, ok := f.machineAuth(w, r, "enrolment")
		if !ok {
			return
		}
		var in cockpitapi.EnrolmentIntent
		if err := f.decode(r, &in); err != nil {
			f.fail(w, http.StatusBadRequest, "not an intent")
			return
		}
		if machine != "" && in.MachineID != machine && !f.brk["enrolment-unbound"] {
			f.fail(w, http.StatusForbidden, "that is another machine's")
			return
		}
		if err := cockpit.ValidMachineID(in.MachineID); err != nil {
			f.fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := in.Validate(); err != nil {
			f.fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if tooFar(in.ExpiresAt, cockpitapi.EnrolmentMaxTTLSeconds) && !f.brk["enrolment-future-ok"] {
			f.fail(w, http.StatusBadRequest, "expires_at is too far after the server's clock")
			return
		}
		if e := f.enrolment[in.EnrolmentID]; e != nil {
			f.settleEnrolment(e)
			if e.EnrolmentIntent == in {
				f.reply(w, http.StatusOK, e)
			} else {
				f.fail(w, http.StatusConflict, "that id holds another enrolment")
			}
			return
		}
		open := 0
		for _, e := range f.enrolment {
			mine := []string{e.RegChallenge, e.PopChallenge}
			if (slices.Contains(mine, in.RegChallenge) || slices.Contains(mine, in.PopChallenge)) && !f.brk["enrolment-challenge-reused-ok"] {
				f.fail(w, http.StatusConflict, "another enrolment holds that challenge")
				return
			}
			f.settleEnrolment(e)
			if e.MachineID == in.MachineID && e.State == cockpitapi.EnrolmentOpen {
				open++
			}
		}
		if open >= cockpitapi.EnrolmentMaxOpenPerMachine && !f.brk["enrolment-open-unlimited"] {
			f.fail(w, http.StatusConflict, "this machine has an open enrolment")
			return
		}
		now := time.Now()
		var hour []time.Time
		for _, at := range f.enrolRecv[in.MachineID] {
			if now.Sub(at) < time.Hour {
				hour = append(hour, at)
			}
		}
		if len(hour) >= cockpitapi.EnrolmentMaxPerHour {
			wait := int(math.Ceil(time.Until(hour[0].Add(time.Hour)).Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(max(wait, 1)))
			f.fail(w, http.StatusTooManyRequests, "this machine's hourly enrolment limit is reached")
			return
		}
		f.enrolRecv[in.MachineID] = append(f.enrolRecv[in.MachineID], now)
		e := &cockpitapi.Enrolment{EnrolmentIntent: in, State: cockpitapi.EnrolmentOpen, ReceivedAt: now.UTC().Format(time.RFC3339Nano)}
		f.settleEnrolment(e)
		f.enrolment[in.EnrolmentID] = e
		f.reply(w, http.StatusCreated, e)
	case action == "" && r.Method == http.MethodGet:
		if !f.readAuth(w, r) {
			return
		}
		if e := f.enrolment[id]; e != nil && !f.brk["enrolment-get-missing"] {
			f.settleEnrolment(e)
			f.reply(w, http.StatusOK, e)
			return
		}
		f.fail(w, http.StatusNotFound, "no such enrolment")
	case "/"+action == cockpitapi.EnrolmentsCompleteSuffix && r.Method == http.MethodPost:
		if !f.person(w, r, "complete") {
			return
		}
		e := f.enrolment[id]
		if e == nil {
			f.fail(w, http.StatusNotFound, "no such enrolment")
			return
		}
		var c cockpitapi.EnrolmentCompletion
		if err := f.decode(r, &c); err != nil {
			f.fail(w, http.StatusBadRequest, "not a completion")
			return
		}
		if c.Transports == nil && !f.brk["transports-null"] {
			c.Transports = []string{}
		}
		if err := c.Validate(); err != nil {
			f.fail(w, http.StatusBadRequest, err.Error())
			return
		}
		f.settleEnrolment(e)
		if e.State != cockpitapi.EnrolmentOpen && !(f.brk["complete-twice-ok"] && e.State == cockpitapi.EnrolmentCompleted) {
			f.fail(w, http.StatusConflict, "this enrolment is not open")
			return
		}
		if f.brk["completion-reencoded"] {
			raw, _ := base64.RawURLEncoding.DecodeString(c.CredentialID)
			c.CredentialID = base64.StdEncoding.EncodeToString(raw)
		}
		e.State, e.CompletedAt, e.Completion = cockpitapi.EnrolmentCompleted, time.Now().UTC().Format(time.RFC3339), &c
		f.reply(w, http.StatusOK, e)
	default:
		f.fail(w, http.StatusNotFound, "no such route")
	}
}

// ---- the negative controls --------------------------------------------------

// approvalsFakeSuite is a suite wired to one server made of a rooms fake and an
// approvals fake, both with the broken rules, advertising caps.
func approvalsFakeSuite(t *testing.T, broken []string, caps ...string) (*suite, *approvalsFake, *roomsFake) {
	t.Helper()
	rf, af := newRoomsFake(broken...), newApprovalsFake(broken...)
	af.off = !slices.Contains(caps, cockpitapi.CapabilityApprovals)
	srv := httptest.NewServer(approvalsServer{rooms: rf, ap: af})
	t.Cleanup(srv.Close)
	rf.origin, af.origin = srv.URL, srv.URL
	s := &suite{
		url: srv.URL, read: fkRead, machine: fkMachine, machineID: fkMachineID, admin: fkAdmin, login: fkLogin,
		origin: srv.URL, run: "selftest", rec: &recorder{}, caps: map[string]bool{},
		waitCap: rf.waitCap, waitSlack: 300 * time.Millisecond,
	}
	for _, c := range caps {
		s.caps[c] = true
	}
	s.raw = &http.Client{Transport: s.rec.transport("raw"), Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s, af, rf
}

// allApprovalsCaps is what the self-tests' full server advertises: contract 1.8
// in full, the typed stream and approvals.
var allApprovalsCaps = append(slices.Clone(allRoomsCaps), cockpitapi.CapabilityStreamTyped, cockpitapi.CapabilityApprovals)

func TestConformanceApprovalsCasesPassAgainstACorrectServer(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: every approvals conformance case passes against a correct fake server")
	}
	s, _, _ := approvalsFakeSuite(t, nil, allApprovalsCaps...)
	for _, c := range s.approvalsCases() {
		rt := runRecorded(s, c)
		if rt.failed() || rt.skipped {
			t.Errorf("%s: failed=%v skipped=%v against a server that keeps every rule: %s", c.name, rt.failed(), rt.skipped, strings.Join(rt.errs, " | "))
		}
	}
}

// approvalsBrokenRules maps every rule the approvals fake can break to the case
// that must then fail.
var approvalsBrokenRules = []struct{ rule, caseName string }{
	{"status-route-missing", "every-route-is-served"},
	{"upload-unbound", "an-upload-is-bound-to-its-machine-and-idempotent"},
	{"admin-upload-token-machine-ok", "an-upload-is-bound-to-its-machine-and-idempotent"},
	{"uploader-from-body", "an-upload-is-bound-to-its-machine-and-idempotent"},
	{"uploader-always-machine", "an-upload-is-bound-to-its-machine-and-idempotent"},
	{"list-drops-uploader", "an-upload-is-bound-to-its-machine-and-idempotent"},
	{"no-deny-event", "the-stream-carries-an-approvals-wake-with-only-the-id"},
	{"status-event-only-applied", "the-machine-reports-every-move-it-may"},
	{"upload-read-ok", "an-upload-is-bound-to-its-machine-and-idempotent"},
	{"upload-repeat-409", "an-upload-is-bound-to-its-machine-and-idempotent"},
	{"upload-change-ok", "an-upload-is-bound-to-its-machine-and-idempotent"},
	{"machine-denied-refused", "an-upload-is-bound-to-its-machine-and-idempotent"},
	{"approve-admin-ok", "only-a-person-approves-or-denies"},
	{"deny-machine-ok", "only-a-person-approves-or-denies"},
	{"approve-no-origin-ok", "only-a-person-approves-or-denies"},
	{"bearer-with-cookie-ok", "only-a-person-approves-or-denies"},
	{"approve-after-deny-ok", "the-first-decision-wins"},
	{"deny-after-approve-ok", "the-first-decision-wins"},
	{"reupload-reopens", "a-decided-request-never-returns-to-pending"},
	{"list-pending-shows-decided", "a-decided-request-never-returns-to-pending"},
	{"assertion-reencoded", "the-assertion-and-the-command-come-back-byte-for-byte"},
	{"command-trimmed", "the-assertion-and-the-command-come-back-byte-for-byte"},
	{"unknown-key-refused", "the-assertion-and-the-command-come-back-byte-for-byte"},
	{"command-unicode-ok", "a-command-that-is-not-plain-text-is-refused"},
	{"command-control-ok", "a-command-that-is-not-plain-text-is-refused"},
	{"command-no-max", "a-command-that-is-not-plain-text-is-refused"},
	{"command-max-refused", "a-command-that-is-not-plain-text-is-refused"},
	{"digest-any-length", "a-wrong-length-or-lifetime-is-refused"},
	{"challenge-any-length", "a-wrong-length-or-lifetime-is-refused"},
	{"ttl-unchecked", "a-wrong-length-or-lifetime-is-refused"},
	{"ttl-max-refused", "a-wrong-length-or-lifetime-is-refused"},
	{"future-times-ok", "a-wrong-length-or-lifetime-is-refused"},
	{"pending-unlimited", "the-pending-and-hourly-limits"},
	{"pending-limit-4", "the-pending-and-hourly-limits"},
	{"hourly-unlimited", "the-pending-and-hourly-limits"},
	{"hourly-no-retry-after", "the-pending-and-hourly-limits"},
	{"retry-counted", "the-pending-and-hourly-limits"},
	{"status-any-machine", "a-status-is-reported-by-its-own-machine"},
	{"status-repeat-appends", "a-status-is-reported-by-its-own-machine"},
	{"status-read-ok", "a-status-is-reported-by-its-own-machine"},
	{"status-admin-ok", "a-status-is-reported-by-its-own-machine"},
	{"retry-publishes", "a-status-is-reported-by-its-own-machine"},
	{"no-status-event", "a-status-is-reported-by-its-own-machine"},
	{"status-any-move", "the-machine-reports-every-move-it-may"},
	{"machine-expired-refused", "the-machine-reports-every-move-it-may"},
	{"machine-rejected-refused", "the-machine-reports-every-move-it-may"},
	{"machine-applied-expired-refused", "the-machine-reports-every-move-it-may"},
	{"rejected-check-dropped", "the-machine-reports-every-move-it-may"},
	{"challenge-reused-ok", "one-challenge-is-never-on-two-requests"},
	{"no-approvals-event", "the-stream-carries-an-approvals-wake-with-only-the-id"},
	{"event-no-id", "the-stream-carries-an-approvals-wake-with-only-the-id"},
	{"event-carries-content", "the-stream-carries-an-approvals-wake-with-only-the-id"},
	{"no-decision-event", "the-stream-carries-an-approvals-wake-with-only-the-id"},
	{"enrolment-unbound", "an-enrolment-is-completed-once-by-a-person"},
	{"enrolment-admin-ok", "an-enrolment-is-completed-once-by-a-person"},
	{"complete-admin-ok", "an-enrolment-is-completed-once-by-a-person"},
	{"complete-twice-ok", "an-enrolment-is-completed-once-by-a-person"},
	{"completion-reencoded", "an-enrolment-is-completed-once-by-a-person"},
	{"enrolment-get-missing", "an-enrolment-is-completed-once-by-a-person"},
	{"enrolment-open-unlimited", "an-enrolment-is-completed-once-by-a-person"},
	{"enrolment-challenge-reused-ok", "an-enrolment-is-completed-once-by-a-person"},
	{"enrolment-future-ok", "an-enrolment-is-completed-once-by-a-person"},
	{"transports-null", "an-enrolment-is-completed-once-by-a-person"},
	{"list-oldest-first", "the-list-filters-and-its-limit"},
	{"list-ignores-state", "the-list-filters-and-its-limit"},
	{"list-ignores-machine", "the-list-filters-and-its-limit"},
	{"list-limit-uncapped", "the-list-filters-and-its-limit"},
	{"list-ignores-limit", "the-list-filters-and-its-limit"},
	{"no-time-expiry", "a-request-expires-by-the-servers-clock"},

	// Contract 1.10: the upload's RPID and CredentialIDs.
	{"credential-ids-missing-ok", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"credential-ids-empty-ok", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"credential-ids-no-max", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"credential-ids-max-refused", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"credential-id-padded-ok", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"credential-id-not-base64url-ok", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"credential-id-empty-ok", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"credential-id-no-max", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"credential-ids-duplicates-ok", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"rp-id-missing-ok", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"rp-id-unchecked", "a-wrong-rp-id-or-credential-list-is-refused"},
	{"upload-reply-drops-hints", "the-rp-id-and-credential-ids-come-back-as-sent"},
	{"get-drops-hints", "the-rp-id-and-credential-ids-come-back-as-sent"},
	{"list-drops-hints", "the-rp-id-and-credential-ids-come-back-as-sent"},
	{"credential-ids-sorted", "the-rp-id-and-credential-ids-come-back-as-sent"},
	{"retry-ignores-credential-ids", "the-rp-id-and-credential-ids-come-back-as-sent"},
	{"retry-ignores-rp-id", "the-rp-id-and-credential-ids-come-back-as-sent"},
	{"retry-credential-ids-as-set", "the-rp-id-and-credential-ids-come-back-as-sent"},
	{"hints-checked-against-enrolments", "the-rp-id-and-credential-ids-are-checked-against-nothing"},
	{"approve-unlisted-credential-refused", "the-rp-id-and-credential-ids-are-checked-against-nothing"},
}

func TestConformanceApprovalsCasesFailWhenTheirRuleIsBroken(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: every approvals conformance case fails against a fake that breaks its rule")
	}
	for _, b := range approvalsBrokenRules {
		t.Run(b.rule, func(t *testing.T) {
			t.Parallel()
			s, _, _ := approvalsFakeSuite(t, []string{b.rule}, allApprovalsCaps...)
			var target *roomCase
			for _, c := range s.approvalsCases() {
				if c.name == b.caseName {
					target = &c
				}
			}
			if target == nil {
				t.Fatalf("no case named %q", b.caseName)
			}
			rt := runRecorded(s, *target)
			if !rt.failed() {
				t.Fatalf("%s passed against a server that breaks %q: the case cannot fail on that rule", b.caseName, b.rule)
			}
			t.Logf("fails as it should: %s", clipStr(strings.Join(rt.errs, " | ")))
		})
	}
}

// Every approvals case has at least one negative control.
func TestConformanceEveryApprovalsCaseHasANegativeControl(t *testing.T) {
	controlled := map[string]bool{}
	for _, b := range approvalsBrokenRules {
		controlled[b.caseName] = true
	}
	for _, c := range (&suite{}).approvalsCases() {
		if !controlled[c.name] {
			t.Errorf("case %q has no negative control in approvalsBrokenRules", c.name)
		}
	}
}

// The tier probes of the approval routes refuse no credential and the read tier
// on every write: they pass against a server that does and fail against one that
// does not.
func TestConformanceApprovalTierProbesFailWhenATierIsNotChecked(t *testing.T) {
	run := func(rule string) (failed bool) {
		s, _, _ := approvalsFakeSuite(t, []string{rule}, allApprovalsCaps...)
		for _, p := range approvalsTierProbes() {
			rt := &recT{name: p.route}
			s.checkTierProbe(rt, p)
			failed = failed || rt.failed()
		}
		return failed
	}
	if run("") {
		t.Fatal("the tier probes failed against a server that checks every tier")
	}
	for _, rule := range []string{"approvals-accept-read", "approvals-accept-anonymous"} {
		if !run(rule) {
			t.Errorf("the tier probes passed against a server that breaks %q", rule)
		}
	}
	if got := len(approvalsTierProbes()); got != len(approvalsRoutes()) {
		t.Errorf("%d approvals probes for %d routes", got, len(approvalsRoutes()))
	}
}

// A server that advertises approvals is run with its login secret: without one
// every case that uses a person route fails rather than skips.
func TestConformanceApprovalsFailWithoutALoginSecret(t *testing.T) {
	s, _, _ := approvalsFakeSuite(t, nil, allApprovalsCaps...)
	s.login = ""
	person := 0
	for _, c := range s.approvalsCases() {
		rt := runRecorded(s, c)
		if rt.skipped {
			t.Errorf("%s skipped without a login secret, want it to pass or fail", c.name)
		}
		if rt.failed() {
			person++
		}
	}
	if want := len(s.approvalsCases()) - 5; person != want { // plain text, lengths, one challenge, the two hint cases: no person route
		t.Errorf("%d cases failed without a login secret, want the %d that use a person route", person, want)
	}
}

// A 1.9 server with approvals still passes every earlier family: the run of the
// rooms families, the approvals family, the route-coverage check and the skip
// summary is green, so a client of 1.8 against it sees what it saw before.
func TestConformanceA19ServerPassesThe18FamiliesAndApprovals(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: a 1.9 server with approvals passes every family")
	}
	s, _, rf := approvalsFakeSuite(t, nil, allApprovalsCaps...)
	s.runFamilies(t, familiesNamed("tiers", "rooms", "rooms-owner", "rooms-invites", "rooms-discussion", "rooms-alias", "rooms-all", "approvals"))
	s.cleanupRooms()
	assertNothingLeft(t, rf)
	for _, k := range s.skips {
		if strings.Contains(k.name, "/approvals") {
			t.Errorf("%s skipped against a server that advertises approvals: %q", k.name, k.reason)
		}
	}
	if line, rejected := skipSummary(s.skips); len(rejected) != 0 {
		t.Errorf("skip summary %q, rejected %v", line, rejected)
	}
}

// A 1.8 server (every 1.8 capability, no approvals) passes the whole run: the
// approvals family is skipped as "needs approvals", the route-coverage check
// expects none of its routes, and no approval route is called. This is a 1.9
// client against a 1.8 server.
func TestConformanceA18ServerSkipsTheApprovalsFamilyCleanly(t *testing.T) {
	if testing.Short() {
		t.Skip("slow, left to make check and CI: a 1.8 server passes the whole run with the approvals family skipped")
	}
	s, _, _ := approvalsFakeSuite(t, nil, append(slices.Clone(allRoomsCaps), cockpitapi.CapabilityStreamTyped)...)
	s.runFamilies(t, familiesNamed("tiers", "rooms", "rooms-owner", "rooms-invites", "rooms-discussion", "rooms-alias", "rooms-all", "approvals"))
	skipped := map[string]string{}
	for _, k := range s.skips {
		skipped[k.name[strings.LastIndex(k.name, "/")+1:]] = k.reason
	}
	if reason := skipped["approvals"]; reason != needs(cockpitapi.CapabilityApprovals) {
		t.Errorf("the approvals family: skipped for %q, want %q", reason, needs(cockpitapi.CapabilityApprovals))
	}
	for _, q := range s.rec.seen {
		if strings.HasPrefix(q.route, cockpitapi.RouteApprovals) || strings.HasPrefix(q.route, cockpitapi.RouteApprovalEnrolments) {
			t.Errorf("a run against a 1.8 server called %s %s", q.method, q.route)
		}
	}
	if line, rejected := skipSummary(s.skips); len(rejected) != 0 {
		t.Errorf("skip summary %q, rejected %v", line, rejected)
	}
}

func TestConformanceNormalizesApprovalRoutes(t *testing.T) {
	for in, want := range map[string]string{
		"/v1/approvals":                       "/v1/approvals",
		"/v1/approvals/0f0f":                  "/v1/approvals/{id}",
		"/v1/approvals/0f0f/approve":          "/v1/approvals/{id}/approve",
		"/v1/approvals/0f0f/status":           "/v1/approvals/{id}/status",
		"/v1/approval-enrolments":             "/v1/approval-enrolments",
		"/v1/approval-enrolments/e1":          "/v1/approval-enrolments/{id}",
		"/v1/approval-enrolments/e1/complete": "/v1/approval-enrolments/{id}/complete",
		cockpitapi.RouteApprovals + "/x/y/z":  "/v1/approvals/{id}/y/z",
	} {
		if got := normalizeRoute(in); got != want {
			t.Errorf("normalizeRoute(%q) = %q, want %q", in, got, want)
		}
	}
}

// The pending and hourly limits count each uploader apart (cockpitapi
// limits.go), so admin uploads made for an id before it got its token never
// use up that machine's own slots or hour. No conformance case can hold that:
// the suite's one machine holds a token from the start, so the admin tier
// never uploads for it. This self-test holds the fake instead, with a second
// machine whose token is issued after the admin uploads, and shows that each
// switch that counts every uploader refuses the machine's own upload.
func TestApprovalsFakeLimitsCountEachUploaderApart(t *testing.T) {
	for _, tc := range []struct {
		name, brk string
		hourly    bool
		wantOK    bool
	}{
		{"pending", "", false, true},
		{"hourly", "", true, true},
		{"pending-counts-every-uploader", "pending-counts-every-uploader", false, false},
		{"hourly-counts-every-uploader", "hourly-counts-every-uploader", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var broken []string
			if tc.brk != "" {
				broken = []string{tc.brk}
			}
			s, af, _ := approvalsFakeSuite(t, broken, allApprovalsCaps...)
			person := s.needPerson(t)
			if tc.hourly {
				// Each one is denied, so the pending limit never meets.
				for range cockpitapi.ApprovalMaxPerHour {
					u := s.newUpload(t, fkMachine2ID)
					s.uploadNew(t, u)
					wantStatus(t, s.denyRaw(t, "", u.RequestID, person), http.StatusOK, "deny")
				}
				wantStatus(t, s.postUpload(t, s.admin, s.newUpload(t, fkMachine2ID)), http.StatusTooManyRequests, "an admin upload over the hourly limit")
			} else {
				for range cockpitapi.ApprovalMaxPendingPerMachine {
					s.uploadNew(t, s.newUpload(t, fkMachine2ID))
				}
				wantStatus(t, s.postUpload(t, s.admin, s.newUpload(t, fkMachine2ID)), http.StatusConflict, "an admin upload over the pending limit")
			}
			af.mu.Lock()
			af.issued2 = true
			af.mu.Unlock()
			wantStatus(t, s.postUpload(t, s.admin, s.newUpload(t, fkMachine2ID)), http.StatusForbidden, "an admin upload once the id holds a token")
			r := s.postUpload(t, fkMachine2, s.newUpload(t, fkMachine2ID))
			if ok := r.Status == http.StatusCreated; ok != tc.wantOK {
				t.Errorf("the machine's own first upload after the admin uploads: status %d (switch %q)", r.Status, tc.brk)
			}
		})
	}
}
