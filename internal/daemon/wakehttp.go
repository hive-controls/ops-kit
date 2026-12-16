package daemon

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hive-controls/ops-kit/internal/paths"
)

const (
	defaultWaitTimeout = 25 * time.Second
	maxWaitTimeout     = 5 * time.Minute
	sseHeartbeatPeriod = 15 * time.Second
)

// WaitResult is the JSON payload returned by GET /v1/wait and SSE wake events.
type WaitResult struct {
	Woken    bool   `json:"woken"`
	Seat     string `json:"seat"`
	Seq      uint64 `json:"seq"`
	Room     string `json:"room,omitempty"`
	Reason   string `json:"reason,omitempty"`
	TimedOut bool   `json:"timed_out"`
}

type seatState struct {
	seq    uint64
	room   string
	reason string
	ch     chan struct{}
}

// WakeHub coordinates per-seat wakeups and serves the hardened loopback HTTP/SSE API.
type WakeHub struct {
	mu                sync.Mutex
	token             string
	machineID         string
	buildVersion      string
	buildCommit       string
	binaryPath        string
	binarySHA256      string
	dataDir           string
	configDir         string
	homeDir           string
	InventoryProvider func(context.Context) NodeInventory
	seats             map[string]*seatState
}

// NewWakeHub constructs a WakeHub authenticated by token for machineID.
func NewWakeHub(token, machineID string) *WakeHub {
	return &WakeHub{
		token:     token,
		machineID: machineID,
		seats:     make(map[string]*seatState),
	}
}

// SetBuildInfo records binary provenance metadata persisted in daemon.json on Start.
func (h *WakeHub) SetBuildInfo(version, commit, binaryPath, binarySHA256 string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.buildVersion = strings.TrimSpace(version)
	h.buildCommit = strings.TrimSpace(commit)
	h.binaryPath = strings.TrimSpace(binaryPath)
	h.binarySHA256 = strings.TrimSpace(binarySHA256)
}

// SetInventoryConfig configures explicit dataDir and configDir paths used by the
// default GET /v1/inventory collector when InventoryProvider is unset.
func (h *WakeHub) SetInventoryConfig(dataDir, configDir string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dataDir = strings.TrimSpace(dataDir)
	h.configDir = strings.TrimSpace(configDir)
}

func (h *WakeHub) setHomeDir(homeDir string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.homeDir = strings.TrimSpace(homeDir)
}

// SetInventoryProvider sets a custom read-only inventory callback for GET /v1/inventory.
func (h *WakeHub) SetInventoryProvider(fn func(context.Context) NodeInventory) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.InventoryProvider = fn
}

// NotifySeat increments seat's monotonic sequence number and wakes any waiting HTTP/SSE callers.
func (h *WakeHub) NotifySeat(seat, room, reason string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()

	st, ok := h.seats[seat]
	if !ok {
		st = &seatState{ch: make(chan struct{})}
		h.seats[seat] = st
	}
	st.seq++
	st.room = room
	st.reason = reason
	if st.ch != nil {
		close(st.ch)
	}
	st.ch = make(chan struct{})
	return st.seq
}

func (h *WakeHub) snapshotSeat(seat string) (seq uint64, room, reason string, ch chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()

	st, ok := h.seats[seat]
	if !ok {
		st = &seatState{ch: make(chan struct{})}
		h.seats[seat] = st
	}
	return st.seq, st.room, st.reason, st.ch
}

func (h *WakeHub) currentToken() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.token
}

func (h *WakeHub) setToken(tok string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.token = tok
}

// Handler returns the hardened HTTP handler for the wake API.
// boundHostPort should be the bound "127.0.0.1:<port>" in production or "" in httptest tests.
func (h *WakeHub) Handler(boundHostPort string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", h.handleHealth)
	mux.HandleFunc("/v1/wait", h.handleWait)
	mux.HandleFunc("/v1/inventory", h.handleInventory)
	return h.securityMiddleware(boundHostPort, mux)
}

func (h *WakeHub) securityMiddleware(boundHostPort string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedHost(r.Host, boundHostPort) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		if r.Header.Get("Origin") != "" || r.Header.Get("Referer") != "" || r.Header.Get("Sec-Fetch-Site") != "" {
			http.Error(w, "forbidden browser header", http.StatusForbidden)
			return
		}
		if !h.authorizeBearer(r.Header.Get("Authorization")) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isAllowedHost(reqHost, boundHostPort string) bool {
	if reqHost == "" {
		return false
	}
	if boundHostPort != "" {
		return reqHost == boundHostPort
	}
	if reqHost == "127.0.0.1" || reqHost == "[::1]" {
		return true
	}
	host, port, err := net.SplitHostPort(reqHost)
	if err != nil || port == "" {
		return false
	}
	return host == "127.0.0.1" || host == "::1"
}

func (h *WakeHub) authorizeBearer(header string) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	got := header[len(prefix):]
	expected := h.currentToken()
	if expected == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}

func (h *WakeHub) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"machine_id": h.machineID,
	})
}

func (h *WakeHub) handleInventory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	h.mu.Lock()
	provider := h.InventoryProvider
	opts := InventoryOptions{
		DataDir:       h.dataDir,
		ConfigDir:     h.configDir,
		MachineID:     h.machineID,
		OpskitVersion: h.buildVersion,
		Commit:        h.buildCommit,
		Resolver:      inventoryResolver(h.dataDir, h.configDir, h.homeDir),
	}
	h.mu.Unlock()

	var inv NodeInventory
	if provider != nil {
		inv = provider(r.Context())
	} else {
		inv = CollectNodeInventory(r.Context(), opts)
	}
	writeJSON(w, http.StatusOK, inv)
}

func inventoryResolver(dataDir, configDir, homeDir string) paths.Resolver {
	res := paths.Default()
	res.GOOS = runtime.GOOS
	if strings.TrimSpace(homeDir) != "" {
		hd := strings.TrimSpace(homeDir)
		res.HomeDir = func() (string, error) { return hd, nil }
	}
	return bindInventoryResolver(res, dataDir, configDir)
}

func (h *WakeHub) handleWait(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	seat := strings.TrimSpace(q.Get("seat"))
	if seat == "" {
		http.Error(w, "missing seat parameter", http.StatusBadRequest)
		return
	}

	var sinceSeq uint64
	if rawSince := q.Get("since"); rawSince != "" {
		parsed, err := strconv.ParseUint(rawSince, 10, 64)
		if err != nil {
			http.Error(w, "invalid since parameter", http.StatusBadRequest)
			return
		}
		sinceSeq = parsed
	}

	timeout := defaultWaitTimeout
	if rawTimeout := q.Get("timeout"); rawTimeout != "" {
		secs, err := strconv.ParseFloat(rawTimeout, 64)
		if err != nil || secs < 0 {
			http.Error(w, "invalid timeout parameter", http.StatusBadRequest)
			return
		}
		timeout = time.Duration(secs * float64(time.Second))
		if timeout > maxWaitTimeout {
			timeout = maxWaitTimeout
		}
	}

	isSSE := strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
	if isSSE {
		h.serveSSEWait(w, r, seat, sinceSeq, timeout)
		return
	}
	h.serveJSONWait(w, r, seat, sinceSeq, timeout)
}

func (h *WakeHub) serveJSONWait(w http.ResponseWriter, r *http.Request, seat string, sinceSeq uint64, timeout time.Duration) {
	seq, room, reason, ch := h.snapshotSeat(seat)
	if seq > sinceSeq {
		writeJSON(w, http.StatusOK, WaitResult{
			Woken:  true,
			Seat:   seat,
			Seq:    seq,
			Room:   room,
			Reason: reason,
		})
		return
	}
	if timeout == 0 {
		writeJSON(w, http.StatusOK, WaitResult{
			Woken:    false,
			Seat:     seat,
			Seq:      seq,
			TimedOut: true,
		})
		return
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case <-ch:
			seq, room, reason, ch = h.snapshotSeat(seat)
			if seq > sinceSeq {
				writeJSON(w, http.StatusOK, WaitResult{
					Woken:  true,
					Seat:   seat,
					Seq:    seq,
					Room:   room,
					Reason: reason,
				})
				return
			}
		case <-timer.C:
			seq, _, _, _ = h.snapshotSeat(seat)
			writeJSON(w, http.StatusOK, WaitResult{
				Woken:    false,
				Seat:     seat,
				Seq:      seq,
				TimedOut: true,
			})
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (h *WakeHub) serveSSEWait(w http.ResponseWriter, r *http.Request, seat string, sinceSeq uint64, timeout time.Duration) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)

	emitWake := func(res WaitResult) {
		payload, _ := json.Marshal(res)
		_, _ = fmt.Fprintf(w, "id: %d\nevent: wake\ndata: %s\n\n", res.Seq, payload)
		if flusher != nil {
			flusher.Flush()
		}
	}

	seq, room, reason, ch := h.snapshotSeat(seat)
	if seq > sinceSeq {
		emitWake(WaitResult{
			Woken:  true,
			Seat:   seat,
			Seq:    seq,
			Room:   room,
			Reason: reason,
		})
		return
	}
	if flusher != nil {
		flusher.Flush()
	}
	if timeout == 0 {
		_, _ = fmt.Fprint(w, ": timeout\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		return
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	hb := time.NewTicker(sseHeartbeatPeriod)
	defer hb.Stop()

	for {
		select {
		case <-ch:
			seq, room, reason, ch = h.snapshotSeat(seat)
			if seq > sinceSeq {
				emitWake(WaitResult{
					Woken:  true,
					Seat:   seat,
					Seq:    seq,
					Room:   room,
					Reason: reason,
				})
				return
			}
		case <-hb.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		case <-timer.C:
			_, _ = fmt.Fprint(w, ": timeout\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			return
		case <-r.Context().Done():
			return
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// Start binds 127.0.0.1:0, persists daemon.token + daemon.json under dataDir,
// serves the hardened WakeHub until ctx cancels, then shuts down and removes daemon state.
func (h *WakeHub) Start(ctx context.Context, dataDir string) error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen loopback: %w", err)
	}
	boundHostPort := ln.Addr().String()
	tcpAddr, _ := ln.Addr().(*net.TCPAddr)
	port := 0
	if tcpAddr != nil {
		port = tcpAddr.Port
	}

	h.mu.Lock()
	h.dataDir = strings.TrimSpace(dataDir)
	buildVersion := h.buildVersion
	buildCommit := h.buildCommit
	binaryPath := h.binaryPath
	binarySHA256 := h.binarySHA256
	h.mu.Unlock()

	state := DaemonState{
		PID:          os.Getpid(),
		Port:         port,
		StartedAt:    time.Now().UTC().Format(time.RFC3339),
		MachineID:    h.machineID,
		BaseURL:      "http://" + boundHostPort,
		Version:      buildVersion,
		Commit:       buildCommit,
		BinaryPath:   binaryPath,
		BinarySHA256: binarySHA256,
	}
	token, err := WriteTokenAndState(dataDir, state)
	if err != nil {
		_ = ln.Close()
		return err
	}
	h.setToken(token)

	srv := &http.Server{
		Handler:           h.Handler(boundHostPort),
		ReadHeaderTimeout: 5 * time.Second,
	}

	serveErrCh := make(chan error, 1)
	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- err
			return
		}
		serveErrCh <- nil
	}()

	var serveErr error
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
		_ = srv.Close()
		serveErr = <-serveErrCh
	case serveErr = <-serveErrCh:
		_ = srv.Close()
	}

	remErr := RemoveDaemonState(dataDir)
	return errors.Join(serveErr, remErr)
}

// WaitForLocalSeat reads daemon.json + daemon.token under dataDir and calls GET /v1/wait.
// A non-nil roundTripper may be provided for sandboxed tests without TCP sockets.
func WaitForLocalSeat(
	ctx context.Context,
	dataDir string,
	seat string,
	sinceSeq uint64,
	timeout time.Duration,
	roundTripper http.RoundTripper,
) (WaitResult, error) {
	state, err := ReadDaemonState(dataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return WaitResult{}, ErrDaemonNotRunning
		}
		return WaitResult{}, err
	}
	if state.PID > 0 && !isPIDAlive(state.PID) {
		return WaitResult{}, ErrDaemonNotRunning
	}
	token, err := ReadDaemonToken(dataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return WaitResult{}, ErrDaemonNotRunning
		}
		return WaitResult{}, err
	}
	if strings.TrimSpace(state.BaseURL) == "" {
		return WaitResult{}, ErrDaemonNotRunning
	}

	u, err := url.Parse(strings.TrimRight(state.BaseURL, "/") + "/v1/wait")
	if err != nil {
		return WaitResult{}, fmt.Errorf("parse daemon base URL: %w", err)
	}
	q := u.Query()
	q.Set("seat", seat)
	q.Set("since", strconv.FormatUint(sinceSeq, 10))
	if timeout >= 0 {
		q.Set("timeout", strconv.FormatFloat(timeout.Seconds(), 'f', -1, 64))
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return WaitResult{}, fmt.Errorf("build wait request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{Transport: roundTripper}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, syscall.ECONNREFUSED) {
			return WaitResult{}, fmt.Errorf("%w: %v", ErrDaemonNotRunning, err)
		}
		return WaitResult{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return WaitResult{}, fmt.Errorf("daemon /v1/wait returned HTTP %d", resp.StatusCode)
	}
	var res WaitResult
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return WaitResult{}, fmt.Errorf("decode wait response: %w", err)
	}
	return res, nil
}
