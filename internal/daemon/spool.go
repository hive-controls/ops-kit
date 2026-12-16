package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

// SpooledDone represents a completed (or interrupted) turn result awaiting relay upload.
type SpooledDone struct {
	TurnID    string `json:"turn_id"`
	MachineID string `json:"machine_id"`
	Room      string `json:"room,omitempty"`
	Handle    string `json:"handle,omitempty"`
	OK        bool   `json:"ok"`
	Reason    string `json:"reason,omitempty"`
	T3Status  string `json:"t3_status,omitempty"`
	ThreadID  string `json:"thread_id,omitempty"`
	Said      string `json:"said,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	Attempts  int    `json:"attempts"`
	LastHTTP  int    `json:"last_http,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

// UnmarshalJSON accepts both numeric (e.g. 1022) and legacy string-encoded (e.g. "1022") turn_id fields.
func (s *SpooledDone) UnmarshalJSON(data []byte) error {
	type spooledDoneAlias SpooledDone
	var wire struct {
		TurnID json.RawMessage `json:"turn_id"`
		*spooledDoneAlias
	}
	wire.spooledDoneAlias = (*spooledDoneAlias)(s)
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	turnID, err := decodeSpooledTurnID(wire.TurnID)
	if err != nil {
		return err
	}
	s.TurnID = turnID
	return nil
}

func decodeSpooledTurnID(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	if trimmed[0] == '"' {
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return "", err
		}
		return strings.TrimSpace(str), nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var num json.Number
	if err := dec.Decode(&num); err != nil {
		return "", fmt.Errorf("spool: invalid turn_id %s: %w", string(trimmed), err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", fmt.Errorf("spool: invalid turn_id %s", string(trimmed))
	}
	n, err := num.Int64()
	if err != nil {
		return "", fmt.Errorf("spool: non-integer turn_id %s: %w", num.String(), err)
	}
	return strconv.FormatInt(n, 10), nil
}

// Spool manages crash-safe running, pending, and deadletter directories for relay turn results.
type Spool struct {
	mu            sync.Mutex
	baseDir       string
	runningDir    string
	pendingDir    string
	deadletterDir string
}

// NewSpool initializes the spool directory layout under baseDir with 0700 permissions.
func NewSpool(baseDir string) (*Spool, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, errors.New("spool: baseDir must not be empty")
	}
	s := &Spool{
		baseDir:       baseDir,
		runningDir:    filepath.Join(baseDir, "running"),
		pendingDir:    filepath.Join(baseDir, "pending"),
		deadletterDir: filepath.Join(baseDir, "deadletter"),
	}
	for _, d := range []string{s.baseDir, s.runningDir, s.pendingDir, s.deadletterDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, fmt.Errorf("mkdir %s: %w", d, err)
		}
	}
	return s, nil
}

func sanitizeTurnID(turnID string) (string, error) {
	if turnID == "" {
		return "", errors.New("spool: empty turn_id")
	}
	if strings.TrimSpace(turnID) != turnID {
		return "", fmt.Errorf("spool: invalid turn_id %q", turnID)
	}
	if turnID == "." || turnID == ".." || strings.Contains(turnID, "..") {
		return "", fmt.Errorf("spool: path traversal in turn_id %q", turnID)
	}
	if strings.ContainsAny(turnID, "/\\\x00:*?\"<>|") {
		return "", fmt.Errorf("spool: invalid character in turn_id %q", turnID)
	}
	if filepath.Base(turnID) != turnID {
		return "", fmt.Errorf("spool: invalid turn_id %q", turnID)
	}
	return turnID, nil
}

func (s *Spool) runningPath(safeID string) string {
	return filepath.Join(s.runningDir, safeID+".json")
}

func (s *Spool) pendingPath(safeID string) string {
	return filepath.Join(s.pendingDir, safeID+".json")
}

func (s *Spool) deadletterPath(safeID string) string {
	return filepath.Join(s.deadletterDir, safeID+".json")
}

// SaveRunning atomically records an in-flight turn envelope in running/<safeTurnID>.json (0600).
func (s *Spool) SaveRunning(turnID string, envelope any) error {
	safeID, err := sanitizeTurnID(turnID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal running turn %s: %w", safeID, err)
	}
	data = append(data, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	return atomicfile.WriteAtomic(s.runningPath(safeID), data, 0o600, atomicfile.WriteOptions{})
}

// CommitPending atomically writes pending/<safeID>.json (0600, fsync, rename) first,
// then removes running/<safeID>.json. Fails if MachineID is empty or TurnID is unsafe.
func (s *Spool) CommitPending(done SpooledDone) error {
	if strings.TrimSpace(done.MachineID) == "" {
		return errors.New("spool: machine_id is required")
	}
	safeID, err := sanitizeTurnID(done.TurnID)
	if err != nil {
		return err
	}
	if done.CreatedAt == "" {
		done.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	data, err := json.MarshalIndent(done, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal pending turn %s: %w", safeID, err)
	}
	data = append(data, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := atomicfile.WriteAtomic(s.pendingPath(safeID), data, 0o600, atomicfile.WriteOptions{}); err != nil {
		return err
	}
	if err := os.Remove(s.runningPath(safeID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove running %s: %w", safeID, err)
	}
	return nil
}

// RecoverInterrupted converts orphaned running/*.json entries into pending failure records
// so interrupted turns are reported rather than left in limbo.
func (s *Spool) RecoverInterrupted(defaultMachineID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(s.runningDir)
	if err != nil {
		return 0, fmt.Errorf("read running dir: %w", err)
	}

	recovered := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		rawID := strings.TrimSuffix(name, ".json")
		safeID, err := sanitizeTurnID(rawID)
		if err != nil {
			continue
		}

		runPath := s.runningPath(safeID)
		pendPath := s.pendingPath(safeID)

		// If CommitPending already wrote pending/<id>.json before crashing prior to unlinking
		// running/<id>.json, preserve the committed pending record and clean up running.
		if _, err := os.Stat(pendPath); err == nil {
			if remErr := os.Remove(runPath); remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
				return recovered, fmt.Errorf("remove orphaned running %s: %w", safeID, remErr)
			}
			continue
		}

		done := extractInterruptedRecord(runPath, safeID, defaultMachineID)
		if strings.TrimSpace(done.MachineID) == "" {
			return recovered, fmt.Errorf("spool: cannot recover %s without machine_id", safeID)
		}
		if done.CreatedAt == "" {
			done.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
		}
		data, err := json.MarshalIndent(done, "", "  ")
		if err != nil {
			return recovered, fmt.Errorf("marshal recovered turn %s: %w", safeID, err)
		}
		data = append(data, '\n')

		if err := atomicfile.WriteAtomic(pendPath, data, 0o600, atomicfile.WriteOptions{}); err != nil {
			return recovered, err
		}
		if err := os.Remove(runPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return recovered, fmt.Errorf("remove running %s: %w", safeID, err)
		}
		recovered++
	}
	return recovered, nil
}

func extractInterruptedRecord(runPath, safeID, defaultMachineID string) SpooledDone {
	done := SpooledDone{
		TurnID:    safeID,
		MachineID: defaultMachineID,
		OK:        false,
		Reason:    "relay restarted during turn",
	}
	raw, err := os.ReadFile(runPath)
	if err != nil {
		return done
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var fields map[string]any
	if err := dec.Decode(&fields); err != nil {
		return done
	}
	if v := firstNonEmptyTurnID(fields, "turn_id", "TurnID"); v != "" {
		if valid, err := sanitizeTurnID(v); err == nil {
			done.TurnID = valid
		}
	}
	if v := firstNonEmptyString(fields, "machine_id", "MachineID"); v != "" {
		done.MachineID = v
	}
	if v := firstNonEmptyString(fields, "room", "Room"); v != "" {
		done.Room = v
	}
	if v := firstNonEmptyString(fields, "handle", "Handle"); v != "" {
		done.Handle = v
	}
	if v := firstNonEmptyString(fields, "thread_id", "ThreadID"); v != "" {
		done.ThreadID = v
	}
	if v := firstNonEmptyString(fields, "created_at", "CreatedAt"); v != "" {
		done.CreatedAt = v
	}
	return done
}

func firstNonEmptyTurnID(m map[string]any, keys ...string) string {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case string:
			if s := strings.TrimSpace(v); s != "" {
				return s
			}
		case json.Number:
			if n, err := v.Int64(); err == nil {
				return strconv.FormatInt(n, 10)
			}
			if s := strings.TrimSpace(v.String()); s != "" {
				return s
			}
		}
	}
	return ""
}

func firstNonEmptyString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if raw, ok := m[k]; ok {
			if s, ok := raw.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	return ""
}

// ListPending returns all healthy spooled turns currently awaiting upload.
// Any malformed/unparseable JSON file in pending/ is quarantined into deadletter/ with
// a .corrupt suffix so a single poison-pill file cannot block remaining turns.
func (s *Spool) ListPending() ([]SpooledDone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return readSpooledDir(s.pendingDir, s.deadletterDir)
}

// MarkUploaded deletes a pending turn once uploaded successfully.
func (s *Spool) MarkUploaded(turnID string) error {
	safeID, err := sanitizeTurnID(turnID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Remove(s.pendingPath(safeID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove pending %s: %w", safeID, err)
	}
	return nil
}

// MoveDeadLetter atomically writes done to deadletter/<safeID>.json and removes it from pending.
func (s *Spool) MoveDeadLetter(done SpooledDone) error {
	if strings.TrimSpace(done.MachineID) == "" {
		return errors.New("spool: machine_id is required")
	}
	safeID, err := sanitizeTurnID(done.TurnID)
	if err != nil {
		return err
	}
	if done.CreatedAt == "" {
		done.CreatedAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	data, err := json.MarshalIndent(done, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal deadletter %s: %w", safeID, err)
	}
	data = append(data, '\n')

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := atomicfile.WriteAtomic(s.deadletterPath(safeID), data, 0o600, atomicfile.WriteOptions{}); err != nil {
		return err
	}
	if err := os.Remove(s.pendingPath(safeID)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove pending %s: %w", safeID, err)
	}
	return nil
}

// ListDeadLetters returns all turns moved to the deadletter directory.
func (s *Spool) ListDeadLetters() ([]SpooledDone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return readSpooledDir(s.deadletterDir, "")
}

func readSpooledDir(dir, quarantineDir string) ([]SpooledDone, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", dir, err)
	}
	out := make([]SpooledDone, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".json") {
			continue
		}
		fullPath := filepath.Join(dir, name)
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", fullPath, err)
		}
		var rec SpooledDone
		if err := json.Unmarshal(raw, &rec); err != nil {
			if quarantineDir != "" {
				if qErr := quarantineCorruptFile(fullPath, quarantineDir, name); qErr == nil {
					continue
				}
			}
			return nil, fmt.Errorf("decode %s: %w", fullPath, err)
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].TurnID < out[j].TurnID
	})
	return out, nil
}

func quarantineCorruptFile(srcPath, deadletterDir, name string) error {
	dst := filepath.Join(deadletterDir, name+".corrupt")
	if _, err := os.Lstat(dst); err == nil {
		dst = filepath.Join(deadletterDir, fmt.Sprintf("%s.%d.corrupt", name, time.Now().UTC().UnixNano()))
	}
	if err := os.Rename(srcPath, dst); err != nil {
		return err
	}
	return nil
}
