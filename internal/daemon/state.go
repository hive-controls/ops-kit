package daemon

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

var (
	// ErrDaemonAlreadyRunning indicates the single-instance daemon lock is held by another process.
	ErrDaemonAlreadyRunning = errors.New("daemon already running")
	// ErrDaemonNotRunning indicates daemon.json/daemon.token is missing or refers to a dead daemon.
	ErrDaemonNotRunning = errors.New("daemon not running")
)

// DaemonState describes the runtime metadata persisted in <data-dir>/daemon.json.
type DaemonState struct {
	PID          int    `json:"pid"`
	Port         int    `json:"port"`
	StartedAt    string `json:"started_at"`
	MachineID    string `json:"machine_id"`
	BaseURL      string `json:"base_url"`
	Version      string `json:"version,omitempty"`
	Commit       string `json:"commit,omitempty"`
	BinaryPath   string `json:"binary_path,omitempty"`
	BinarySHA256 string `json:"binary_sha256,omitempty"`
}

// ComputeFileSHA256 returns the lowercase hex SHA-256 digest of path via streaming I/O.
func ComputeFileSHA256(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("path must not be empty")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// DaemonPaths holds the canonical file and directory paths under a daemon data directory.
type DaemonPaths struct {
	Lock            string
	Token           string
	State           string
	Log             string
	SpoolDir        string
	BriefingsLedger string
	SelfHealState   string
	SelfHealLock    string
	SelfHealLog     string
}

// StatePaths computes all canonical daemon runtime paths under dataDir.
func StatePaths(dataDir string) DaemonPaths {
	return DaemonPaths{
		Lock:            filepath.Join(dataDir, "daemon.lock"),
		Token:           filepath.Join(dataDir, "daemon.token"),
		State:           filepath.Join(dataDir, "daemon.json"),
		Log:             filepath.Join(dataDir, "daemon.log"),
		SpoolDir:        filepath.Join(dataDir, "daemon-spool"),
		BriefingsLedger: filepath.Join(dataDir, "briefings-ledger.json"),
		SelfHealState:   filepath.Join(dataDir, "daemon-selfheal.json"),
		SelfHealLock:    filepath.Join(dataDir, "daemon-selfheal.lock"),
		SelfHealLog:     filepath.Join(dataDir, "daemon-selfheal.log"),
	}
}

// WriteTokenAndState generates a 32-byte base64url bearer token, writes daemon.token (0600,
// atomic temp+fsync+rename without backups), and then atomically writes daemon.json (0600,
// without backups).
func WriteTokenAndState(dataDir string, state DaemonState) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", errors.New("daemon dataDir must not be empty")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir %s: %w", dataDir, err)
	}

	rawTok := make([]byte, 32)
	if _, err := rand.Read(rawTok); err != nil {
		return "", fmt.Errorf("generate daemon token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(rawTok)

	paths := StatePaths(dataDir)
	if err := atomicfile.WriteAtomic(paths.Token, []byte(token+"\n"), 0o600, atomicfile.WriteOptions{}); err != nil {
		return "", fmt.Errorf("write daemon token: %w", err)
	}

	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal daemon state: %w", err)
	}
	encoded = append(encoded, '\n')
	if err := atomicfile.WriteAtomic(paths.State, encoded, 0o600, atomicfile.WriteOptions{}); err != nil {
		return "", fmt.Errorf("write daemon state: %w", err)
	}
	return token, nil
}

// ReadDaemonState reads and decodes <dataDir>/daemon.json.
func ReadDaemonState(dataDir string) (DaemonState, error) {
	paths := StatePaths(dataDir)
	raw, err := os.ReadFile(paths.State)
	if err != nil {
		return DaemonState{}, err
	}
	var st DaemonState
	if err := json.Unmarshal(raw, &st); err != nil {
		return DaemonState{}, fmt.Errorf("decode daemon state %s: %w", paths.State, err)
	}
	return st, nil
}

// ReadDaemonToken reads and trims <dataDir>/daemon.token.
func ReadDaemonToken(dataDir string) (string, error) {
	paths := StatePaths(dataDir)
	raw, err := os.ReadFile(paths.Token)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errors.New("empty daemon token")
	}
	return tok, nil
}

// RemoveDaemonState removes daemon.json and daemon.token if present.
func RemoveDaemonState(dataDir string) error {
	paths := StatePaths(dataDir)
	var errs []error
	for _, p := range []string{paths.State, paths.Token} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// DetectLegacyRelayLock checks for an active v6 shell-based rooms-relay lock under
// <homeDir>/.claude/claude-ops/state/rooms-relay/relay.lock and probes its recorded PID.
func DetectLegacyRelayLock(homeDir string) (active bool, pid int, lockDir string) {
	lockDir = filepath.Join(homeDir, ".claude", "claude-ops", "state", "rooms-relay", "relay.lock")
	info, err := os.Stat(lockDir)
	if err != nil || !info.IsDir() {
		return false, 0, lockDir
	}

	raw, err := os.ReadFile(filepath.Join(lockDir, "pid"))
	if err != nil {
		return false, 0, lockDir
	}
	parsed, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || parsed <= 0 {
		return false, 0, lockDir
	}
	return isPIDAlive(parsed), parsed, lockDir
}
