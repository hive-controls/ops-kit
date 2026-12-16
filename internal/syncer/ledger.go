package syncer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/formats"
	"github.com/hive-controls/ops-kit/internal/harness"
	"github.com/hive-controls/ops-kit/internal/paths"
)

// FileLedgerStore persists repo-scope and machine-scope kit.lock JSON files atomically
// with schema validation on both load and save.
type FileLedgerStore struct{}

// NewFileLedgerStore returns a new FileLedgerStore.
func NewFileLedgerStore() *FileLedgerStore {
	return &FileLedgerStore{}
}

// Load reads and schema-validates kit.lock from path and verifies that lock.Scope
// matches the expected scope. A missing file returns an empty initialized KitLock.
func (FileLedgerStore) Load(path string, scope harness.Scope) (formats.KitLock, error) {
	if scope != harness.ScopeRepo && scope != harness.ScopeMachine {
		return formats.KitLock{}, fmt.Errorf("invalid kit.lock scope %q", scope)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return formats.KitLock{
				Version: 1,
				Scope:   string(scope),
				Entries: map[string]formats.KitLockEntry{},
			}, nil
		}
		return formats.KitLock{}, fmt.Errorf("read kit.lock %s: %w", path, err)
	}
	lock, err := formats.LoadKitLockJSON(raw)
	if err != nil {
		return formats.KitLock{}, fmt.Errorf("load kit.lock %s: %w", path, err)
	}
	if lock.Scope != string(scope) {
		return formats.KitLock{}, fmt.Errorf("kit.lock scope mismatch at %s: got %q, want %q", path, lock.Scope, scope)
	}
	if lock.Entries == nil {
		lock.Entries = map[string]formats.KitLockEntry{}
	}
	normalizeLedgerKeys(&lock)
	return lock, nil
}

func normalizeLedgerKeys(lock *formats.KitLock) {
	if lock == nil || len(lock.Entries) == 0 {
		return
	}
	normalized := make(map[string]formats.KitLockEntry, len(lock.Entries))
	for k, v := range lock.Entries {
		nk := paths.NormalizeLockKey(k)
		if nk == "" {
			continue
		}
		if _, exists := normalized[nk]; !exists || k == nk {
			normalized[nk] = v
		}
	}
	lock.Entries = normalized
}

// Save schema-validates lock and writes it atomically as 2-space indented JSON
// (SetEscapeHTML(false)), using mode 0600 for machine ledgers and 0644 for repo ledgers.
func (FileLedgerStore) Save(path string, lock formats.KitLock) error {
	if lock.Version == 0 {
		lock.Version = 1
	}
	if lock.Entries == nil {
		lock.Entries = map[string]formats.KitLockEntry{}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(lock); err != nil {
		return fmt.Errorf("encode kit.lock %s: %w", path, err)
	}
	if err := formats.ValidateKitLockJSON(buf.Bytes()); err != nil {
		return fmt.Errorf("validate kit.lock %s before save: %w", path, err)
	}

	perm := os.FileMode(0o644)
	if lock.Scope == string(harness.ScopeMachine) {
		perm = 0o600
	}
	if err := atomicfile.WriteAtomic(path, buf.Bytes(), perm, atomicfile.WriteOptions{}); err != nil {
		return fmt.Errorf("write kit.lock %s: %w", path, err)
	}
	return nil
}

var _ LedgerStore = (*FileLedgerStore)(nil)
