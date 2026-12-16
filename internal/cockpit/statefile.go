package cockpit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
	"github.com/hive-controls/ops-kit/internal/paths"
)

const (
	stateFileVersion  = 1
	maxStateFileBytes = 64 << 10 // state files are tiny; anything larger is not ours
)

func readStateFile(dataDir, name string, v any) bool {
	if strings.TrimSpace(dataDir) == "" {
		return false
	}
	target := filepath.Join(dataDir, name)
	if err := paths.RejectSymlinks(dataDir, target); err != nil {
		return false
	}
	f, err := os.Open(target)
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxStateFileBytes+1))
	if err != nil || len(raw) > maxStateFileBytes {
		return false
	}
	return json.Unmarshal(raw, v) == nil
}

func writeStateFile(dataDir, name string, v any) error {
	if strings.TrimSpace(dataDir) == "" {
		return errors.New("cockpit: dataDir must not be empty")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dataDir, err)
	}
	target := filepath.Join(dataDir, name)
	if err := paths.RejectSymlinks(dataDir, target); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", name, err)
	}
	return atomicfile.WriteAtomic(target, append(encoded, '\n'), 0o600, atomicfile.WriteOptions{})
}
