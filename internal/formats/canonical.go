package formats

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

// CanonicalJSON marshals value deterministically with sorted map keys and no HTML escaping.
func CanonicalJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return nil, fmt.Errorf("canonical JSON encode: %w", err)
	}
	return buf.Bytes(), nil
}

// CanonicalHash returns the LF-normalized SHA-256 hex digest of CanonicalJSON(value).
func CanonicalHash(value any) (string, error) {
	raw, err := CanonicalJSON(value)
	if err != nil {
		return "", err
	}
	return atomicfile.SHA256Hex(raw), nil
}
