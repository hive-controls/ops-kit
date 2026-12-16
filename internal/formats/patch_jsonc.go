package formats

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/tailscale/hujson"
)

// jsonPatchValueOp intentionally has NO omitempty on Value so empty maps, empty slices,
// false, 0, "", and nil always serialize `"value"` as required by RFC 6902 / hujson.
type jsonPatchValueOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

type jsonPatchRemoveOp struct {
	Op   string `json:"op"`
	Path string `json:"path"`
}

func escapeJSONPointerSegment(seg string) string {
	seg = strings.ReplaceAll(seg, "~", "~0")
	return strings.ReplaceAll(seg, "/", "~1")
}

func jsonPointer(segments ...string) string {
	if len(segments) == 0 {
		return ""
	}
	var b strings.Builder
	for _, s := range segments {
		b.WriteByte('/')
		b.WriteString(escapeJSONPointerSegment(s))
	}
	return b.String()
}

// PatchJSONC surgically patches owned keys at path in a JSONC document while preserving
// comments, trailing commas, and surrounding user configuration via tailscale/hujson.
func PatchJSONC(src []byte, path []string, owned map[string]any, removeKeys []string) ([]byte, error) {
	trimmed := bytes.TrimSpace(src)
	if len(trimmed) == 0 {
		trimmed = []byte("{}\n")
	}

	val, err := hujson.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse JSONC: %w", err)
	}
	if _, ok := val.Value.(*hujson.Object); !ok {
		return nil, fmt.Errorf("JSONC root must be an object, got %T", val.Value)
	}

	var ops []any
	// Ensure intermediate objects along path exist when writing owned keys;
	// for removal-only calls (len(owned) == 0), return cleanly without vivifying missing containers.
	for i := range path {
		prefix := path[:i+1]
		ptr := jsonPointer(prefix...)
		found := val.Find(ptr)
		if found == nil {
			if len(owned) == 0 {
				return ensureTrailingNewline(val.Pack()), nil
			}
			ops = append(ops, jsonPatchValueOp{
				Op:    "add",
				Path:  ptr,
				Value: map[string]any{},
			})
		} else if _, ok := found.Value.(*hujson.Object); !ok {
			return nil, fmt.Errorf("JSONC path %s is %T, expected object", ptr, found.Value)
		}
	}

	// Remove keys first (sorted for determinism) only when present.
	rmSorted := append([]string(nil), removeKeys...)
	sort.Strings(rmSorted)
	for _, k := range rmSorted {
		if _, replacing := owned[k]; replacing {
			continue
		}
		ptr := jsonPointer(append(append([]string(nil), path...), k)...)
		if val.Find(ptr) != nil {
			ops = append(ops, jsonPatchRemoveOp{Op: "remove", Path: ptr})
		}
	}

	// Set owned keys deterministically.
	ownKeys := make([]string, 0, len(owned))
	for k := range owned {
		ownKeys = append(ownKeys, k)
	}
	sort.Strings(ownKeys)
	for _, k := range ownKeys {
		ptr := jsonPointer(append(append([]string(nil), path...), k)...)
		op := "add"
		if val.Find(ptr) != nil {
			op = "replace"
		}
		ops = append(ops, jsonPatchValueOp{
			Op:    op,
			Path:  ptr,
			Value: owned[k],
		})
	}

	if len(ops) == 0 {
		return ensureTrailingNewline(val.Pack()), nil
	}

	var patchBuf bytes.Buffer
	enc := json.NewEncoder(&patchBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ops); err != nil {
		return nil, fmt.Errorf("encode JSONC patch ops: %w", err)
	}
	if err := val.Patch(patchBuf.Bytes()); err != nil {
		return nil, fmt.Errorf("apply JSONC patch: %w", err)
	}
	val.Format()
	return ensureTrailingNewline(val.Pack()), nil
}

func ensureTrailingNewline(b []byte) []byte {
	if len(b) == 0 || b[len(b)-1] != '\n' {
		return append(b, '\n')
	}
	return b
}
