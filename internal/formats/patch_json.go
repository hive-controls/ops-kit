package formats

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// DecodeJSONObject decodes a single JSON object into map[string]any preserving numbers
// as json.Number, rejecting trailing JSON tokens, and returning a non-nil empty map
// when the input is empty or decodes as JSON null.
func DecodeJSONObject(raw []byte) (map[string]any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("parse JSON: unexpected trailing data")
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

// PatchJSON merges owned keys into the object at path inside src JSON and deletes removeKeys,
// preserving all foreign top-level and sibling keys (and >53-bit integer precision) untouched.
func PatchJSON(src []byte, path []string, owned map[string]any, removeKeys []string) ([]byte, error) {
	root, err := DecodeJSONObject(src)
	if err != nil {
		return nil, err
	}

	target := root
	for _, seg := range path {
		nextRaw, exists := target[seg]
		if !exists || nextRaw == nil {
			if len(owned) == 0 {
				// Non-vivifying removal: missing parent segment leaves src untouched.
				if len(bytes.TrimSpace(src)) > 0 {
					return append([]byte(nil), src...), nil
				}
				return []byte("{}\n"), nil
			}
			child := map[string]any{}
			target[seg] = child
			target = child
			continue
		}
		child, ok := nextRaw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("JSON path segment %q is %T, expected object", seg, nextRaw)
		}
		target = child
	}

	for _, k := range removeKeys {
		delete(target, k)
	}
	for k, v := range owned {
		target[k] = v
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return nil, fmt.Errorf("encode patched JSON: %w", err)
	}
	return buf.Bytes(), nil
}

// PatchHookEventsJSON updates hook event arrays under rootPath (e.g. ["hooks"]) inside src JSON.
// Within each managed event array, existing elements matching isOwned are replaced by ownedEvents[event]
// while preserving foreign hook entries, foreign events, and unrelated top-level keys.
func PatchHookEventsJSON(src []byte, rootPath []string, ownedEvents map[string][]any, removeEvents []string, isOwned func(entry any) bool) ([]byte, error) {
	root, err := DecodeJSONObject(src)
	if err != nil {
		return nil, err
	}

	target := root
	var parents []map[string]any
	for _, seg := range rootPath {
		nextRaw, exists := target[seg]
		if !exists || nextRaw == nil {
			if len(ownedEvents) == 0 {
				// Nothing owned to write and container doesn't exist: preserve src cleanly.
				var buf bytes.Buffer
				enc := json.NewEncoder(&buf)
				enc.SetEscapeHTML(false)
				enc.SetIndent("", "  ")
				if err := enc.Encode(root); err != nil {
					return nil, fmt.Errorf("encode patched JSON: %w", err)
				}
				return buf.Bytes(), nil
			}
			child := map[string]any{}
			target[seg] = child
			parents = append(parents, target)
			target = child
			continue
		}
		child, ok := nextRaw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("JSON path segment %q is %T, expected object", seg, nextRaw)
		}
		parents = append(parents, target)
		target = child
	}

	seenEvents := map[string]bool{}
	for _, ev := range removeEvents {
		seenEvents[ev] = true
	}
	for ev := range ownedEvents {
		seenEvents[ev] = true
	}

	for ev := range seenEvents {
		var kept []any
		if rawArr, ok := target[ev]; ok && rawArr != nil {
			arr, ok := rawArr.([]any)
			if !ok {
				return nil, fmt.Errorf("hook event %q is %T, expected array", ev, rawArr)
			}
			for _, elem := range arr {
				if next, keep := stripOwnedFromHookEntry(elem, isOwned); keep {
					kept = append(kept, next)
				}
			}
		}
		if additions := ownedEvents[ev]; len(additions) > 0 {
			kept = append(kept, additions...)
		}
		if len(kept) == 0 {
			delete(target, ev)
		} else {
			target[ev] = kept
		}
	}

	// Prune empty rootPath containers if all hook events are gone.
	for i := len(rootPath) - 1; i >= 0; i-- {
		seg := rootPath[i]
		parent := parents[i]
		if child, ok := parent[seg].(map[string]any); ok && len(child) == 0 {
			delete(parent, seg)
		} else {
			break
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return nil, fmt.Errorf("encode patched JSON: %w", err)
	}
	return buf.Bytes(), nil
}

// FilterHookEventsJSON transforms or removes elements in hook event arrays under rootPath
// in a single parse/encode pass, allowing callers to surgically filter nested hook arrays
// inside a matcher block without clobbering healthy siblings. If isEmptyContainer is non-nil,
// containers for which it returns true are pruned cleanly.
func FilterHookEventsJSON(
	src []byte,
	rootPath []string,
	events []string,
	filterEntry func(event string, entry any) (any, bool),
	isEmptyContainer func(map[string]any) bool,
) ([]byte, error) {
	if len(bytes.TrimSpace(src)) == 0 {
		return []byte("{}\n"), nil
	}
	root, err := DecodeJSONObject(src)
	if err != nil {
		return nil, err
	}
	if len(root) == 0 && strings.TrimSpace(string(src)) == "null" {
		return []byte("{}\n"), nil
	}

	target := root
	var parents []map[string]any
	for _, seg := range rootPath {
		nextRaw, exists := target[seg]
		if !exists || nextRaw == nil {
			return append([]byte(nil), src...), nil
		}
		child, ok := nextRaw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("JSON path segment %q is %T, expected object", seg, nextRaw)
		}
		parents = append(parents, target)
		target = child
	}

	for _, ev := range events {
		rawArr, ok := target[ev]
		if !ok || rawArr == nil {
			continue
		}
		arr, ok := rawArr.([]any)
		if !ok {
			return nil, fmt.Errorf("hook event %q is %T, expected array", ev, rawArr)
		}
		var kept []any
		for _, elem := range arr {
			if filterEntry == nil {
				kept = append(kept, elem)
				continue
			}
			if next, keep := filterEntry(ev, elem); keep {
				kept = append(kept, next)
			}
		}
		if len(kept) == 0 {
			delete(target, ev)
		} else {
			target[ev] = kept
		}
	}

	for i := len(rootPath) - 1; i >= 0; i-- {
		seg := rootPath[i]
		parent := parents[i]
		child, ok := parent[seg].(map[string]any)
		if !ok {
			break
		}
		if len(child) == 0 || (isEmptyContainer != nil && isEmptyContainer(child)) {
			delete(parent, seg)
		} else {
			break
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return nil, fmt.Errorf("encode patched JSON: %w", err)
	}
	return buf.Bytes(), nil
}

// PatchAntigravityHooksJSON filters hook entries inside an Antigravity named hook group
// (`<groupName>: {"enabled": true, "<Event>": [...]}`), deleting the group cleanly if
// stripping its last event leaves only `"enabled"`.
func PatchAntigravityHooksJSON(
	src []byte,
	groupName string,
	events []string,
	filterEntry func(event string, entry any) (any, bool),
) ([]byte, error) {
	return FilterHookEventsJSON(src, []string{groupName}, events, filterEntry, isEmptyAntigravityHookGroup)
}

// ExtractOwnedHookEvents reads only the hook event entries matching isOwned from rootPath
// inside src JSON, preserving array order without touching foreign entries.
func ExtractOwnedHookEvents(src []byte, rootPath []string, events []string, isOwned func(entry any) bool) (map[string][]any, bool, error) {
	if len(bytes.TrimSpace(src)) == 0 {
		return nil, false, nil
	}
	root, err := DecodeJSONObject(src)
	if err != nil {
		return nil, false, err
	}

	target := root
	for _, seg := range rootPath {
		nextRaw, ok := target[seg]
		if !ok || nextRaw == nil {
			return nil, false, nil
		}
		child, ok := nextRaw.(map[string]any)
		if !ok {
			return nil, false, fmt.Errorf("JSON path segment %q is %T, expected object", seg, nextRaw)
		}
		target = child
	}

	out := map[string][]any{}
	for _, ev := range events {
		rawArr, ok := target[ev]
		if !ok || rawArr == nil {
			continue
		}
		arr, ok := rawArr.([]any)
		if !ok {
			continue
		}
		var owned []any
		for _, elem := range arr {
			if next, ok := extractOwnedFromHookEntry(elem, isOwned); ok {
				owned = append(owned, next)
			}
		}
		if len(owned) > 0 {
			out[ev] = owned
		}
	}
	if len(out) == 0 {
		return nil, false, nil
	}
	return out, true, nil
}

// FilterHookEntry surgically filters a direct hook object or a matcher block's nested
// `hooks` array, dropping the outer matcher only when zero nested hooks remain.
func FilterHookEntry(entry any, shouldDrop func(cmd string) bool) (any, bool) {
	if shouldDrop == nil {
		return entry, true
	}
	return stripOwnedFromHookEntry(entry, func(elem any) bool {
		obj, ok := elem.(map[string]any)
		if !ok {
			return false
		}
		cmd, ok := obj["command"].(string)
		return ok && shouldDrop(strings.TrimSpace(cmd))
	})
}

func stripOwnedFromHookEntry(entry any, isOwned func(any) bool) (any, bool) {
	if isOwned == nil {
		return entry, true
	}
	obj, ok := entry.(map[string]any)
	if !ok {
		return entry, true
	}
	if _, hasCmd := obj["command"].(string); hasCmd {
		if isOwned(obj) {
			return nil, false
		}
		return obj, true
	}
	nested, hasNested := obj["hooks"].([]any)
	if !hasNested {
		if isOwned(obj) {
			return nil, false
		}
		return obj, true
	}
	var kept []any
	changed := false
	for _, h := range nested {
		if isOwned(h) {
			changed = true
			continue
		}
		kept = append(kept, h)
	}
	if !changed {
		return obj, true
	}
	if len(kept) == 0 {
		return nil, false
	}
	cloned := make(map[string]any, len(obj))
	for k, v := range obj {
		cloned[k] = v
	}
	cloned["hooks"] = kept
	return cloned, true
}

func extractOwnedFromHookEntry(entry any, isOwned func(any) bool) (any, bool) {
	if isOwned == nil {
		return nil, false
	}
	obj, ok := entry.(map[string]any)
	if !ok {
		return nil, false
	}
	if _, hasCmd := obj["command"].(string); hasCmd {
		if isOwned(obj) {
			return obj, true
		}
		return nil, false
	}
	nested, hasNested := obj["hooks"].([]any)
	if !hasNested {
		if isOwned(obj) {
			return obj, true
		}
		return nil, false
	}
	var owned []any
	for _, h := range nested {
		if isOwned(h) {
			owned = append(owned, h)
		}
	}
	if len(owned) == 0 {
		return nil, false
	}
	if len(owned) == len(nested) {
		return obj, true
	}
	cloned := make(map[string]any, len(obj))
	for k, v := range obj {
		cloned[k] = v
	}
	cloned["hooks"] = owned
	return cloned, true
}

// isEmptyAntigravityHookGroup reports whether m is an Antigravity named hook group
// whose only remaining key is a boolean "enabled" flag with zero hook event arrays left.
func isEmptyAntigravityHookGroup(m map[string]any) bool {
	if len(m) != 1 {
		return false
	}
	_, isBool := m["enabled"].(bool)
	return isBool
}
