package formats

import (
	"bytes"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// PatchYAML mutates only the keys under path inside a YAML document using yaml.Node,
// preserving existing HeadComment/LineComment/FootComment and unrelated keys.
func PatchYAML(src []byte, path []string, owned map[string]any, removeKeys []string) ([]byte, error) {
	doc, leadingComments, target, missing, err := parseYAMLDocumentMode(src, path, len(owned) > 0)
	if err != nil {
		return nil, err
	}
	if missing {
		if len(bytes.TrimSpace(src)) > 0 {
			return append([]byte(nil), src...), nil
		}
		return encodeYAMLDocument(&doc, leadingComments)
	}

	for _, k := range removeKeys {
		if _, replacing := owned[k]; replacing {
			continue
		}
		deleteYAMLMappingKey(target, k)
	}

	ownKeys := make([]string, 0, len(owned))
	for k := range owned {
		ownKeys = append(ownKeys, k)
	}
	sort.Strings(ownKeys)
	for _, k := range ownKeys {
		valNode, err := valueToYAMLNode(owned[k])
		if err != nil {
			return nil, fmt.Errorf("encode YAML value for %q: %w", k, err)
		}
		setYAMLMappingKey(target, k, valNode)
	}

	return encodeYAMLDocument(&doc, leadingComments)
}

// UpsertYAMLSequenceItemByKey upserts a mapping item inside the sequence at seqKey under path,
// matching an existing element whose matchKey scalar equals matchVal. Matching elements are updated
// in place while sibling elements retain their full comments and structure.
func UpsertYAMLSequenceItemByKey(src []byte, path []string, seqKey, matchKey, matchVal string, item any, managedKeys []string) ([]byte, error) {
	doc, leadingComments, target, err := parseYAMLDocument(src, path)
	if err != nil {
		return nil, err
	}

	seqNode, err := ensureYAMLSequenceChild(target, seqKey)
	if err != nil {
		return nil, err
	}

	newItemNode, err := valueToYAMLNode(item)
	if err != nil {
		return nil, fmt.Errorf("encode YAML item for %q: %w", seqKey, err)
	}
	if newItemNode.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("YAML item for %q must be a mapping, got kind %v", seqKey, newItemNode.Kind)
	}

	updated := false
	for _, elem := range seqNode.Content {
		if elem.Kind != yaml.MappingNode {
			continue
		}
		if val, ok := yamlMappingScalarValue(elem, matchKey); ok && val == matchVal {
			presentKeys := make(map[string]bool, len(newItemNode.Content)/2)
			for i := 0; i+1 < len(newItemNode.Content); i += 2 {
				k := newItemNode.Content[i].Value
				presentKeys[k] = true
				setYAMLMappingKey(elem, k, newItemNode.Content[i+1])
			}
			for _, mk := range managedKeys {
				if !presentKeys[mk] {
					deleteYAMLMappingKey(elem, mk)
				}
			}
			updated = true
			break
		}
	}
	if !updated {
		seqNode.Content = append(seqNode.Content, newItemNode)
	}

	return encodeYAMLDocument(&doc, leadingComments)
}

func parseYAMLDocument(src []byte, path []string) (yaml.Node, string, *yaml.Node, error) {
	doc, leading, target, _, err := parseYAMLDocumentMode(src, path, true)
	return doc, leading, target, err
}

func parseYAMLDocumentMode(src []byte, path []string, createMissing bool) (yaml.Node, string, *yaml.Node, bool, error) {
	var doc yaml.Node
	var leadingComments string
	if len(bytes.TrimSpace(src)) > 0 {
		if err := yaml.Unmarshal(src, &doc); err != nil {
			return yaml.Node{}, "", nil, false, fmt.Errorf("parse YAML: %w", err)
		}
		if doc.Kind == 0 {
			// yaml.Unmarshal yields Kind == 0 on comment-only YAML documents; preserve comment lines.
			leadingComments = extractLeadingYAMLComments(src)
		}
	}
	if doc.Kind == 0 {
		doc = yaml.Node{
			Kind: yaml.DocumentNode,
			Content: []*yaml.Node{
				{Kind: yaml.MappingNode, Tag: "!!map"},
			},
		}
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return yaml.Node{}, "", nil, false, fmt.Errorf("unexpected YAML root node kind %v", doc.Kind)
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		if !createMissing {
			return doc, leadingComments, nil, true, nil
		}
		root.Kind = yaml.MappingNode
		root.Tag = "!!map"
		root.Value = ""
	}
	if root.Kind != yaml.MappingNode {
		return yaml.Node{}, "", nil, false, fmt.Errorf("YAML root must be a mapping, got kind %v", root.Kind)
	}

	target := root
	for _, seg := range path {
		if !createMissing {
			child, found, err := findYAMLMappingChild(target, seg)
			if err != nil {
				return yaml.Node{}, "", nil, false, err
			}
			if !found {
				return doc, leadingComments, nil, true, nil
			}
			target = child
			continue
		}
		child, err := ensureYAMLMappingChild(target, seg)
		if err != nil {
			return yaml.Node{}, "", nil, false, err
		}
		target = child
	}
	return doc, leadingComments, target, false, nil
}

func findYAMLMappingChild(mapping *yaml.Node, key string) (*yaml.Node, bool, error) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			val := mapping.Content[i+1]
			if val.Kind == yaml.MappingNode {
				return val, true, nil
			}
			if val.Tag == "!!null" {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("YAML key %q is not a mapping", key)
		}
	}
	return nil, false, nil
}

func encodeYAMLDocument(doc *yaml.Node, leadingComments string) ([]byte, error) {
	var buf bytes.Buffer
	if leadingComments != "" {
		buf.WriteString(leadingComments)
	}
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode patched YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, fmt.Errorf("close YAML encoder: %w", err)
	}
	return buf.Bytes(), nil
}

func ensureYAMLSequenceChild(mapping *yaml.Node, key string) (*yaml.Node, error) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			val := mapping.Content[i+1]
			if val.Kind == yaml.SequenceNode {
				return val, nil
			}
			if val.Tag == "!!null" {
				val.Kind = yaml.SequenceNode
				val.Tag = "!!seq"
				val.Value = ""
				return val, nil
			}
			return nil, fmt.Errorf("YAML key %q is not a sequence", key)
		}
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	valNode := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	mapping.Content = append(mapping.Content, keyNode, valNode)
	return valNode, nil
}

func yamlMappingScalarValue(mapping *yaml.Node, key string) (string, bool) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key && mapping.Content[i+1].Kind == yaml.ScalarNode {
			return mapping.Content[i+1].Value, true
		}
	}
	return "", false
}

func extractLeadingYAMLComments(src []byte) string {
	norm := strings.ReplaceAll(string(src), "\r\n", "\n")
	lines := strings.Split(strings.TrimRight(norm, "\n"), "\n")
	var kept []string
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			kept = append(kept, line)
		}
	}
	if len(kept) == 0 {
		return ""
	}
	return strings.Join(kept, "\n") + "\n"
}

func ensureYAMLMappingChild(mapping *yaml.Node, key string) (*yaml.Node, error) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			val := mapping.Content[i+1]
			if val.Kind == yaml.MappingNode {
				return val, nil
			}
			if val.Tag == "!!null" {
				val.Kind = yaml.MappingNode
				val.Tag = "!!map"
				val.Value = ""
				return val, nil
			}
			return nil, fmt.Errorf("YAML key %q is not a mapping", key)
		}
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	valNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	mapping.Content = append(mapping.Content, keyNode, valNode)
	return valNode, nil
}

func deleteYAMLMappingKey(mapping *yaml.Node, key string) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			kFoot := strings.TrimSpace(mapping.Content[i].FootComment)
			vFoot := strings.TrimSpace(mapping.Content[i+1].FootComment)
			mapping.Content = append(mapping.Content[:i], mapping.Content[i+2:]...)
			foot := strings.TrimSpace(strings.Join([]string{kFoot, vFoot}, "\n"))
			if foot != "" {
				var dst *yaml.Node
				if i >= 2 {
					dst = mapping.Content[i-1]
				} else {
					dst = mapping
				}
				if dst.FootComment == "" {
					dst.FootComment = foot
				} else {
					dst.FootComment = strings.TrimRight(dst.FootComment, "\n") + "\n" + foot
				}
			}
			return
		}
	}
}

func setYAMLMappingKey(mapping *yaml.Node, key string, valNode *yaml.Node) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			valNode.HeadComment = mapping.Content[i+1].HeadComment
			valNode.LineComment = mapping.Content[i+1].LineComment
			valNode.FootComment = mapping.Content[i+1].FootComment
			mapping.Content[i+1] = valNode
			return
		}
	}
	keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}
	mapping.Content = append(mapping.Content, keyNode, valNode)
}

func valueToYAMLNode(v any) (*yaml.Node, error) {
	raw, err := yaml.Marshal(v)
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null"}, nil
	}
	return doc.Content[0], nil
}
