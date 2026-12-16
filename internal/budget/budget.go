// Package budget enforces deterministic offline token and byte ceilings on embedded
// baseline rules and skill metadata so always-on prompt overhead never silently regrows.
package budget

import (
	"fmt"
	"math"
	"unicode"
	"unicode/utf8"
)

const (
	MaxCoreRuleTokens           = 1500
	MaxCoreRuleBytes            = 5500
	MaxCoreSkillMetaTokens      = 600
	MaxCoreSkillMetaBytes       = 2200
	MaxCoreMCPToolTokens        = 1500
	MaxActiveMCPToolWarnTokens  = 2500
	MaxSinglePackRuleWarnTokens = 2500
	MaxSingleAgentWarnTokens    = 2500
	MaxSingleAgentWarnBytes     = 12 * 1024
)

// Item represents one named rule or skill metadata entry subject to budget enforcement.
type Item struct {
	Name string
	Text string
}

// Report summarizes measured token and byte usage across a set of items.
type Report struct {
	ItemCount       int
	EstimatedTokens int
	TotalBytes      int
}

// EstimateTokens computes a deterministic, zero-dependency conservative token estimate:
// max(ceil(utf8Bytes/3.6), pretokenCount).
// Pretokenization splits ASCII word runs (ceil(len/4)), digit runs (ceil(len/3)),
// individual punctuation/symbol runs, and multi-byte UTF-8 runes.
func EstimateTokens(text string) int {
	if text == "" {
		return 0
	}
	byteEst := int(math.Ceil(float64(len(text)) / 3.6))
	pretokens := 0
	i := 0
	for i < len(text) {
		r, size := utf8.DecodeRuneInString(text[i:])
		if size > 1 {
			pretokens += (size + 1) / 2
			i += size
			continue
		}
		if unicode.IsSpace(r) {
			i++
			continue
		}
		if isASCIIAlpha(r) {
			start := i
			for i < len(text) && isASCIIAlpha(rune(text[i])) {
				i++
			}
			pretokens += (i - start + 3) / 4
			continue
		}
		if r >= '0' && r <= '9' {
			start := i
			for i < len(text) && text[i] >= '0' && text[i] <= '9' {
				i++
			}
			pretokens += (i - start + 2) / 3
			continue
		}
		// Punctuation / backticks / operators count conservatively as 1 token each.
		pretokens++
		i++
	}
	if byteEst > pretokens {
		return byteEst
	}
	return pretokens
}

func isASCIIAlpha(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_'
}

// Measure returns aggregate item, token, and byte counts.
func Measure(items []Item) Report {
	var rep Report
	rep.ItemCount = len(items)
	for _, it := range items {
		rep.TotalBytes += len(it.Text)
		rep.EstimatedTokens += EstimateTokens(it.Text)
	}
	return rep
}

// CheckRules enforces non-empty baseline rules within MaxCoreRuleTokens and MaxCoreRuleBytes.
func CheckRules(rules []Item) (Report, error) {
	return check(rules, "core rules", MaxCoreRuleTokens, MaxCoreRuleBytes)
}

// CheckSkillMetadata enforces non-empty skill descriptions within MaxCoreSkillMetaTokens and MaxCoreSkillMetaBytes.
func CheckSkillMetadata(skills []Item) (Report, error) {
	return check(skills, "core skill metadata", MaxCoreSkillMetaTokens, MaxCoreSkillMetaBytes)
}

// EstimateJSONTokens approximates LLM token count for compact JSON schemas using ~3.6 bytes per token.
func EstimateJSONTokens(raw []byte) int {
	if len(raw) == 0 {
		return 0
	}
	return int(math.Ceil(float64(len(raw)) / 3.6))
}

// CheckCoreMCPTools enforces non-empty standalone MCP tool schemas within MaxCoreMCPToolTokens.
func CheckCoreMCPTools(serializedToolsJSON []byte, toolCount int) (Report, error) {
	rep := Report{
		ItemCount:       toolCount,
		EstimatedTokens: EstimateJSONTokens(serializedToolsJSON),
		TotalBytes:      len(serializedToolsJSON),
	}
	if rep.ItemCount <= 0 {
		return rep, fmt.Errorf("core mcp tools: empty tool set")
	}
	if rep.EstimatedTokens > MaxCoreMCPToolTokens {
		return rep, fmt.Errorf("core mcp tools: estimated %d tokens exceeds budget %d (%d bytes, %d tools)", rep.EstimatedTokens, MaxCoreMCPToolTokens, rep.TotalBytes, rep.ItemCount)
	}
	return rep, nil
}

func check(items []Item, label string, maxTokens, maxBytes int) (Report, error) {
	rep := Measure(items)
	if rep.ItemCount == 0 {
		return rep, fmt.Errorf("%s: empty item set (negative control against missing content)", label)
	}
	if rep.EstimatedTokens > maxTokens {
		return rep, fmt.Errorf("%s: estimated %d tokens exceeds budget %d", label, rep.EstimatedTokens, maxTokens)
	}
	if rep.TotalBytes > maxBytes {
		return rep, fmt.Errorf("%s: %d bytes exceeds budget %d", label, rep.TotalBytes, maxBytes)
	}
	return rep, nil
}
