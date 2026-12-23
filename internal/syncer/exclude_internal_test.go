package syncer

import "testing"

// TestExcludeLineMatchesOnlyItsPath: each exclude line is anchored at the top of the repository and
// escapes every character git reads as a pattern, so it names exactly one path. A string check:
// the same on Linux, macOS and Windows (names Windows cannot hold included).
func TestExcludeLineMatchesOnlyItsPath(t *testing.T) {
	for key, want := range map[string]string{
		".opskit/kit.lock":     "/.opskit/kit.lock",
		".opskit/local-rules/": "/.opskit/local-rules/",
		"notes[1].md":          `/notes\[1\].md`,
		"a*b?.md":              `/a\*b\?.md`,
		`back\slash.md`:        `/back\\slash.md`,
		"two  spaces.md  ":     `/two  spaces.md\ \ `,
		"#hash.md":             "/#hash.md",
		"!bang.md":             "/!bang.md",
	} {
		if got := excludeLine(key); got != want {
			t.Errorf("excludeLine(%q) = %q, want %q", key, got, want)
		}
	}
}
