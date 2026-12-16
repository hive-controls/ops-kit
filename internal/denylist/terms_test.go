package denylist_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/internal/denylist"
)

func mustTerms(t *testing.T, body string) *denylist.Terms {
	t.Helper()
	terms, err := denylist.ParseTerms([]byte(body))
	if err != nil {
		t.Fatalf("ParseTerms: %v", err)
	}
	return terms
}

// TestTermsWordBoundaries pins what "word" means: letters and digits glue, everything
// else (including - _ . / @ and whitespace) separates.
func TestTermsWordBoundaries(t *testing.T) {
	cases := []struct {
		term, text string
		want       bool
	}{
		{"zorbo", "zorbo", true},
		{"zorbo", "Zorbo Quux", true}, // case-insensitive
		{"zorbo", "ZORBO", true},
		{"zorbo", "zorbo-laptop", true}, // hyphen separates
		{"zorbo", "zorbo_ws", true},     // underscore separates
		{"zorbo", "zorbo.quux", true},   // dot separates
		{"zorbo", "my-zorbo-box", true},
		{"zorbo", "/ho" + "me/zorbo/src", true}, // slash separates
		{"zorbo", `C:\Us` + `ers\zorbo\src`, true},
		{"zorbo", "zorbo" + "@" + "mail-corp.net", true}, // @ separates
		{"zorbo", "mail:zorbo", true},
		{"zorbo", "(zorbo)", true},
		{"zorbo", "zorbos", false},   // glued after
		{"zorbo", "xzorbo", false},   // glued before
		{"zorbo", "zorbo2", true},    // a digit ends a word
		{"zorbo", "pc01zorbo", true}, // a digit ends a word
		{"zorbo", "2zorbo", true},
		{"zorbo", "azorboa", false}, // inside another word
		{"zorbo", "ZorboLaptop", false},
		{"zorbo", "zorbos zorbo", true},     // a later whole-word match counts
		{"zorbo", "zorbozorbo zorbo", true}, // skips glued hit, finds whole word
		{"zorbo", "zörbo", false},
		{"ann", "joanne", false},
		{"ann", "ann", true},
		{"work-station-1", "ssh work-station-1.local", true}, // multi-rune term with separators
		{"work-station-1", "work-station-12", true},          // a term ending in a digit needs no boundary after it
		{"zorbo quux", "Zorbo Quux", true},                   // a multi-word term is kept whole
		{"zorbo quux", "zorbo", false},
		{"zorbo quux", "quux zorbo", false},
		{"zorbo quux", "the zorbo quux laptop", true},
		{"work-station-1", "my-work-station-1", true},
		{".corp", "host.corp", true}, // non-word edge needs no boundary there
		{".corp", "host.corporate", false},
		{"édith", "Édith Piaf", true}, // non-ASCII letters are word runes
		{"édith", "xédith", false},
		{"zorbo", "", false},
	}
	for _, c := range cases {
		got := mustTerms(t, c.term).Match(c.text)
		if got != c.want {
			t.Errorf("term %q in %q: got %v want %v", c.term, c.text, got, c.want)
		}
	}
	var nilTerms *denylist.Terms
	if nilTerms.Match("zorbo") || nilTerms.Len() != 0 {
		t.Error("nil Terms must match nothing")
	}
}

// macOS writes file names decomposed (e + U+0301), editors compose; both must match.
func TestTermsMatchAcrossUnicodeNormalisation(t *testing.T) {
	nfc, nfd := "zorbl\u00e9", "zorble\u0301"
	for _, c := range []struct{ term, text string }{{nfc, nfd}, {nfd, nfc}, {nfc, nfc}, {nfd, "Zorble\u0301-laptop"}} {
		if !mustTerms(t, c.term).Match(c.text) {
			t.Errorf("term %+q must match %+q", c.term, c.text)
		}
	}
	for _, c := range []struct{ term, text string }{
		{"zorbo", "zorbo\u0301"},       // composes to a different letter
		{"zorbo", "zorbo\u0323\u0301"}, // a mark that cannot compose still belongs to the word
		{nfc, "zorble"},
	} {
		if mustTerms(t, c.term).Match(c.text) {
			t.Errorf("term %+q must not match %+q", c.term, c.text)
		}
	}
}

func TestParseTermsFormat(t *testing.T) {
	terms := mustTerms(t, "\xef\xbb\xbf# private names\r\n\r\n  zorbo  \r\nQUUX\n# comment\nzorbo\n")
	if terms.Len() != 2 {
		t.Fatalf("want 2 distinct terms (comments, blanks, BOM, duplicates dropped), got %d", terms.Len())
	}
	if !terms.Match("quux") || !terms.Match("Zorbo") {
		t.Error("terms are case-insensitive and trimmed")
	}
	for _, body := range []string{"", "\n\n", "# only a comment\n   \n"} {
		if _, err := denylist.ParseTerms([]byte(body)); !errors.Is(err, denylist.ErrNoTerms) {
			t.Errorf("%q: want ErrNoTerms, got %v", body, err)
		}
	}
}

func TestLoadTermsFailsClosedAndNeverEchoes(t *testing.T) {
	dir := t.TempDir()
	if _, err := denylist.LoadTerms(filepath.Join(dir, "missing.txt")); err == nil {
		t.Fatal("missing file must be an error")
	}
	if _, err := denylist.LoadTerms(dir); err == nil {
		t.Fatal("a directory must be an error")
	}
	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("# nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := denylist.LoadTerms(empty); !errors.Is(err, denylist.ErrNoTerms) {
		t.Fatalf("empty list: want ErrNoTerms, got %v", err)
	}
	big := filepath.Join(dir, "big.txt")
	if err := os.WriteFile(big, []byte(strings.Repeat("zorbo\n", 400000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := denylist.LoadTerms(big); err == nil {
		t.Fatal("an oversized file must be an error")
	}
}

func TestMatchBinaryReadsUTF16(t *testing.T) {
	terms := mustTerms(t, "zorbo\n")
	le := []byte{'z', 0, 'o', 0, 'r', 0, 'b', 0, 'o', 0}
	be := []byte{0, 'z', 0, 'o', 0, 'r', 0, 'b', 0, 'o'}
	for name, raw := range map[string][]byte{"raw": []byte("a\x00 Zorbo \x00"), "le": append([]byte{0xff, 0xfe}, le...), "be": append([]byte{0xfe, 0xff}, be...)} {
		if !terms.MatchBinary(raw) {
			t.Errorf("%s reading must match", name)
		}
	}
	if terms.MatchBinary([]byte{'a', 0, 'b', 0}) || terms.MatchBinary(nil) {
		t.Error("control: no term, no match")
	}
}

// TestScanBytesUsesTerms is the regression for the gap where only ScanDir/ScanGitRepo saw
// private terms: the staged-blob and commit-message path (ScanBytesWithOptions) ignored them.
func TestScanBytesUsesTerms(t *testing.T) {
	terms := mustTerms(t, "zorbo\n")
	raw := []byte("line one\nowner is Zorbo here\nline three\n")

	if got := denylist.ScanBytesWithOptions("notes.md", raw, denylist.Options{}); len(got) != 0 {
		t.Fatalf("negative control: without terms nothing may match, got %v", got)
	}
	got := denylist.ScanBytesWithOptions("notes.md", raw, denylist.Options{Terms: terms})
	if len(got) != 1 || got[0].Scrub != denylist.ScrubLiteral || got[0].Line != 2 || got[0].File != "notes.md" {
		t.Fatalf("want one literal finding at line 2, got %+v", got)
	}
	if strings.Contains(strings.ToLower(got[0].Message), "zorbo") {
		t.Fatalf("finding message leaks the term: %q", got[0].Message)
	}
	marked := []byte("owner is Zorbo here // export-denylist: ok\n")
	if got := denylist.ScanBytesWithOptions("notes.md", marked, denylist.Options{Terms: terms}); len(got) != 1 {
		t.Fatalf("the marker never hides a private term: %+v", got)
	}
	ip := []byte("host=" + "10." + "1.2.3" + " // export-denylist: ok\n")
	if got := denylist.ScanBytesWithOptions("notes.md", ip, denylist.Options{}); len(got) != 0 {
		t.Fatalf("file content keeps the marker for the universal scrubs: %+v", got)
	}
	if got := denylist.ScanBytesWithOptions("notes.md", ip, denylist.Options{IgnoreMarker: true}); len(got) != 1 {
		t.Fatalf("IgnoreMarker: the marker suppresses nothing: %+v", got)
	}
	if !denylist.IsCredentialScrub(denylist.ScrubLiteral) {
		t.Fatal("a term hit must never be ignorable via denylist_ignore")
	}
}

// One loader: a scan takes Options.Terms and nothing else. The environment variable is read by
// the gate's resolver, never by a scan, so a stray variable cannot change what ScanDir reports.
func TestScanDirTakesOnlyOptionsTerms(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello zorbo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(t.TempDir(), "terms.txt")
	if err := os.WriteFile(list, []byte("zorbo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(denylist.EnvTermsFile, list)
	if got, err := denylist.ScanDir(root, denylist.Options{}); err != nil || len(got) != 0 {
		t.Fatalf("no Terms, no literal findings, whatever the environment says: %v %v", got, err)
	}
	if got, err := denylist.ScanDir(root, denylist.Options{Terms: mustTerms(t, "zorbo\n")}); err != nil || len(got) != 1 {
		t.Fatalf("Terms: %v %v", got, err)
	}
}

func TestEmailIsPlaceholderExported(t *testing.T) {
	for addr, want := range map[string]bool{
		"noreply@example.com":                  true,
		"12345+alice@users.noreply.github.com": true,
		"alice@example.org":                    true,
		"support" + "@github.com":              true,  // Dependabot's sign-off, exactly
		"other" + "@github.com":                false, // not the whole domain
		"alice" + "@" + "mail-corp.net":        false,
		"someone" + "@" + "gmail" + ".com":     false,
	} {
		if got := denylist.EmailIsPlaceholder(addr); got != want {
			t.Errorf("%q: got %v want %v", addr, got, want)
		}
	}
}
