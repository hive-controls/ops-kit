package qr

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// golden is testdata/golden.json: codes made by two independent encoders, python-qrcode 8.3.1 and qrcodegen 1.8.0
// (Nayuki), each identical module for module in both, made by testdata/gen_golden.py; segno was not used, because
// it pads byte mode against the standard (an extra 0x00 codeword).
type golden struct {
	FixedMask  []goldenCode `json:"fixed_mask"`
	ChosenMask []goldenCode `json:"chosen_mask"`
	AnnexI     []goldenCode `json:"annex_i"`
}

type goldenCode struct {
	Version int    `json:"version"`
	Mask    int    `json:"mask"`
	Data    string `json:"data"`
	Modules string `json:"modules"` // row by row, one bit a module, dark = 1, most significant bit first
	// When the two encoders chose different masks, the other encoder's choice and its code.
	MaskQRCode    *int   `json:"mask_qrcode"`
	ModulesQRCode string `json:"modules_qrcode"`
}

func loadGolden(t *testing.T) golden {
	t.Helper()
	b, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func (c *Code) packed() []byte {
	out := make([]byte, (c.Size*c.Size+7)/8)
	for i, d := range c.dark {
		if d {
			out[i>>3] |= 0x80 >> uint(i&7)
		}
	}
	return out
}

func decode64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// firstDiff names the first module where two packed codes differ.
func firstDiff(size int, got, want []byte) string {
	for i := 0; i < size*size; i++ {
		if got[i>>3]&(0x80>>uint(i&7)) != want[i>>3]&(0x80>>uint(i&7)) {
			return fmt.Sprintf("column %d, row %d", i%size, i/size)
		}
	}
	return "none"
}

// Every version (1 to 13) with every mask (0 to 7), data from the shortest to the longest the version holds, is the
// independent encoders' code module for module: the data and pad codewords, the Reed-Solomon codewords and their
// interleaving, the placement, the masks, and the format and version bits.
func TestFixedMaskMatchesIndependentEncoders(t *testing.T) {
	g := loadGolden(t)
	seen := map[[2]int]bool{}
	for _, gc := range g.FixedMask {
		data := decode64(t, gc.Data)
		c := encode(data, gc.Version, gc.Mask)
		want := decode64(t, gc.Modules)
		if c.Size != sizeOf(gc.Version) || !bytes.Equal(c.packed(), want) {
			t.Errorf("version %d mask %d, %d bytes: differs at %s", gc.Version, gc.Mask, len(data), firstDiff(c.Size, c.packed(), want))
		}
		seen[[2]int{gc.Version, gc.Mask}] = true
	}
	for v := 1; v <= MaxVersion; v++ {
		for m := 0; m < 8; m++ {
			if !seen[[2]int{v, m}] {
				t.Errorf("no golden code for version %d mask %d", v, m)
			}
		}
	}
}

// Encode chooses the smallest version and the mask the penalty rules give, as the independent encoders do, for
// links of the real lengths: 60 bytes (the shortest host a Cockpit can have) to 316 (a 253-character host and a
// port), and each version's first and last length on the way. Where the two encoders' penalty rules choose
// different masks (they read the finder-like rule differently), Encode's choice is one of theirs.
func TestChosenMaskMatchesIndependentEncoders(t *testing.T) {
	g := loadGolden(t)
	versions, disagreed := map[int]bool{}, 0
	for _, gc := range g.ChosenMask {
		data := decode64(t, gc.Data)
		c, err := Encode(data)
		if err != nil {
			t.Fatalf("%d bytes: %v", len(data), err)
		}
		versions[c.Version] = true
		if gc.MaskQRCode != nil {
			disagreed++
			ok := (c.Mask == gc.Mask && bytes.Equal(c.packed(), decode64(t, gc.Modules))) ||
				(c.Mask == *gc.MaskQRCode && bytes.Equal(c.packed(), decode64(t, gc.ModulesQRCode)))
			if c.Version != gc.Version || !ok {
				t.Errorf("%d bytes: version %d mask %d, want version %d and mask %d or %d", len(data), c.Version, c.Mask, gc.Version, gc.Mask, *gc.MaskQRCode)
			}
			continue
		}
		if c.Version != gc.Version || c.Mask != gc.Mask || !bytes.Equal(c.packed(), decode64(t, gc.Modules)) {
			t.Errorf("%d bytes: version %d mask %d, want version %d mask %d (first difference %s)", len(data), c.Version, c.Mask, gc.Version, gc.Mask, firstDiff(c.Size, c.packed(), decode64(t, gc.Modules)))
		}
	}
	for v := 4; v <= MaxVersion; v++ {
		if !versions[v] {
			t.Errorf("no real-length link gives version %d", v)
		}
	}
	if disagreed == len(g.ChosenMask) {
		t.Error("every case is one where the encoders disagree: the test checks nothing exact")
	}
}

// ISO/IEC 18004 Annex I's worked example: "01234567" in numeric mode, version 1-M. Its data codewords and
// error-correction codewords are the ones the standard lists, and placed with each mask they give the independent
// encoders' codes. Byte mode is not involved: this checks Reed-Solomon and placement against the standard itself.
func TestStandardWorkedExample(t *testing.T) {
	data := []byte{0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11}
	wantEC := []byte{0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55}
	if got := ecCodewords(data, 10); !bytes.Equal(got, wantEC) {
		t.Fatalf("error-correction codewords % X, the standard gives % X", got, wantEC)
	}
	g := loadGolden(t)
	if len(g.AnnexI) != 8 {
		t.Fatalf("%d annex codes, want one for each mask", len(g.AnnexI))
	}
	for _, gc := range g.AnnexI {
		c := place(codewords(data, 1), 1, gc.Mask)
		if want := decode64(t, gc.Modules); !bytes.Equal(c.packed(), want) {
			t.Errorf("mask %d: differs at %s", gc.Mask, firstDiff(c.Size, c.packed(), want))
		}
	}
}

// The capacity table agrees with the symbol: each version's codewords fill exactly the modules that are not
// function modules, less the remainder bits (0 or 7 for versions 1 to 13).
func TestBlockTableFillsTheSymbol(t *testing.T) {
	for v := 1; v <= MaxVersion; v++ {
		g := newGrid(v)
		g.functionPatterns()
		free := 0
		for _, f := range g.fn {
			if !f {
				free++
			}
		}
		rem := 0
		if v >= 2 && v <= 6 {
			rem = 7
		}
		if free != levelM[v].total()*8+rem {
			t.Errorf("version %d: %d data modules, the table gives %d codewords and %d remainder bits", v, free, levelM[v].total(), rem)
		}
	}
	if byteCapacity(MaxVersion) != 331 {
		t.Errorf("version %d holds %d bytes, want 331", MaxVersion, byteCapacity(MaxVersion))
	}
}

func TestTooLong(t *testing.T) {
	if _, err := Encode(bytes.Repeat([]byte("a"), 332)); err != ErrTooLong {
		t.Fatalf("332 bytes: %v, want ErrTooLong", err)
	}
	if c, err := Encode(bytes.Repeat([]byte("a"), 331)); err != nil || c.Version != 13 {
		t.Fatalf("331 bytes: %v", err)
	}
}

// Lines draws two rows a line with the quiet zone all round, each line wrapped in on and off and holding nothing
// but half blocks and spaces; a dark module is a glyph (the foreground) and a light one is not.
func TestLines(t *testing.T) {
	c, err := Encode([]byte("https://cockpit.example.com/approvals/enrol/0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	lines := c.Lines("<on>", "<off>")
	if want := (c.Width() + 1) / 2; len(lines) != want {
		t.Fatalf("%d lines, want %d", len(lines), want)
	}
	for i, l := range lines {
		if !strings.HasPrefix(l, "<on>") || !strings.HasSuffix(l, "<off>") {
			t.Fatalf("line %d is not wrapped: %q", i, l)
		}
		cells := []rune(strings.TrimSuffix(strings.TrimPrefix(l, "<on>"), "<off>"))
		if len(cells) != c.Width() {
			t.Fatalf("line %d: %d cells, want %d", i, len(cells), c.Width())
		}
		for x, r := range cells {
			top, bottom := c.Dark(x-QuietZone, 2*i-QuietZone), c.Dark(x-QuietZone, 2*i+1-QuietZone)
			want := map[[2]bool]rune{{false, false}: ' ', {true, false}: '▀', {false, true}: '▄', {true, true}: '█'}[[2]bool{top, bottom}]
			if r != want {
				t.Fatalf("line %d cell %d: %q, want %q", i, x, r, want)
			}
		}
	}
	// The quiet zone: the first two lines and the first and last four cells of every line are light.
	for _, l := range lines[:2] {
		if strings.Trim(strings.TrimSuffix(strings.TrimPrefix(l, "<on>"), "<off>"), " ") != "" {
			t.Fatalf("the top quiet zone is not light: %q", l)
		}
	}
	for i, l := range lines {
		cells := []rune(strings.TrimSuffix(strings.TrimPrefix(l, "<on>"), "<off>"))
		if strings.TrimSpace(string(cells[:QuietZone])) != "" || strings.TrimSpace(string(cells[len(cells)-QuietZone:])) != "" {
			t.Fatalf("line %d: the side quiet zone is not light", i)
		}
	}
}
