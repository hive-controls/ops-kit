// Package qr encodes bytes as a QR code (ISO/IEC 18004) and draws it as text for a terminal.
//
// It does only what opskit needs: byte mode, error-correction level M, versions 1 to 13 (up to 331 bytes; the
// longest enrolment link is 316), the mask chosen by the standard's penalty rules. The proof is in qr_test.go:
// codes made by independent encoders, for every version and mask, are compared module by module.
package qr

import (
	"errors"
	"strings"
)

// MaxVersion is the largest version this package makes: 69 by 69 modules.
const MaxVersion = 13

// QuietZone is the light border the standard asks for around the code, in modules.
const QuietZone = 4

// ErrTooLong is returned for data longer than a version-MaxVersion code holds at level M.
var ErrTooLong = errors.New("qr: the data is too long for a code this package makes")

// Code is a QR code: Size by Size modules, without the quiet zone.
type Code struct {
	Version int
	Mask    int
	Size    int
	dark    []bool // row by row
}

// Dark reports whether the module in column x, row y is dark. Modules outside the code (the quiet zone) are light.
func (c *Code) Dark(x, y int) bool {
	if x < 0 || y < 0 || x >= c.Size || y >= c.Size {
		return false
	}
	return c.dark[y*c.Size+x]
}

// Width is the code's width in modules with its quiet zone, which is also its width in terminal columns as Lines
// draws it.
func (c *Code) Width() int { return c.Size + 2*QuietZone }

// Lines draws the code with its quiet zone, two rows of modules to a line of text, so it is about as tall as it is
// wide: a dark module is the foreground of a half block (▀ upper, ▄ lower, █ both), a light one the background.
// Each line starts with on and ends with off, which are meant to set the foreground dark and the background light
// and then to reset them; the lines hold nothing else.
func (c *Code) Lines(on, off string) []string {
	var out []string
	for y := -QuietZone; y < c.Size+QuietZone; y += 2 {
		var b strings.Builder
		b.WriteString(on)
		for x := -QuietZone; x < c.Size+QuietZone; x++ {
			top, bottom := c.Dark(x, y), c.Dark(x, y+1)
			switch {
			case top && bottom:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bottom:
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		b.WriteString(off)
		out = append(out, b.String())
	}
	return out
}

// Encode makes the smallest code at level M that holds data in byte mode.
func Encode(data []byte) (*Code, error) {
	for v := 1; v <= MaxVersion; v++ {
		if len(data) <= byteCapacity(v) {
			return encode(data, v, -1), nil
		}
	}
	return nil, ErrTooLong
}

// blocks is how a version's codewords split into error-correction blocks at level M: g1 blocks of g1Data data
// codewords, then g2 of g2Data, each with ec error-correction codewords (ISO/IEC 18004 Table 9).
type blocks struct{ ec, g1, g1Data, g2, g2Data int }

func (b blocks) data() int  { return b.g1*b.g1Data + b.g2*b.g2Data }
func (b blocks) total() int { return b.data() + (b.g1+b.g2)*b.ec }

var levelM = [MaxVersion + 1]blocks{
	{},
	{10, 1, 16, 0, 0}, {16, 1, 28, 0, 0}, {26, 1, 44, 0, 0}, {18, 2, 32, 0, 0}, {24, 2, 43, 0, 0},
	{16, 4, 27, 0, 0}, {18, 4, 31, 0, 0}, {22, 2, 38, 2, 39}, {22, 3, 36, 2, 37}, {26, 4, 43, 1, 44},
	{30, 1, 50, 4, 51}, {22, 6, 36, 2, 37}, {22, 8, 37, 1, 38},
}

// alignment is the row and column centres of each version's alignment patterns (ISO/IEC 18004 Annex E).
var alignment = [MaxVersion + 1][]int{
	nil, nil,
	{6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34},
	{6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50}, {6, 30, 54}, {6, 32, 58}, {6, 34, 62},
}

func sizeOf(v int) int { return 17 + 4*v }

// countBits is the length of byte mode's character count: 8 bits to version 9, 16 from version 10.
func countBits(v int) int {
	if v <= 9 {
		return 8
	}
	return 16
}

// byteCapacity is how many bytes a version holds at level M in one byte-mode segment.
func byteCapacity(v int) int { return (levelM[v].data()*8 - 4 - countBits(v)) / 8 }

// encode makes the code of data at version v with mask (0 to 7), or with the mask the penalty rules choose when
// mask is -1. data must fit v.
func encode(data []byte, v, mask int) *Code {
	return place(codewords(dataCodewords(data, v), v), v, mask)
}

// dataCodewords is the byte-mode segment of data, its terminator, and the pad codewords (ISO/IEC 18004 7.4).
func dataCodewords(data []byte, v int) []byte {
	var bb bits
	bb.add(0b0100, 4)
	bb.add(uint(len(data)), countBits(v))
	for _, b := range data {
		bb.add(uint(b), 8)
	}
	capBits := levelM[v].data() * 8
	bb.add(0, min(4, capBits-bb.n))
	bb.add(0, (8-bb.n%8)%8)
	out := bb.b
	for pad := byte(0xEC); len(out) < levelM[v].data(); pad ^= 0xEC ^ 0x11 {
		out = append(out, pad)
	}
	return out
}

// codewords splits data into the version's blocks, adds each block's error-correction codewords, and interleaves
// them: the data codewords column by column across the blocks, then the error-correction codewords the same way
// (ISO/IEC 18004 7.6).
func codewords(data []byte, v int) []byte {
	spec := levelM[v]
	var dataBlocks, ecBlocks [][]byte
	off := 0
	for i := 0; i < spec.g1+spec.g2; i++ {
		n := spec.g1Data
		if i >= spec.g1 {
			n = spec.g2Data
		}
		blk := data[off : off+n]
		off += n
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, ecCodewords(blk, spec.ec))
	}
	out := make([]byte, 0, spec.total())
	for i := 0; i < max(spec.g1Data, spec.g2Data); i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				out = append(out, blk[i])
			}
		}
	}
	for i := 0; i < spec.ec; i++ {
		for _, blk := range ecBlocks {
			out = append(out, blk[i])
		}
	}
	return out
}

// place builds the matrix: the function patterns, the codewords in the standard's zigzag order, then the mask
// and the format and version information.
func place(cw []byte, v, mask int) *Code {
	g := newGrid(v)
	g.functionPatterns()
	g.codewords(cw)
	if mask < 0 {
		best := -1
		for m := 0; m < 8; m++ {
			g.applyMask(m)
			g.formatBits(m)
			if p := g.penalty(); best < 0 || p < best {
				best, mask = p, m
			}
			g.applyMask(m) // a mask is its own inverse
		}
	}
	g.applyMask(mask)
	g.formatBits(mask)
	return &Code{Version: v, Mask: mask, Size: g.n, dark: g.dark}
}

type grid struct {
	v, n     int
	dark, fn []bool // fn marks the function modules, which hold no data and are not masked
}

func newGrid(v int) *grid {
	n := sizeOf(v)
	return &grid{v: v, n: n, dark: make([]bool, n*n), fn: make([]bool, n*n)}
}

func (g *grid) at(x, y int) bool { return g.dark[y*g.n+x] }

func (g *grid) setFn(x, y int, dark bool) {
	g.dark[y*g.n+x] = dark
	g.fn[y*g.n+x] = true
}

func (g *grid) functionPatterns() {
	for i := 0; i < g.n; i++ { // timing patterns
		g.setFn(6, i, i%2 == 0)
		g.setFn(i, 6, i%2 == 0)
	}
	for _, c := range [][2]int{{3, 3}, {g.n - 4, 3}, {3, g.n - 4}} { // finders with their separators
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				x, y := c[0]+dx, c[1]+dy
				if x >= 0 && y >= 0 && x < g.n && y < g.n {
					d := max(abs(dx), abs(dy))
					g.setFn(x, y, d != 2 && d != 4)
				}
			}
		}
	}
	pos := alignment[g.v]
	last := len(pos) - 1
	for i, cy := range pos {
		for j, cx := range pos {
			if (i == 0 && j == 0) || (i == 0 && j == last) || (i == last && j == 0) {
				continue // the finders are there
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					g.setFn(cx+dx, cy+dy, max(abs(dx), abs(dy)) != 1)
				}
			}
		}
	}
	g.formatBits(0) // reserves the format areas and sets the dark module; redrawn with the mask
	if g.v >= 7 {
		g.versionBits()
	}
}

// formatBits draws the 15 format bits twice: level M (00) and the mask, a BCH(15,5) code, XOR 101010000010010
// (ISO/IEC 18004 7.9).
func (g *grid) formatBits(mask int) {
	data := uint(mask) // level M's two bits are 00
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	f := (data<<10 | rem) ^ 0x5412
	bit := func(i int) bool { return f>>uint(i)&1 == 1 }
	for i := 0; i <= 5; i++ {
		g.setFn(8, i, bit(i))
	}
	g.setFn(8, 7, bit(6))
	g.setFn(8, 8, bit(7))
	g.setFn(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		g.setFn(14-i, 8, bit(i))
	}
	for i := 0; i < 8; i++ {
		g.setFn(g.n-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		g.setFn(8, g.n-15+i, bit(i))
	}
	g.setFn(8, g.n-8, true) // the dark module
}

// versionBits draws the 18 version bits twice, a BCH(18,6) code (ISO/IEC 18004 7.10), from version 7.
func (g *grid) versionBits() {
	rem := uint(g.v)
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	f := uint(g.v)<<12 | rem
	for i := 0; i < 18; i++ {
		d := f>>uint(i)&1 == 1
		a, b := g.n-11+i%3, i/3
		g.setFn(a, b, d)
		g.setFn(b, a, d)
	}
}

// codewords places the bits two columns at a time from the right, up and down in turn, skipping the vertical
// timing column and the function modules (ISO/IEC 18004 7.7.3). Modules left over are the remainder bits, light.
func (g *grid) codewords(cw []byte) {
	i := 0
	for right := g.n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		up := (right+1)&2 == 0
		for vert := 0; vert < g.n; vert++ {
			y := vert
			if up {
				y = g.n - 1 - vert
			}
			for j := 0; j < 2; j++ {
				x := right - j
				if g.fn[y*g.n+x] || i >= len(cw)*8 {
					continue
				}
				g.dark[y*g.n+x] = cw[i>>3]>>(7-uint(i&7))&1 == 1
				i++
			}
		}
	}
}

// applyMask inverts the data modules where the mask's condition holds (ISO/IEC 18004 Table 10), x the column and
// y the row.
func (g *grid) applyMask(m int) {
	for y := 0; y < g.n; y++ {
		for x := 0; x < g.n; x++ {
			var c bool
			switch m {
			case 0:
				c = (x+y)%2 == 0
			case 1:
				c = y%2 == 0
			case 2:
				c = x%3 == 0
			case 3:
				c = (x+y)%3 == 0
			case 4:
				c = (x/3+y/2)%2 == 0
			case 5:
				c = x*y%2+x*y%3 == 0
			case 6:
				c = (x*y%2+x*y%3)%2 == 0
			case 7:
				c = ((x+y)%2+x*y%3)%2 == 0
			}
			if c && !g.fn[y*g.n+x] {
				g.dark[y*g.n+x] = !g.dark[y*g.n+x]
			}
		}
	}
}

// penalty is the standard's score of a masked symbol (ISO/IEC 18004 7.8.3): runs of five or more modules of one
// colour in a row or column, 2×2 blocks of one colour, the 1:1:3:1:1 finder-like pattern with four light modules on
// one side, and the share of dark modules away from half. The mask with the lowest score is used.
func (g *grid) penalty() int {
	n, score := g.n, 0
	line := func(get func(i int) bool) {
		run := 1
		for i := 1; i <= n; i++ {
			if i < n && get(i) == get(i-1) {
				run++
				continue
			}
			if run >= 5 {
				score += 3 + run - 5
			}
			run = 1
		}
		for i := 0; i+11 <= n; i++ {
			a, b := true, true
			for k := 0; k < 11; k++ {
				d := get(i + k)
				a = a && d == finderLike[k]
				b = b && d == finderLike[10-k]
			}
			if a {
				score += 40
			}
			if b {
				score += 40
			}
		}
	}
	for y := 0; y < n; y++ {
		line(func(i int) bool { return g.at(i, y) })
	}
	for x := 0; x < n; x++ {
		line(func(i int) bool { return g.at(x, i) })
	}
	dark := 0
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			d := g.at(x, y)
			if d {
				dark++
			}
			if x+1 < n && y+1 < n && d == g.at(x+1, y) && d == g.at(x, y+1) && d == g.at(x+1, y+1) {
				score += 3
			}
		}
	}
	total := n * n
	score += 10 * (abs(20*dark-10*total) / total)
	return score
}

// finderLike is dark-light-dark-dark-dark-light-dark followed by four light modules.
var finderLike = [11]bool{true, false, true, true, true, false, true, false, false, false, false}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// bits is a big-endian bit buffer.
type bits struct {
	b []byte
	n int
}

func (bb *bits) add(v uint, width int) {
	for i := width - 1; i >= 0; i-- {
		if bb.n%8 == 0 {
			bb.b = append(bb.b, 0)
		}
		if v>>uint(i)&1 == 1 {
			bb.b[len(bb.b)-1] |= 0x80 >> uint(bb.n%8)
		}
		bb.n++
	}
}

// Reed-Solomon over GF(256) with the field polynomial x^8+x^4+x^3+x^2+1 (0x11D) and the generator polynomial
// whose roots are α^0 … α^(n-1) (ISO/IEC 18004 7.5.2).
var gfExp, gfLog = func() (exp [512]byte, log [256]byte) {
	x := 1
	for i := 0; i < 255; i++ {
		exp[i] = byte(x)
		log[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		exp[i] = exp[i-255]
	}
	return exp, log
}()

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

// generator is the generator polynomial of degree n, highest coefficient first (which is 1).
func generator(n int) []byte {
	p := []byte{1}
	for i := 0; i < n; i++ {
		next := make([]byte, len(p)+1)
		for j, c := range p {
			next[j] ^= c
			next[j+1] ^= gfMul(c, gfExp[i])
		}
		p = next
	}
	return p
}

// ecCodewords is the remainder of data·x^n divided by the generator polynomial of degree n.
func ecCodewords(data []byte, n int) []byte {
	gen := generator(n)
	rem := make([]byte, n)
	for _, d := range data {
		f := d ^ rem[0]
		copy(rem, rem[1:])
		rem[n-1] = 0
		for i := 0; i < n; i++ {
			rem[i] ^= gfMul(gen[i+1], f)
		}
	}
	return rem
}
