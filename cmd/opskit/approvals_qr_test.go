package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/qr"
)

// theme is a terminal's default colours: what a cell shows where no colour code set one.
type theme struct{ fgDark, bgDark bool }

var (
	darkTheme  = theme{fgDark: false, bgDark: true} // light text on a dark ground, the common default
	lightTheme = theme{fgDark: true, bgDark: false}
)

// screen is what a terminal with theme t shows for lines, as modules: two a cell, the upper and the lower half,
// dark or light. It acts on the colour codes the way a terminal does (38;5;n and 48;5;n set the foreground and
// background from the 256-colour cube, 0 resets them to the theme's) and knows black (16) and white (231). It fails
// the test on any other code or character.
func screen(t *testing.T, th theme, lines []string) [][]bool {
	t.Helper()
	var rows [][]bool
	for _, line := range lines {
		fg, bg := -1, -1 // -1: the theme's
		var top, bottom []bool
		for i := 0; i < len(line); {
			if strings.HasPrefix(line[i:], "\x1b[") {
				end := strings.IndexByte(line[i:], 'm')
				if end < 0 {
					t.Fatalf("an unterminated escape code in %q", line)
				}
				ps := strings.Split(line[i+2:i+end], ";")
				for j := 0; j < len(ps); j++ {
					switch {
					case ps[j] == "0" || ps[j] == "":
						fg, bg = -1, -1
					case (ps[j] == "38" || ps[j] == "48") && j+2 < len(ps) && ps[j+1] == "5":
						n, err := strconv.Atoi(ps[j+2])
						if err != nil {
							t.Fatalf("a colour code with no number in %q", line)
						}
						if ps[j] == "38" {
							fg = n
						} else {
							bg = n
						}
						j += 2
					default:
						t.Fatalf("an escape code the test does not know: %q", ps)
					}
				}
				i += end + 1
				continue
			}
			dark := func(c int, def bool) bool {
				switch c {
				case -1:
					return def
				case 16:
					return true
				case 231:
					return false
				}
				t.Fatalf("colour %d is neither black nor white", c)
				return false
			}
			f, b := dark(fg, th.fgDark), dark(bg, th.bgDark)
			r, size := []rune(line[i:])[0], len(string([]rune(line[i:])[0]))
			switch r {
			case ' ':
				top, bottom = append(top, b), append(bottom, b)
			case '▀':
				top, bottom = append(top, f), append(bottom, b)
			case '▄':
				top, bottom = append(top, b), append(bottom, f)
			case '█':
				top, bottom = append(top, f), append(bottom, f)
			default:
				t.Fatalf("character %q is not part of a code", r)
			}
			i += size
		}
		rows = append(rows, top, bottom)
	}
	return rows
}

// sameCode reports whether shown is code with its quiet zone, dark where code is dark and light elsewhere. The last
// row of the last line, below the code's quiet zone when the height is odd, must be light.
func sameCode(code *qr.Code, shown [][]bool) bool {
	w := code.Width()
	if len(shown) != w+w%2 {
		return false
	}
	for y, row := range shown {
		if len(row) != w {
			return false
		}
		for x, d := range row {
			if d != code.Dark(x-qr.QuietZone, y-qr.QuietZone) {
				return false
			}
		}
	}
	return true
}

// A terminal shows the code dark on light on a dark theme and on a light theme alike: every module the code holds
// dark is shown dark, the rest and the quiet zone light.
func TestLinkCodePolarity(t *testing.T) {
	link := "https://cockpit.example.com/approvals/enrol/0123456789abcdef0123456789abcdef"
	var out bytes.Buffer
	linkCode{w: &out, open: func(int) (func(), string) { return nil, "" }}.show(link)
	code, err := qr.Encode([]byte(link))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	for name, th := range map[string]theme{"dark": darkTheme, "light": lightTheme} {
		if !sameCode(code, screen(t, th, lines)) {
			t.Errorf("on a %s theme the terminal does not show the code dark on light", name)
		}
	}
}

// enrollWith runs a whole enrolment with code and returns its standard error (the code is written to the same
// buffer, as the terminal gets both) and the link it printed as text.
func enrollWith(t *testing.T, args []string, code func(w *bytes.Buffer) linkCode) (stderr, link string) {
	t.Helper()
	home := t.TempDir()
	cfg, data := filepath.Join(home, "cfg"), filepath.Join(home, "data")
	for _, d := range []string{cfg, data} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("OPSKIT_CONFIG_DIR", cfg)
	t.Setenv("OPSKIT_DATA_DIR", data)
	srv := &pageServer{key: pk.New(cockpitapi.ApprovalAlgES256)}
	gate := humanGate{isTTY: func() bool { return true }, ancestry: personAncestry, answers: &typedLater{lines: func() string { return srv.code() + "\nyes\n" }}}
	calls := 0
	var stdout, errb bytes.Buffer
	now := func() time.Time { return time.Now().UTC() }
	if c := runApprovalsEnroll(args, data, gate, now, time.Millisecond, fixedCockpit(srv, &calls), code(&errb), &stdout, &errb); c != 0 {
		t.Fatalf("enroll: %d\n%s", c, errb.String())
	}
	if _, err := approvals.LoadTrust(data); err != nil {
		t.Fatal(err)
	}
	const before = "register a passkey:\n  "
	i := strings.Index(errb.String(), before)
	if i < 0 {
		t.Fatalf("no link in:\n%s", errb.String())
	}
	rest := errb.String()[i+len(before):]
	return errb.String(), rest[:strings.IndexByte(rest, '\n')]
}

// On a terminal wide enough, the code comes right after the link line and holds exactly that link: what the
// terminal shows is the code of the printed link's bytes, and the prompts go on after it.
func TestEnrollShowsLinkAsCode(t *testing.T) {
	var asked int
	out, link := enrollWith(t, nil, func(w *bytes.Buffer) linkCode {
		return linkCode{w: w, open: func(width int) (func(), string) {
			asked = width
			return nil, widthRefusal(120, true, width)
		}}
	})
	if !strings.HasPrefix(link, cliCockpitURL+"/approvals/enrol/") || len(link) != len(cliCockpitURL)+len("/approvals/enrol/")+32 {
		t.Fatalf("link %q", link)
	}
	code, err := qr.Encode([]byte(link))
	if err != nil {
		t.Fatal(err)
	}
	if asked != code.Width() {
		t.Fatalf("the terminal was asked for %d columns, the code is %d wide", asked, code.Width())
	}
	after := out[strings.Index(out, link+"\n")+len(link)+1:]
	n := (code.Width() + 1) / 2
	lines := strings.SplitN(after, "\n", n+1)
	if len(lines) != n+1 || !strings.HasPrefix(lines[n], "The enrolment expires at ") {
		t.Fatalf("the code is not followed by the prompts:\n%s", after)
	}
	if !sameCode(code, screen(t, darkTheme, lines[:n])) {
		t.Fatal("what the terminal shows is not the code of the printed link")
	}
}

// A terminal too narrow (the code needs one column more than its width), or one whose width cannot be read, gets
// the link and one line that says why, and no code; --no-qr and output that is not a terminal (the zero linkCode)
// get the link alone.
func TestEnrollLinkOnlyWhenNoCode(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		cols int
		ok   bool
		want string // "" : no line
	}{
		{"narrow", nil, 40, true, "  (no QR code: the terminal is 40 columns wide and the code needs "},
		{"exactly as wide", nil, 45, true, "  (no QR code: the terminal is 45 columns wide and the code needs 46; widen it and run the command again; open the link above)\n"},
		{"one column wider", nil, 46, true, "\x1b["},
		{"width unknown", nil, 0, false, "  (no QR code: the terminal's width cannot be read; open the link above)\n"},
		{"--no-qr", []string{"--no-qr"}, 120, true, ""},
	} {
		opened := false
		out, link := enrollWith(t, c.args, func(w *bytes.Buffer) linkCode {
			return linkCode{w: w, open: func(width int) (func(), string) {
				opened = true
				return func() {}, widthRefusal(c.cols, c.ok, width)
			}}
		})
		if code, _ := qr.Encode([]byte(link)); c.name == "exactly as wide" && code.Width() != 45 {
			t.Fatalf("the test's link gives a code %d wide; the case needs 45", code.Width())
		}
		if drawn := strings.ContainsAny(out, "▀▄█\x1b"); drawn != (c.want == "\x1b[") {
			t.Errorf("%s: a code drawn %v:\n%s", c.name, drawn, out)
		}
		next := out[strings.Index(out, link+"\n")+len(link)+1:]
		switch {
		case c.want == "" && (opened || !strings.HasPrefix(next, "The enrolment expires at ")):
			t.Errorf("%s: something follows the link:\n%s", c.name, next)
		case c.want != "" && !strings.HasPrefix(next, c.want):
			t.Errorf("%s: after the link %q, want %q", c.name, strings.SplitN(next, "\n", 2)[0], c.want)
		}
	}
	// Not a terminal: an enrolment through runApprovalsWithDeps with buffers gets no code.
	if lc := linkCodeOn(terminalSafe(&bytes.Buffer{})); lc.w != nil || lc.open != nil {
		t.Error("a buffer got a code")
	}
	f, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if lc := linkCodeOn(terminalSafe(f)); lc.w != nil || lc.open != nil {
		t.Error("a file got a code")
	}
	if lc := linkCodeOn(f); lc.w != nil {
		t.Error("a writer that is not the terminal wrapper got a code")
	}
}

// NO_COLOR, and outside Windows a terminal of no type or the dumb one, get no code: it needs its colours.
func TestColourRefusal(t *testing.T) {
	env := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	for _, c := range []struct {
		env  func(string) string
		goos string
		want string
	}{
		{env("TERM", "xterm-256color"), "linux", ""},
		{env("TERM", "xterm-256color", "NO_COLOR", "1"), "darwin", "NO_COLOR is set"},
		{env("TERM", "dumb"), "linux", "TERM=dumb"},
		{env(), "darwin", "TERM=)"},
		{env(), "windows", ""},
		{env("NO_COLOR", "1"), "windows", "NO_COLOR is set"},
	} {
		if got := colourRefusal(c.env, c.goos); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.goos, got, c.want)
		}
	}
}
