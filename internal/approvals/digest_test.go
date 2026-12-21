package approvals

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

// lpManual is LP written out by hand from the definition, apart from the code under test.
func lpManual(b []byte) []byte {
	n := len(b)
	return append([]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}, b...)
}

func sumHex(parts ...[]byte) string {
	var all []byte
	for _, p := range parts {
		all = append(all, lpManual(p)...)
	}
	s := sha256.Sum256(all)
	return hex.EncodeToString(s[:])
}

func mustDigest(t *testing.T, in CommandInput) string {
	t.Helper()
	d, err := CommandDigest(in)
	if err != nil {
		t.Fatalf("CommandDigest: %v", err)
	}
	return d
}

var vectorCommand = CommandInput{
	Tool:      "Bash",
	Command:   "git push --force origin feature",
	Paths:     []string{`b\two.txt`, "a/one.txt"},
	Cwd:       `c:\work\repo\sub\`,
	RepoRoot:  "C:/work/repo",
	Harness:   "claude",
	SessionID: "00000000-0000-0000-0000-000000000001",
}

func TestNormalizePath(t *testing.T) {
	for in, want := range map[string]string{
		"":                  "",
		"  ":                "",
		`c:\work\repo\sub\`: "C:/work/repo/sub",
		"C:/work/./repo/..": "C:/work",
		"/srv/x/../y/":      "/srv/y",
		"rel/./a":           "rel/a",
		`\\host\share\x`:    "//host/share/x",
		"//host/share/../x": "//host/x",
	} {
		if got := NormalizePath(in); got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDigestVectors(t *testing.T) {
	cmdWant := sumHex([]byte(CommandDigestDomain), []byte("Bash"), []byte("git push --force origin feature"),
		[]byte("a/one.txt\x00b/two.txt"), []byte("C:/work/repo/sub"), []byte("C:/work/repo"), []byte("claude"),
		[]byte("00000000-0000-0000-0000-000000000001"))
	if got := mustDigest(t, vectorCommand); got != cmdWant {
		t.Fatalf("CommandDigest = %s, by hand %s", got, cmdWant)
	}
	coolWant := sumHex([]byte(CooldownDigestDomain), []byte("Bash"), []byte("git push --force origin feature"),
		[]byte("a/one.txt\x00b/two.txt"), []byte("C:/work/repo/sub"), []byte("C:/work/repo"))
	if got := CooldownDigest(vectorCommand); got != coolWant {
		t.Fatalf("CooldownDigest = %s, by hand %s", got, coolWant)
	}

	nonce, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	exp := time.Date(2026, 12, 20, 12, 5, 0, 0, time.FixedZone("x", 3600))
	in := ChallengeInput{
		RequestID: "0123456789abcdef0123456789abcdef", MachineID: "machine-1",
		Covers: []Covered{
			{RuleID: "git-protected-push", ActionKey: "git:push:main", ActionDigest: "bb"},
			{RuleID: "git-force-push", ActionKey: "git:push:force", ActionDigest: "aa"},
		},
		CommandDigest: cmdWant, ExpiresAt: exp, Nonce: nonce,
	}
	chWant := sumHex([]byte(ChallengeDomain), []byte("0123456789abcdef0123456789abcdef"), []byte("machine-1"),
		[]byte("git-force-push\x00git-protected-push"), []byte("aa\x00bb"), []byte(cmdWant),
		[]byte("2026-12-20T11:05:00Z"), nonce)
	ch := Challenge(in)
	if got := hex.EncodeToString(ch[:]); got != chWant {
		t.Fatalf("Challenge = %s, by hand %s", got, chWant)
	}
	if code := ApprovalCode(ch); code != chWant[:8] {
		t.Fatalf("ApprovalCode = %s, want %s", code, chWant[:8])
	}

	// The same values, fixed: a change here changes the format other parts check against.
	fixed := map[string][2]string{
		"command digest":  {mustDigest(t, vectorCommand), "c7f710059e6b1384195974bd1762706b3e2da8adafa24259b79ae5a28fcf28c2"},
		"cooldown digest": {CooldownDigest(vectorCommand), "33cc8424c4b15c0c14a2faf16a95145c331230babe7cd93e466792fa60aae2c4"},
		"challenge":       {hex.EncodeToString(ch[:]), "5536828045811ef86d9ad65d61586ed1d7432b99d10a325ac98eced86fcbc9fc"},
		"approval code":   {ApprovalCode(ch), "55368280"},
		"challenge text":  {ChallengeText(ch), "VTaCgEWBHvhtmtZdYVhu0ddDK5nRCjJayY7O2G_Lyfw"},
	}
	for name, v := range fixed {
		if v[0] != v[1] {
			t.Errorf("%s = %s, fixed vector %s", name, v[0], v[1])
		}
	}
}

// Each field of the command digest changes it: an approval is for one exact call.
func TestCommandDigestBindsEveryField(t *testing.T) {
	base := mustDigest(t, vectorCommand)
	for name, mod := range map[string]func(*CommandInput){
		"tool":       func(c *CommandInput) { c.Tool = "PowerShell" },
		"command":    func(c *CommandInput) { c.Command = "git push --force origin main" },
		"a space":    func(c *CommandInput) { c.Command = "git push --force  origin feature" },
		"paths":      func(c *CommandInput) { c.Paths = []string{"a/one.txt"} },
		"cwd":        func(c *CommandInput) { c.Cwd = "C:/work/repo" },
		"repo root":  func(c *CommandInput) { c.RepoRoot = "C:/work" },
		"harness":    func(c *CommandInput) { c.Harness = "antigravity" },
		"session id": func(c *CommandInput) { c.SessionID = "00000000-0000-0000-0000-000000000002" },
		"no session": func(c *CommandInput) { c.SessionID = "" },
	} {
		c := vectorCommand
		c.Paths = append([]string{}, vectorCommand.Paths...)
		mod(&c)
		if mustDigest(t, c) == base {
			t.Errorf("changing the %s left the command digest unchanged", name)
		}
	}
	// The cooldown digest leaves out the session and the harness, and nothing else.
	c := vectorCommand
	c.SessionID, c.Harness = "other", "gemini"
	if CooldownDigest(c) != CooldownDigest(vectorCommand) {
		t.Error("the cooldown digest changed with the session")
	}
	c = vectorCommand
	c.Command += " x"
	if CooldownDigest(c) == CooldownDigest(vectorCommand) {
		t.Error("the cooldown digest did not change with the command")
	}
}

func TestLP(t *testing.T) {
	if got := LP([]byte("ab")); !bytes.Equal(got, []byte{0, 0, 0, 2, 'a', 'b'}) {
		t.Fatalf("LP = %v", got)
	}
	if got := LP(nil); !bytes.Equal(got, []byte{0, 0, 0, 0}) {
		t.Fatalf("LP(nil) = %v", got)
	}
}
