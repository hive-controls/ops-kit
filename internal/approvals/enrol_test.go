package approvals

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
)

// The enrolment code and the key fingerprint of the fixed vectors in testdata, which the enrolment page's own
// tests use too. The vectors were computed outside Go, from the formula in EnrolmentCode's comment.
func TestEnrolmentCodeVectors(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "enrol-code-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Domain  string `json:"domain"`
		Vectors []struct {
			Alg             string `json:"alg"`
			RegChallengeHex string `json:"reg_challenge_hex"`
			SPKIHex         string `json:"spki_hex"`
			Code            string `json:"code"`
			Fingerprint     string `json:"fingerprint"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Domain != EnrolCodeDomain || len(doc.Vectors) != 3 {
		t.Fatalf("vectors file: domain %q, %d vectors", doc.Domain, len(doc.Vectors))
	}
	algs := map[string]int{"ES256": cockpitapi.ApprovalAlgES256, "EdDSA": cockpitapi.ApprovalAlgEdDSA, "RS256": cockpitapi.ApprovalAlgRS256}
	for _, v := range doc.Vectors {
		regB, err1 := hex.DecodeString(v.RegChallengeHex)
		spki, err2 := hex.DecodeString(v.SPKIHex)
		if err1 != nil || err2 != nil || len(regB) != 32 {
			t.Fatalf("%s: bad hex", v.Alg)
		}
		if _, err := parsePublicKey(spki, algs[v.Alg]); err != nil {
			t.Fatalf("%s: the vector's key is not a key for its algorithm: %v", v.Alg, err)
		}
		var reg [32]byte
		copy(reg[:], regB)
		if got := EnrolmentCode(reg, spki); got != v.Code {
			t.Errorf("%s: code %s, vector %s", v.Alg, got, v.Code)
		}
		if got := KeyFingerprint(spki); got != v.Fingerprint {
			t.Errorf("%s: fingerprint %s, vector %s", v.Alg, got, v.Fingerprint)
		}
	}
}

// createClient is a registration's client data with extra members after the origin.
func createClient(challenge []byte, tail string) []byte {
	return []byte(`{"type":"webauthn.create","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) + `","origin":"` + testOrigin + `"` + tail + `}`)
}

// What the terminal accepts as the typed code: any case, surrounding spaces, one space or dash in the middle.
func TestTypedCodeForms(t *testing.T) {
	for in, want := range map[string]string{
		"ab12cd34": "ab12cd34", "AB12CD34": "ab12cd34", "  ab12cd34\r": "ab12cd34", "ab12 cd34": "ab12cd34",
		"AB12-CD34": "ab12cd34", "ab1 2cd34": "ab1 2cd34", "ab12--cd34": "ab12--cd34", "ab12_cd34": "ab12_cd34",
	} {
		if got := typedCode(in); got != want {
			t.Errorf("typedCode(%q) = %q, want %q", in, got, want)
		}
	}
}

const enrolURL = "https://cockpit.example.test/some/path"

// stubEnrolServer stores the intent it gets and answers the first read with what complete makes of it.
type stubEnrolServer struct {
	mu       sync.Mutex
	intent   cockpitapi.EnrolmentIntent
	complete func(in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion)
	alter    func(e *cockpitapi.Enrolment)   // changes what the server answers, after storing
	last     *cockpitapi.EnrolmentCompletion // the completion the server answered last
	pageKey  []byte                          // the SPKI the person's page registered; nil: the one delivered
}

func (s *stubEnrolServer) CreateEnrolment(_ context.Context, in cockpitapi.EnrolmentIntent) (cockpitapi.Enrolment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.intent = in
	return cockpitapi.Enrolment{EnrolmentIntent: in, State: cockpitapi.EnrolmentOpen, ReceivedAt: vNow.Format(time.RFC3339)}, nil
}

func (s *stubEnrolServer) GetEnrolment(_ context.Context, id string) (cockpitapi.Enrolment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id != s.intent.EnrolmentID {
		return cockpitapi.Enrolment{}, errors.New("404")
	}
	state, c := s.complete(s.intent)
	e := cockpitapi.Enrolment{EnrolmentIntent: s.intent, State: state, ReceivedAt: vNow.Format(time.RFC3339), Completion: c}
	if s.alter != nil {
		s.alter(&e)
	}
	s.last = e.Completion
	return e, nil
}

func (s *stubEnrolServer) code() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	reg, _ := base64.RawURLEncoding.DecodeString(s.intent.RegChallenge)
	var ch [32]byte
	copy(ch[:], reg)
	spki := s.pageKey
	if spki == nil && s.last != nil {
		spki, _ = base64.RawURLEncoding.DecodeString(s.last.PublicKeySPKI)
	}
	return EnrolmentCode(ch, spki)
}

// lazyTerminal types what lines returns, worked out at the first read (after the enrolment was made).
type lazyTerminal struct {
	lines func() string
	r     io.Reader
}

func (l *lazyTerminal) Read(p []byte) (int, error) {
	if l.r == nil {
		l.r = strings.NewReader(l.lines())
	}
	return l.r.Read(p)
}

func challenges(in cockpitapi.EnrolmentIntent) (reg, pop []byte) {
	reg, _ = base64.RawURLEncoding.DecodeString(in.RegChallenge)
	pop, _ = base64.RawURLEncoding.DecodeString(in.PopChallenge)
	return reg, pop
}

// completedBy is a server whose person registered k properly.
func completedBy(k pk.Key, flags byte) func(cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
	return func(in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		reg, pop := challenges(in)
		c := k.Complete(reg, pop, testOrigin, testRPID, flags)
		return cockpitapi.EnrolmentCompleted, &c
	}
}

const sentinelTrust = `{"version":1,"enabled":true,"rules":["git-force-push"],"x_later":{"keep":true}}` + "\n"

type enrolRun struct {
	srv     *stubEnrolServer
	dataDir string
	answers func(s *stubEnrolServer) string
	now     func() time.Time
}

func newEnrolRun(t *testing.T, complete func(cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion)) *enrolRun {
	t.Helper()
	dataDir := t.TempDir()
	writeTrustFile(t, dataDir, sentinelTrust)
	return &enrolRun{
		srv: &stubEnrolServer{complete: complete}, dataDir: dataDir,
		answers: func(s *stubEnrolServer) string { return s.code() + "\nyes\n" },
		now:     func() time.Time { return vNow },
	}
}

func (e *enrolRun) run(t *testing.T) (Credential, string, error) {
	t.Helper()
	var out bytes.Buffer
	term := &lazyTerminal{lines: func() string { return e.answers(e.srv) }}
	polls := 0
	cred, err := Enrol(context.Background(), EnrolOptions{
		DataDir: e.dataDir, MachineID: testMachineID, MachineLabel: "build box", DeviceLabel: "my phone", CockpitURL: enrolURL,
		Server: e.srv, Terminal: term, Out: &out, Now: e.now, Poll: time.Millisecond,
		Wait: func(context.Context, time.Duration) error {
			// No case here polls more than a handful of times: one still polling at the 1000th never stops by itself.
			if polls++; polls > 1000 {
				t.Fatalf("still polling at %s: the run does not stop waiting for the Cockpit", e.now())
			}
			return nil
		},
	})
	return cred, out.String(), err
}

func trustBytes(t *testing.T, dataDir string) []byte {
	t.Helper()
	b, err := os.ReadFile(TrustPath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A completed enrolment whose every check passes, with the right code and "yes", pins the passkey: every other
// key of the trust file is kept, a 0600 backup is made, and the state is still not armed.
func TestEnrolPinsAfterBothConfirmations(t *testing.T) {
	for _, alg := range allAlgs {
		t.Run(AlgName(alg), func(t *testing.T) {
			k := pk.New(alg)
			e := newEnrolRun(t, completedBy(k, uvFlags|pk.FlagBE|pk.FlagBS))
			cred, out, err := e.run(t)
			if err != nil {
				t.Fatalf("enrol: %v\n%s", err, out)
			}
			if strings.Contains(out, e.srv.code()) {
				t.Fatalf("the terminal printed the page's code: %s", out)
			}
			for _, want := range []string{"/approvals/enrol/" + e.srv.intent.EnrolmentID, KeyFingerprint(k.SPKI), AlgName(alg), "can be backed up to an account: yes", "Enroll only right after checking the Cockpit"} {
				if !strings.Contains(out, want) {
					t.Errorf("the terminal did not show %q:\n%s", want, out)
				}
			}
			tr, err := LoadTrust(e.dataDir)
			if err != nil {
				t.Fatal(err)
			}
			entries := tr.CredentialEntries()
			if len(entries) != 1 || entries[0].Err != nil {
				t.Fatalf("entries: %+v", entries)
			}
			got := entries[0].Credential
			if got.ID != pk.B64(k.ID) || got.Alg != alg || got.PublicKeySPKI != pk.B64(k.SPKI) || got.RPID != testRPID || got.Origin != testOrigin ||
				got.Label != "my phone" || got.EnrolledAt != vNow.Format(time.RFC3339) || !got.Flags.BackupEligible || !got.Flags.BackupState ||
				!got.Flags.UserVerified || got.EnrolmentID != e.srv.intent.EnrolmentID || got.Revoked() || cred.ID != got.ID {
				t.Fatalf("pinned %+v", got)
			}
			if _, ok := tr.Raw["x_later"]; !ok || !tr.Enabled || !tr.HasRule("git-force-push") {
				t.Fatalf("other keys were not kept: %s", trustBytes(t, e.dataDir))
			}
			// The trust file now arms the machine (a rule and a phone); the machine itself is not armed by an
			// enrolment alone (here the limits file `opskit approvals trust` writes and the daemon's report are both
			// missing).
			if st, why := StateOf(tr, nil); st != StateArmed || why != "" {
				t.Fatalf("state after enrolment: %s (%s)", st, why)
			}
			if st, why := StateOfMachine(e.dataDir, tr, nil, "windows", vNow); st != StatePresentInert || why == "" {
				t.Fatalf("the machine's state after enrolment: %s (%s)", st, why)
			}
			backups, _ := filepath.Glob(filepath.Join(Dir(e.dataDir), backupsDirName, "*approvals-trust.json.bak-*"))
			if len(backups) != 1 {
				t.Fatalf("backups: %v", backups)
			}
			if b, _ := os.ReadFile(backups[0]); string(b) != sentinelTrust {
				t.Fatalf("backup holds %q", b)
			}
			if runtime.GOOS != "windows" {
				if fi, _ := os.Stat(backups[0]); fi.Mode().Perm() != 0o600 {
					t.Fatalf("backup mode %v", fi.Mode())
				}
				if fi, _ := os.Stat(TrustPath(e.dataDir)); fi.Mode().Perm() != 0o600 {
					t.Fatalf("trust file mode %v", fi.Mode())
				}
			}
			events, _ := readAuditTail(e.dataDir)
			if len(events) != 1 || events[0].Event != "enrolled" || events[0].Credential != got.ShortID() {
				t.Fatalf("audit: %+v", events)
			}
		})
	}
}

// Every refusal after the enrolment was made leaves the trust file byte for byte as it was.
func TestEnrolRefusalsLeaveTheTrustFileUnchanged(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	other := pk.New(cockpitapi.ApprovalAlgES256)
	edit := func(f func(c *cockpitapi.EnrolmentCompletion)) func(cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
		return func(in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
			_, c := completedBy(k, uvFlags)(in)
			f(c)
			return cockpitapi.EnrolmentCompleted, c
		}
	}
	reg := func(in cockpitapi.EnrolmentIntent) []byte { r, _ := challenges(in); return r }
	cases := []struct {
		name    string
		setup   func(e *enrolRun)
		wantErr string
	}{
		{"wrong code", func(e *enrolRun) { e.answers = func(*stubEnrolServer) string { return "00000000\nyes\n" } }, "the code does not match"},
		{"no code", func(e *enrolRun) { e.answers = func(*stubEnrolServer) string { return "" } }, "the code does not match"},
		{"attacker key (session racer): the page's code is for the person's own key", func(e *enrolRun) {
			// Someone holding a session completed the enrolment first with their own key; the person's page shows
			// the code for the key it registered, which is not the one delivered.
			e.srv.complete = completedBy(other, uvFlags)
			e.srv.pageKey = k.SPKI
		}, "the code does not match"},
		{"code split in the wrong place", func(e *enrolRun) {
			e.answers = func(s *stubEnrolServer) string { c := s.code(); return c[:3] + " " + c[3:] + "\nyes\n" }
		}, "the code does not match"},
		{"wrong fingerprint answer", func(e *enrolRun) { e.answers = func(s *stubEnrolServer) string { return s.code() + "\nno\n" } }, "not confirmed"},
		{"y is not yes", func(e *enrolRun) { e.answers = func(s *stubEnrolServer) string { return s.code() + "\ny\n" } }, "not confirmed"},
		{"expired at the server", func(e *enrolRun) {
			e.srv.complete = func(cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
				return cockpitapi.EnrolmentExpired, nil
			}
		}, "expired before a passkey was registered"},
		{"still open on the Cockpit long past this machine's expiry", func(e *enrolRun) {
			e.srv.complete = func(cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
				return cockpitapi.EnrolmentOpen, nil
			}
			n := 0
			e.now = func() time.Time { n++; return vNow.Add(time.Duration(n) * time.Minute) }
		}, "the Cockpit's differ by more than 2 minutes"},
		{"completed after this machine's expiry", func(e *enrolRun) {
			e.srv.complete = completedBy(k, uvFlags)
			n := 0
			e.now = func() time.Time { n++; return vNow.Add(time.Duration(n-1) * EnrolmentTTL) }
		}, "expired"},
		{"proof signed by another key", func(e *enrolRun) {
			e.srv.complete = edit(func(c *cockpitapi.EnrolmentCompletion) {
				c.Proof.Signature = pk.B64(other.Sign([]byte("x")))
			})
		}, "proof of possession failed check V10"},
		{"proof without user verification", func(e *enrolRun) {
			e.srv.complete = func(in cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
				return completedBy(k, pk.FlagUP)(in)
			}
		}, "proof of possession failed check V8"},
		{"proof over the registration challenge", func(e *enrolRun) {
			e.srv.complete = edit(func(c *cockpitapi.EnrolmentCompletion) {})
			e.srv.alter = func(en *cockpitapi.Enrolment) {
				en.Completion.Proof = k.Get(reg(en.EnrolmentIntent), testOrigin, testRPID, uvFlags, 0)
			}
		}, "proof of possession failed check V5"},
		{"proof by another passkey", func(e *enrolRun) {
			e.srv.complete = edit(func(c *cockpitapi.EnrolmentCompletion) {
				_, pop := challenges(e.srv.intent)
				c.Proof = other.Get(pop, testOrigin, testRPID, uvFlags, 0)
			})
		}, "made with another passkey"},
		{"registration of type webauthn.get", func(e *enrolRun) {
			e.srv.complete = edit(func(c *cockpitapi.EnrolmentCompletion) {
				c.ClientDataJSON = pk.B64(pk.ClientData(ClientDataGet, reg(e.srv.intent), testOrigin))
			})
		}, "not of type webauthn.create"},
		{"registration on another origin", func(e *enrolRun) {
			e.srv.complete = edit(func(c *cockpitapi.EnrolmentCompletion) {
				c.ClientDataJSON = pk.B64(pk.ClientData(ClientDataCreate, reg(e.srv.intent), "https://evil.example.test"))
			})
		}, "another origin"},
		{"registration in a cross-origin frame", func(e *enrolRun) {
			e.srv.complete = edit(func(c *cockpitapi.EnrolmentCompletion) {
				c.ClientDataJSON = pk.B64(createClient(reg(e.srv.intent), `,"crossOrigin":true`))
			})
		}, "inside another site's page"},
		{"registration with a top origin", func(e *enrolRun) {
			e.srv.complete = edit(func(c *cockpitapi.EnrolmentCompletion) {
				c.ClientDataJSON = pk.B64(createClient(reg(e.srv.intent), `,"topOrigin":"https://other.example.test"`))
			})
		}, "inside another site's page"},
		{"expired while the person answered", func(e *enrolRun) {
			// The clock passes the expiry only once the person starts typing: the re-check after the answers
			// refuses.
			late := false
			e.answers = func(s *stubEnrolServer) string { late = true; return s.code() + "\nyes\n" }
			e.now = func() time.Time {
				if late {
					return vNow.Add(EnrolmentTTL)
				}
				return vNow
			}
		}, "expired by this machine's clock"},
		{"a completion replayed from another enrolment", func(e *enrolRun) {
			old := cockpitapi.EnrolmentIntent{RegChallenge: pk.B64(bytes.Repeat([]byte{1}, 32)), PopChallenge: pk.B64(bytes.Repeat([]byte{2}, 32))}
			_, replay := completedBy(k, uvFlags)(old)
			e.srv.complete = func(cockpitapi.EnrolmentIntent) (string, *cockpitapi.EnrolmentCompletion) {
				return cockpitapi.EnrolmentCompleted, replay
			}
		}, "not for this enrollment's challenge"},
		{"key that does not match its algorithm", func(e *enrolRun) {
			e.srv.complete = edit(func(c *cockpitapi.EnrolmentCompletion) { c.PublicKeyAlg = cockpitapi.ApprovalAlgEdDSA })
		}, "not a key for EdDSA"},
		{"server changed the intent", func(e *enrolRun) {
			e.srv.complete = completedBy(k, uvFlags)
			e.srv.alter = func(en *cockpitapi.Enrolment) { en.RPID = "example.test" }
		}, "differs from the one this machine made"},
		{"a second completion of an already pinned passkey", func(e *enrolRun) {
			c := credentialFor(k, "first")
			cur, _ := LoadTrust(e.dataDir)
			if _, err := PinCredential(e.dataDir, c, cur.SHA256, vNow); err != nil {
				panic(err)
			}
		}, "already in the trust file"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnrolRun(t, completedBy(k, uvFlags))
			c.setup(e)
			before := trustBytes(t, e.dataDir)
			_, out, err := e.run(t)
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("err %v, want %q\n%s", err, c.wantErr, out)
			}
			if !errors.Is(err, ErrNotPinned) {
				t.Errorf("the refusal does not say nothing was pinned: %v", err)
			}
			if after := trustBytes(t, e.dataDir); !bytes.Equal(before, after) {
				t.Fatalf("the trust file changed:\n%s\n%s", before, after)
			}
		})
	}
}

// A trust file that changes while the person confirms is not overwritten (compare-and-swap).
func TestEnrolRefusesATrustFileChangedMeanwhile(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	e := newEnrolRun(t, completedBy(k, uvFlags))
	changed := `{"version":1,"enabled":false}` + "\n"
	e.answers = func(s *stubEnrolServer) string {
		writeTrustFile(t, e.dataDir, changed)
		return s.code() + "\nyes\n"
	}
	if _, _, err := e.run(t); err == nil || !strings.Contains(err.Error(), "changed during the enrollment") {
		t.Fatalf("err %v", err)
	}
	if got := string(trustBytes(t, e.dataDir)); got != changed {
		t.Fatalf("the changed trust file was overwritten: %s", got)
	}
}

// An unreadable or newer trust file is never rewritten, and the enrolment is not even made.
func TestEnrolRefusesAnUnusableTrustFile(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	for _, body := range []string{`{"version":2}`, `not json`, `{"version":1,"rules":["pipe-to-shell"]}`} {
		e := newEnrolRun(t, completedBy(k, uvFlags))
		writeTrustFile(t, e.dataDir, body)
		if _, _, err := e.run(t); err == nil {
			t.Fatalf("%s: enrolled", body)
		}
		if e.srv.intent.EnrolmentID != "" {
			t.Fatalf("%s: an enrolment was made", body)
		}
		if got := string(trustBytes(t, e.dataDir)); got != body {
			t.Fatalf("%s: rewritten as %s", body, got)
		}
	}
	// No trust file at all: enrolment makes one, phone approval stays off.
	e := newEnrolRun(t, completedBy(k, uvFlags))
	_ = os.Remove(TrustPath(e.dataDir))
	if _, out, err := e.run(t); err != nil {
		t.Fatalf("enrol with no trust file: %v\n%s", err, out)
	}
	tr, err := LoadTrust(e.dataDir)
	if err != nil || tr.Enabled || tr.ActiveCredentials() != 1 {
		t.Fatalf("trust %+v %v", tr, err)
	}
	if st, why := StateOf(tr, nil); st != StatePresentInert || why != "phone approval is off on this machine" {
		t.Fatalf("state %s (%s)", st, why)
	}
}

func TestPinnedOrigin(t *testing.T) {
	for in, want := range map[string][2]string{
		"https://cockpit.example.test":            {"https://cockpit.example.test", "cockpit.example.test"},
		"https://Cockpit.Example.Test/":           {"https://cockpit.example.test", "cockpit.example.test"},
		"https://cockpit.example.test:443/api":    {"https://cockpit.example.test", "cockpit.example.test"},
		"https://cockpit.example.test:8443":       {"https://cockpit.example.test:8443", "cockpit.example.test"},
		" https://box.tail-net.example.ts.net/x ": {"https://box.tail-net.example.ts.net", "box.tail-net.example.ts.net"},
	} {
		o, rp, err := PinnedOrigin(in)
		if err != nil || o != want[0] || rp != want[1] {
			t.Errorf("%q: %q %q %v", in, o, rp, err)
		}
	}
	for _, in := range []string{
		"http://cockpit.example.test", "https://192.0.2.10", "https://[2001:db8::1]", "https://localhost:8443",
		"https://cockpit", "https://cockpit.example.test.", "https://u:p@cockpit.example.test", "https://cockpit.example.test/?x=1",
		"https://cockpit.example.test/#f", "cockpit.example.test", "", "https://bücher.example",
	} {
		if o, _, err := PinnedOrigin(in); err == nil {
			t.Errorf("%q: accepted as %q", in, o)
		}
	}
}

// The enrolment challenges are fixed functions of their inputs, with their own domains.
func TestEnrolmentChallengeVectors(t *testing.T) {
	e := bytes.Repeat([]byte{7}, 16)
	reg := RegistrationChallenge("0123456789abcdef0123456789abcdef", testMachineID, e)
	want := sumHex([]byte(EnrolChallengeDomain), []byte("0123456789abcdef0123456789abcdef"), []byte(testMachineID), e)
	if got := hexString(reg[:]); got != want {
		t.Fatalf("registration challenge %s, by hand %s", got, want)
	}
	pop := ProofChallenge("0123456789abcdef0123456789abcdef", testMachineID, e)
	if pop == reg {
		t.Fatal("the proof challenge does not have its own domain")
	}
	spki := bytes.Repeat([]byte{9}, 91)
	if got, byHand := EnrolmentCode(reg, spki), sumHex([]byte(EnrolCodeDomain), reg[:], spki)[:8]; got != byHand {
		t.Fatalf("code %s, by hand %s", got, byHand)
	}
	s, err := NewEnrolment(testMachineID, "build box", testOrigin, testRPID, vNow)
	if err != nil {
		t.Fatal(err)
	}
	if s.Intent.RegChallenge == s.Intent.PopChallenge || s.Intent.ExpiresAt != vNow.Add(EnrolmentTTL).Format(time.RFC3339) {
		t.Fatalf("intent %+v", s.Intent)
	}
}

// A passkey that is already pinned is refused by the registration checks, before the person is asked for the
// code or the fingerprint: nobody is asked to confirm a key that would not be pinned.
func TestEnrolRefusesAnAlreadyPinnedPasskeyBeforeAsking(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgEdDSA)
	e := newEnrolRun(t, completedBy(k, uvFlags))
	cur, _ := LoadTrust(e.dataDir)
	if _, err := PinCredential(e.dataDir, credentialFor(k, "first"), cur.SHA256, vNow); err != nil {
		t.Fatal(err)
	}
	before := trustBytes(t, e.dataDir)
	_, out, err := e.run(t)
	if !errors.Is(err, ErrNotPinned) || !strings.Contains(err.Error(), "already in the trust file") {
		t.Fatalf("err %v", err)
	}
	if strings.Contains(out, "Type the") {
		t.Fatalf("the person was asked to confirm a key that is already pinned:\n%s", out)
	}
	if !bytes.Equal(before, trustBytes(t, e.dataDir)) {
		t.Fatal("the trust file changed")
	}
}

// The registration checks read this machine's clock themselves: a completion the server still calls completed is
// refused once the enrolment's expiry has passed here, whoever calls CheckEnrolment.
func TestCheckEnrolmentRefusesAnExpiredEnrolment(t *testing.T) {
	k := pk.New(cockpitapi.ApprovalAlgES256)
	s, err := NewEnrolment(testMachineID, "build box", testOrigin, testRPID, vNow)
	if err != nil {
		t.Fatal(err)
	}
	state, c := completedBy(k, uvFlags)(s.Intent)
	got := cockpitapi.Enrolment{EnrolmentIntent: s.Intent, State: state, ReceivedAt: vNow.Format(time.RFC3339), Completion: c}
	if _, err := CheckEnrolment(s, got, Trust{}, "phone", vNow.Add(time.Minute)); err != nil {
		t.Fatalf("in time: %v", err)
	}
	if _, err := CheckEnrolment(s, got, Trust{}, "phone", vNow.Add(EnrolmentTTL)); err == nil || !strings.Contains(err.Error(), "expired by this machine's clock") {
		t.Fatalf("at expiry: %v", err)
	}
}
