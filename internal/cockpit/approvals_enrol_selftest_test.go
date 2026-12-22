package cockpit_test

// Enrolment end to end against the conformance fake of the approvals family (S2): the machine side
// (approvals.Enrol over the real Client) makes the enrolment with the machine token, a person signs in and
// completes it with a software passkey, and the terminal is scripted. Every refusal leaves the trust file byte for
// byte as it was.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/approvals"
	pk "github.com/hive-controls/ops-kit/internal/approvals/passkeytest"
	"github.com/hive-controls/ops-kit/internal/cockpit"
)

// The page's origin and relying party: the fake serves on loopback http, which a passkey never accepts, so the
// pinned origin is a name the test chooses (the page's Origin header to the fake is the fake's own address).
const (
	enrolPageURL = "https://cockpit.example.test"
	enrolRPID    = "cockpit.example.test"
)

// pipeTerminal is a terminal whose lines the person types once they have read the page.
type pipeTerminal struct {
	r *io.PipeReader
	w *io.PipeWriter
}

func newPipeTerminal() *pipeTerminal {
	r, w := io.Pipe()
	return &pipeTerminal{r: r, w: w}
}

type enrolFixture struct {
	s       *suite
	af      *approvalsFake
	client  *cockpit.Client
	dataDir string
	key     pk.Key
	person  map[string]string
}

func newEnrolFixture(t *testing.T, caps ...string) *enrolFixture {
	t.Helper()
	s, af, _ := approvalsFakeSuite(t, nil, caps...)
	dataDir := t.TempDir()
	meta := &cockpitapi.Meta{ContractVersion: cockpitapi.ContractVersion, ServerVersion: "2.0.0", Mode: "fleet", Capabilities: caps}
	if err := cockpit.WriteMetaCache(dataDir, s.url, meta, time.Now()); err != nil {
		t.Fatal(err)
	}
	client := cockpit.NewClient(cockpit.Config{
		APIURL: s.url, IngestURL: s.url, MachineID: fkMachineID, DataDir: dataDir, TestMode: true,
		EnvLookup: func(k string) (string, bool) {
			switch k {
			case "OPSKIT_COCKPIT_READ_TOKEN":
				return fkRead, true
			case "OPSKIT_COCKPIT_INGEST_TOKEN":
				return fkMachine, true
			}
			return "", false
		},
	})
	f := &enrolFixture{s: s, af: af, client: client, dataDir: dataDir, key: pk.New(cockpitapi.ApprovalAlgES256)}
	if !af.off {
		f.person = s.needPerson(t)
	}
	return f
}

// openEnrolment waits until the machine made its enrolment on the fake, and returns it. It runs on the person's
// goroutine, so it reports with t.Error, never t.Fatal.
func (f *enrolFixture) openEnrolment(t *testing.T) cockpitapi.Enrolment {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		f.af.mu.Lock()
		for _, e := range f.af.enrolment {
			if e.State == cockpitapi.EnrolmentOpen {
				got := *e
				f.af.mu.Unlock()
				return got
			}
		}
		f.af.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("the machine made no enrolment")
	return cockpitapi.Enrolment{}
}

// complete is the person completing the enrolment on the page, signed in, with the server's Origin.
func (f *enrolFixture) complete(t *testing.T, id string, c cockpitapi.EnrolmentCompletion) int {
	body, err := json.Marshal(c)
	if err != nil {
		t.Error(err)
		return 0
	}
	req, err := http.NewRequest(http.MethodPost, f.s.url+enrolmentPath(id, cockpitapi.EnrolmentsCompleteSuffix), bytes.NewReader(body))
	if err != nil {
		t.Error(err)
		return 0
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range f.person {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// pageCode is the code the person's page shows: from the challenge and the passkey that page registered.
func pageCode(e cockpitapi.Enrolment, pageKey pk.Key) string {
	reg, _ := base64.RawURLEncoding.DecodeString(e.RegChallenge)
	var ch [32]byte
	copy(ch[:], reg)
	return approvals.EnrolmentCode(ch, pageKey.SPKI)
}

// run runs the ceremony; person acts on the page once the enrolment is open and types on the terminal.
func (f *enrolFixture) run(t *testing.T, now func() time.Time, person func(e cockpitapi.Enrolment, term *io.PipeWriter)) (approvals.Credential, string, error) {
	t.Helper()
	term := newPipeTerminal()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = term.w.Close() }()
		person(f.openEnrolment(t), term.w)
	}()
	var out bytes.Buffer
	cred, err := approvals.Enrol(context.Background(), approvals.EnrolOptions{
		DataDir: f.dataDir, MachineID: fkMachineID, MachineLabel: "conformance box", DeviceLabel: "test phone", CockpitURL: enrolPageURL,
		Server: f.client, Terminal: term.r, Out: &out, Now: now, Poll: 5 * time.Millisecond,
	})
	_ = term.r.Close()
	<-done
	return cred, out.String(), err
}

func (f *enrolFixture) completion(e cockpitapi.Enrolment, flags byte) cockpitapi.EnrolmentCompletion {
	reg, _ := base64.RawURLEncoding.DecodeString(e.RegChallenge)
	pop, _ := base64.RawURLEncoding.DecodeString(e.PopChallenge)
	return f.key.Complete(reg, pop, enrolPageURL, enrolRPID, flags)
}

func typeLine(w *io.PipeWriter, s string) { _, _ = w.Write([]byte(s + "\n")) }

const enrolUV = pk.FlagUP | pk.FlagUV

const enrolSentinel = `{"version":1,"enabled":true,"rules":["git-force-push"],"x_later":1}` + "\n"

func writeSentinel(t *testing.T, dataDir string) []byte {
	t.Helper()
	if err := os.WriteFile(approvals.TrustPath(dataDir), []byte(enrolSentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	return []byte(enrolSentinel)
}

func readTrust(t *testing.T, dataDir string) []byte {
	t.Helper()
	b, err := os.ReadFile(approvals.TrustPath(dataDir))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The enrolment completes, the key is pinned and listed, and a second completion of the same enrolment is refused
// by the server and changes nothing on the machine.
func TestEnrolAgainstTheApprovalsFake(t *testing.T) {
	f := newEnrolFixture(t, allApprovalsCaps...)
	writeSentinel(t, f.dataDir)
	var secondStatus int
	cred, out, err := f.run(t, time.Now, func(e cockpitapi.Enrolment, term *io.PipeWriter) {
		if st := f.complete(t, e.EnrolmentID, f.completion(e, enrolUV)); st != http.StatusOK {
			t.Errorf("complete: %d", st)
		}
		typeLine(term, pageCode(e, f.key))
		typeLine(term, "yes")
	})
	if err != nil {
		t.Fatalf("enrol: %v\n%s", err, out)
	}
	tr, err := approvals.LoadTrust(f.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	entries := tr.CredentialEntries()
	if len(entries) != 1 || entries[0].Credential.ID != pk.B64(f.key.ID) || entries[0].Credential.ShortID() != cred.ShortID() || entries[0].Credential.Origin != enrolPageURL {
		t.Fatalf("trust after enrolment: %+v", entries)
	}
	// The pinned passkey and the listed rule arm the trust file; the machine is armed only once the daemon has
	// reached the Cockpit, which no daemon has done here.
	if st, why := approvals.StateOf(tr, nil); st != approvals.StateArmed || why != "" {
		t.Fatalf("state %s (%s)", st, why)
	}
	if st, why := approvals.StateOfMachine(f.dataDir, tr, nil, "windows", time.Now()); st != approvals.StatePresentInert || why == "" {
		t.Fatalf("the machine's state %s (%s)", st, why)
	}

	// A second completion of the same enrolment: 409 from the server, and the machine's file stays as it is.
	pinned := readTrust(t, f.dataDir)
	var e cockpitapi.Enrolment
	f.af.mu.Lock()
	for _, x := range f.af.enrolment {
		e = *x
	}
	f.af.mu.Unlock()
	other := pk.New(cockpitapi.ApprovalAlgEdDSA)
	reg, _ := base64.RawURLEncoding.DecodeString(e.RegChallenge)
	pop, _ := base64.RawURLEncoding.DecodeString(e.PopChallenge)
	secondStatus = f.complete(t, e.EnrolmentID, other.Complete(reg, pop, enrolPageURL, enrolRPID, enrolUV))
	if secondStatus != http.StatusConflict {
		t.Fatalf("a second completion: %d, want 409", secondStatus)
	}
	if !bytes.Equal(pinned, readTrust(t, f.dataDir)) {
		t.Fatal("a second completion changed the trust file")
	}
}

// A wrong code, a wrong fingerprint answer, an expired enrolment and a completion whose proof fails each leave the
// trust file byte for byte unchanged.
func TestEnrolRefusalsAgainstTheApprovalsFake(t *testing.T) {
	for _, c := range []struct {
		name    string
		now     func() time.Time
		person  func(f *enrolFixture, e cockpitapi.Enrolment, term *io.PipeWriter)
		wantErr string
	}{
		{"wrong code", time.Now, func(f *enrolFixture, e cockpitapi.Enrolment, term *io.PipeWriter) {
			f.complete(t, e.EnrolmentID, f.completion(e, enrolUV))
			typeLine(term, "00000000")
			typeLine(term, "yes")
		}, "the code does not match"},
		{"wrong fingerprint answer", time.Now, func(f *enrolFixture, e cockpitapi.Enrolment, term *io.PipeWriter) {
			f.complete(t, e.EnrolmentID, f.completion(e, enrolUV))
			typeLine(term, pageCode(e, f.key))
			typeLine(term, "no")
		}, "not confirmed"},
		{"expired enrolment", func() time.Time { return time.Now().Add(approvals.EnrolmentTTL) }, func(f *enrolFixture, e cockpitapi.Enrolment, term *io.PipeWriter) {
			f.complete(t, e.EnrolmentID, f.completion(e, enrolUV))
		}, "expired"},
		{"proof fails", time.Now, func(f *enrolFixture, e cockpitapi.Enrolment, term *io.PipeWriter) {
			c := f.completion(e, enrolUV)
			c.Proof.Signature = pk.B64(pk.New(cockpitapi.ApprovalAlgES256).Sign([]byte("other")))
			f.complete(t, e.EnrolmentID, c)
			typeLine(term, pageCode(e, f.key))
			typeLine(term, "yes")
		}, "proof of possession failed check V10"},
		{"proof without user verification", time.Now, func(f *enrolFixture, e cockpitapi.Enrolment, term *io.PipeWriter) {
			f.complete(t, e.EnrolmentID, f.completion(e, pk.FlagUP))
		}, "proof of possession failed check V8"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newEnrolFixture(t, allApprovalsCaps...)
			before := writeSentinel(t, f.dataDir)
			now := c.now
			first := true
			if c.name == "expired enrolment" {
				// The enrolment is made at the real time; from then on this machine's clock is past its expiry.
				now = func() time.Time {
					if first {
						first = false
						return time.Now()
					}
					return c.now()
				}
			}
			_, out, err := f.run(t, now, func(e cockpitapi.Enrolment, term *io.PipeWriter) { c.person(f, e, term) })
			if err == nil || !strings.Contains(err.Error(), c.wantErr) || !errors.Is(err, approvals.ErrNotPinned) {
				t.Fatalf("err %v, want %q\n%s", err, c.wantErr, out)
			}
			if !bytes.Equal(before, readTrust(t, f.dataDir)) {
				t.Fatalf("the trust file changed: %s", readTrust(t, f.dataDir))
			}
		})
	}
}

// A Cockpit whose handshake does not advertise approvals is never called: the client's capability gate refuses,
// and so does the strict check the CLI uses first.
func TestEnrolNotServedWithoutTheCapability(t *testing.T) {
	f := newEnrolFixture(t, allRoomsCaps...)
	if err := cockpit.Advertises(context.Background(), f.client, f.dataDir, cockpitapi.CapabilityApprovals); !errors.Is(err, cockpit.ErrNotServed) {
		t.Fatalf("Advertises: %v", err)
	}
	_, err := f.client.CreateEnrolment(context.Background(), cockpitapi.EnrolmentIntent{EnrolmentID: strings.Repeat("a", 32)})
	if !errors.Is(err, cockpit.ErrNotServed) {
		t.Fatalf("CreateEnrolment: %v", err)
	}
	f.af.mu.Lock()
	defer f.af.mu.Unlock()
	if len(f.af.enrolment) != 0 {
		t.Fatal("an enrolment reached the server")
	}
}
