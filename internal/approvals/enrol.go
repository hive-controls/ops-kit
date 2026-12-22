package approvals

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/hive-controls/ops-kit/cockpitapi"
	"github.com/hive-controls/ops-kit/internal/atomicfile"
)

// Enrolment (ADR-0008 Decision 10): the terminal asks the Cockpit for an enrolment, a person registers a passkey
// on the Cockpit's page, the terminal checks the registration and a first signature made with the new key, and the
// person at the terminal confirms twice before the key is pinned.

// The domain strings of the enrolment challenges. They differ from ChallengeDomain, so no enrolment challenge can
// ever equal an approval challenge.
const (
	EnrolChallengeDomain    = "opskit-approval-enrol/v1"
	EnrolPopChallengeDomain = "opskit-approval-enrol-pop/v1"
)

// EnrolmentTTL is how long an enrolment stays open (the contract allows at most cockpitapi.EnrolmentMaxTTLSeconds).
const EnrolmentTTL = 5 * time.Minute

// enrolChallenge is SHA-256( LP(domain) ‖ LP(enrolment_id) ‖ LP(machine_id) ‖ LP(random) ).
func enrolChallenge(domain, enrolmentID, machineID string, random []byte) [32]byte {
	h := sha256.New()
	for _, f := range [][]byte{[]byte(domain), []byte(enrolmentID), []byte(machineID), random} {
		h.Write(LP(f))
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// RegistrationChallenge is the challenge of the registration (ADR-0008 Decision 10, step 1):
//
//	SHA-256( LP("opskit-approval-enrol/v1") ‖ LP(enrolment_id) ‖ LP(machine_id) ‖ LP(E) ), E 16 random bytes
func RegistrationChallenge(enrolmentID, machineID string, e []byte) [32]byte {
	return enrolChallenge(EnrolChallengeDomain, enrolmentID, machineID, e)
}

// ProofChallenge is the challenge of the first signature with the new key, the proof of possession:
//
//	SHA-256( LP("opskit-approval-enrol-pop/v1") ‖ LP(enrolment_id) ‖ LP(machine_id) ‖ LP(P) ), P 16 random bytes
func ProofChallenge(enrolmentID, machineID string, p []byte) [32]byte {
	return enrolChallenge(EnrolPopChallengeDomain, enrolmentID, machineID, p)
}

// EnrolCodeDomain is the domain of the enrolment code.
const EnrolCodeDomain = "opskit-approval-enrol-code/v1"

// EnrolmentCode is the code the enrolment page shows and the person types at the terminal. It binds the
// registration challenge and the registered key:
//
//	lower-case hex of the first 4 bytes of SHA-256( LP("opskit-approval-enrol-code/v1") ‖ LP(reg) ‖ LP(spki) )
//
// with reg the 32 raw challenge bytes and spki the key's SubjectPublicKeyInfo DER exactly as delivered; 8
// characters. The terminal computes it from the key the Cockpit delivered, so a completion by another key than
// the one the person's page registered gives another code. The terminal never prints it. Fixed vectors are in
// testdata/enrol-code-vectors.json.
func EnrolmentCode(reg [32]byte, spki []byte) string {
	h := sha256.New()
	for _, f := range [][]byte{[]byte(EnrolCodeDomain), reg[:], spki} {
		h.Write(LP(f))
	}
	return hex.EncodeToString(h.Sum(nil)[:4])
}

// typedCode is what the person typed as an enrolment code, as compared: surrounding spaces are dropped, letters
// may be upper or lower case, and one space or dash may stand between the fourth and fifth characters
// ("ab12 cd34", "AB12-CD34"). Anything else is compared as typed, and so does not match.
func typedCode(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) == 9 && (s[4] == ' ' || s[4] == '-') {
		s = s[:4] + s[5:]
	}
	return s
}

// RPIDForOrigin is owner decision O7 as built: (a), the relying party id is the Cockpit's exact host name. Choice
// (b), a parent domain, would change this function only; the pinned origin stays exact either way (V6).
func RPIDForOrigin(u *url.URL) string { return strings.ToLower(u.Hostname()) }

// PinnedOrigin turns the Cockpit's address into the origin and relying party id a passkey is pinned to. A passkey
// needs a secure page on a DNS name, so the address must be https on a host name, not an IP address, with no user
// name, query or fragment. The origin is "https://host" or "https://host:port" for a port other than 443, the host
// in lower case.
func PinnedOrigin(cockpitURL string) (origin, rpID string, err error) {
	u, err := url.Parse(strings.TrimSpace(cockpitURL))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", "", errors.New("phone approval needs the Cockpit at an https address on a DNS name (cockpit_url)")
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case net.ParseIP(host) != nil:
		return "", "", errors.New("phone approval needs the Cockpit on a DNS name, not an IP address (cockpit_url)")
	case host == "localhost" || strings.HasSuffix(host, ".localhost"):
		return "", "", errors.New("phone approval needs a Cockpit a phone can reach; localhost is only this machine (cockpit_url)")
	case !strings.Contains(host, ".") || strings.HasSuffix(host, ".") || strings.Trim(host, "abcdefghijklmnopqrstuvwxyz0123456789.-") != "":
		return "", "", errors.New("phone approval needs the Cockpit on a full DNS name in ASCII (cockpit_url)")
	}
	origin = "https://" + host
	if p := u.Port(); p != "" && p != "443" {
		origin += ":" + p
	}
	rpID = RPIDForOrigin(u)
	if len(rpID) > cockpitapi.ApprovalMaxRPIDBytes {
		return "", "", errors.New("the Cockpit's host name is too long to be a relying party id")
	}
	return origin, rpID, nil
}

// EnrolmentSecrets are the machine's own values for one enrolment: the intent it sent and the two challenges.
type EnrolmentSecrets struct {
	Intent       cockpitapi.EnrolmentIntent
	RegChallenge [32]byte
	PopChallenge [32]byte
	Origin       string
}

// NewEnrolment makes an enrolment intent with a fresh id and fresh challenges.
func NewEnrolment(machineID, machineLabel, origin, rpID string, now time.Time) (EnrolmentSecrets, error) {
	id, _, err := randomHex(16)
	if err != nil {
		return EnrolmentSecrets{}, err
	}
	_, e, err := randomHex(16)
	if err != nil {
		return EnrolmentSecrets{}, err
	}
	_, p, err := randomHex(16)
	if err != nil {
		return EnrolmentSecrets{}, err
	}
	now = now.UTC().Truncate(time.Second)
	s := EnrolmentSecrets{RegChallenge: RegistrationChallenge(id, machineID, e), PopChallenge: ProofChallenge(id, machineID, p), Origin: origin}
	s.Intent = cockpitapi.EnrolmentIntent{
		CreatedAt: now.Format(time.RFC3339), EnrolmentID: id, ExpiresAt: now.Add(EnrolmentTTL).Format(time.RFC3339),
		Label: machineLabel, MachineID: machineID, RPID: rpID,
		RegChallenge: base64.RawURLEncoding.EncodeToString(s.RegChallenge[:]), PopChallenge: base64.RawURLEncoding.EncodeToString(s.PopChallenge[:]),
	}
	if err := s.Intent.Validate(); err != nil {
		return EnrolmentSecrets{}, fmt.Errorf("the enrolment cannot be made: %w", err)
	}
	return s, nil
}

// CheckEnrolment checks a completed enrolment as the server returned it against the machine's own values (the
// registration checks of ADR-0008 Decision 10): the server returned this enrolment unchanged; it is completed
// before its expiry by this machine's clock; the registration's client data is of type webauthn.create, carries
// this enrolment's registration challenge and the pinned origin; the key parses as a key of its algorithm; the
// passkey is not already in the trust file; and the proof of possession passes V4 to V10 with that key against the
// proof challenge (the same checks as an approval: the relying party, user present and verified, the signature).
// The completion carries no authenticator data of the registration itself (contract 1.9), so the relying party
// and the flags are checked on the proof, which the new key signed. It returns the credential to pin.
func CheckEnrolment(s EnrolmentSecrets, got cockpitapi.Enrolment, trust Trust, deviceLabel string, now time.Time) (Credential, error) {
	in := s.Intent
	exp, err := time.Parse(time.RFC3339, in.ExpiresAt)
	switch {
	case got.EnrolmentIntent != in:
		return Credential{}, errors.New("the Cockpit returned an enrolment that differs from the one this machine made")
	case got.State == cockpitapi.EnrolmentExpired:
		return Credential{}, errors.New("the enrolment expired before a passkey was registered")
	case got.State != cockpitapi.EnrolmentCompleted || got.Completion == nil:
		return Credential{}, errors.New("the enrolment is not completed")
	case err != nil || !now.Before(exp):
		return Credential{}, errors.New("the enrolment expired by this machine's clock")
	}
	c := *got.Completion
	if err := c.Validate(); err != nil {
		return Credential{}, fmt.Errorf("the registration is malformed (%v)", err)
	}
	regRaw, _ := decodeB64(c.ClientDataJSON)
	cd, cdErr := parseClientData(regRaw)
	if cdErr != nil {
		return Credential{}, fmt.Errorf("the registration's client data: %s", cdErr.Reason)
	}
	gotReg, regErr := cd.Challenge()
	switch {
	case cd.Type != ClientDataCreate:
		return Credential{}, errors.New("the registration's client data is not of type " + ClientDataCreate)
	case regErr != nil || len(gotReg) != len(s.RegChallenge) || subtle.ConstantTimeCompare(gotReg, s.RegChallenge[:]) != 1:
		return Credential{}, errors.New("the registration is not for this enrolment's challenge")
	case cd.Origin != s.Origin:
		return Credential{}, errors.New("the registration was made on another origin than the pinned one")
	case cd.CrossOrigin || cd.HasTopOrigin:
		return Credential{}, errors.New("the registration was made inside another site's page")
	}
	credID, _ := decodeB64(c.CredentialID)
	proofID, ok := decodeB64(c.Proof.CredentialID)
	if !ok || len(proofID) != len(credID) || subtle.ConstantTimeCompare(proofID, credID) != 1 {
		return Credential{}, errors.New("the proof of possession was made with another passkey")
	}
	spki, _ := decodeB64(c.PublicKeySPKI)
	if _, err := parsePublicKey(spki, c.PublicKeyAlg); err != nil {
		return Credential{}, fmt.Errorf("the registered key: %v", err)
	}
	if _, dup := trust.findCredential(credID); dup {
		return Credential{}, errors.New("this passkey is already in the trust file")
	}
	cred := Credential{
		ID: c.CredentialID, Label: deviceLabel, Alg: c.PublicKeyAlg, PublicKeySPKI: c.PublicKeySPKI, RPID: in.RPID, Origin: s.Origin,
		EnrolledAt: now.UTC().Format(time.RFC3339), EnrolmentID: in.EnrolmentID, Transports: append([]string{}, c.Transports...),
	}
	w := wantFor(cred, s.PopChallenge)
	w.backupEligible = nil // nothing is pinned yet: the proof sets it
	seen, fails := runAssertion(w, c.Proof)
	if len(fails) > 0 {
		return Credential{}, fmt.Errorf("the proof of possession failed check %s: %s", fails[0].Check, fails[0].Reason)
	}
	cred.Flags, cred.SignCount = seen.flags, seen.signCount
	if cred.Transports == nil {
		cred.Transports = []string{}
	}
	return cred, nil
}

// EnrolmentServer is the Cockpit as an enrolment needs it (internal/cockpit's Client).
type EnrolmentServer interface {
	CreateEnrolment(ctx context.Context, in cockpitapi.EnrolmentIntent) (cockpitapi.Enrolment, error)
	GetEnrolment(ctx context.Context, id string) (cockpitapi.Enrolment, error)
}

// EnrolOptions are what Enrol needs. Terminal is the terminal the person types on (the human gate has already
// checked it is one); Out is where the prompts go.
type EnrolOptions struct {
	DataDir      string
	MachineID    string
	MachineLabel string // the machine's name on the enrolment page
	DeviceLabel  string // the passkey's name in the trust file
	CockpitURL   string // the Cockpit's address: the origin and relying party id come from it (PinnedOrigin)
	Server       EnrolmentServer
	Terminal     io.Reader
	Out          io.Writer
	Now          func() time.Time
	Poll         time.Duration
	Wait         func(ctx context.Context, d time.Duration) error // nil: a timer
	// ShowLink, when set, is called right after the enrolment link is printed on Out, with that link, to show it
	// another way as well (the terminal's QR code). What protects the enrolment is unchanged: the code typed back
	// here and the fingerprint comparison.
	ShowLink func(link string)
}

// EnrolmentLink is the page where a person completes enrolment id on the Cockpit at origin.
func EnrolmentLink(origin, id string) string { return origin + "/approvals/enrol/" + id }

// ErrNotPinned wraps every refusal of Enrol after the enrolment was made: the trust file was not changed.
var ErrNotPinned = errors.New("nothing was pinned")

// Enrol runs the enrolment ceremony at the terminal and pins the passkey only when every check passed and the
// person typed the page's code and then "yes" to the key's fingerprint.
//
// Owner decision O3 as built: (a), trust on first use. The enrolment page can register a key of its own choosing,
// and the fingerprint the person compares comes from that same page, so the comparison catches a key changed
// between the page and this machine but not a page that was taken over at enrolment time. The terminal says so
// before the person confirms: enrol only right after checking the Cockpit you enrol against. Hardware attestation,
// choice (b), would need CBOR and vendor roots and is not built.
func Enrol(ctx context.Context, o EnrolOptions) (Credential, error) {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	wait := o.Wait
	if wait == nil {
		wait = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	poll := o.Poll
	if poll <= 0 {
		poll = 2 * time.Second
	}
	if !cockpitapi.PlainASCII(o.DeviceLabel, cockpitapi.ApprovalMaxLabelBytes) {
		return Credential{}, fmt.Errorf("the passkey's label must be plain text of 1 to %d characters", cockpitapi.ApprovalMaxLabelBytes)
	}
	origin, rpID, err := PinnedOrigin(o.CockpitURL)
	if err != nil {
		return Credential{}, err
	}
	cur, err := LoadTrust(o.DataDir)
	if err != nil {
		return Credential{}, fmt.Errorf("%w; it was not changed (fix or remove it first)", err)
	}
	s, err := NewEnrolment(o.MachineID, o.MachineLabel, origin, rpID, now())
	if err != nil {
		return Credential{}, err
	}
	created, err := o.Server.CreateEnrolment(ctx, s.Intent)
	if err != nil {
		return Credential{}, err
	}
	if created.EnrolmentIntent != s.Intent {
		return Credential{}, fmt.Errorf("the Cockpit stored an enrolment that differs from the one this machine sent; %w", ErrNotPinned)
	}
	exp, _ := time.Parse(time.RFC3339, s.Intent.ExpiresAt)
	link := EnrolmentLink(origin, s.Intent.EnrolmentID)
	say(o.Out, "Open this page on the phone or browser that holds the passkey, sign in, and register a passkey:\n  %s\n", link)
	if o.ShowLink != nil {
		o.ShowLink(link)
	}
	say(o.Out, "The enrolment expires at %s. Waiting for it to be completed...\n", s.Intent.ExpiresAt)

	got := created
	for got.State == cockpitapi.EnrolmentOpen {
		if !now().Before(exp) {
			return Credential{}, fmt.Errorf("the enrolment expired before a passkey was registered; %w", ErrNotPinned)
		}
		if err := wait(ctx, poll); err != nil {
			return Credential{}, fmt.Errorf("stopped while waiting; %w", ErrNotPinned)
		}
		got, err = o.Server.GetEnrolment(ctx, s.Intent.EnrolmentID)
		if err != nil {
			return Credential{}, fmt.Errorf("%v; %w", err, ErrNotPinned)
		}
	}
	cred, err := CheckEnrolment(s, got, cur, o.DeviceLabel, now())
	if err != nil {
		return Credential{}, fmt.Errorf("%v; %w", err, ErrNotPinned)
	}
	spki, _ := decodeB64(cred.PublicKeySPKI)
	synced := "no (device-bound)"
	if cred.Flags.BackupEligible {
		synced = "yes: whoever controls the account it is backed up to holds this key too"
	}
	say(o.Out, "A passkey was registered and checked:\n  label: %s\n  algorithm: %s\n  can be backed up to an account: %s\n  relying party: %s, origin %s\n",
		cred.Label, AlgName(cred.Alg), synced, cred.RPID, cred.Origin)
	say(o.Out, "Enrol only right after checking the Cockpit you enrol against: a Cockpit that was taken over now could register its own key.\n")

	say(o.Out, "Type the 8-character code the page shows: ")
	code, err := ReadLine(o.Terminal)
	if err != nil || subtle.ConstantTimeCompare([]byte(typedCode(code)), []byte(EnrolmentCode(s.RegChallenge, spki))) != 1 {
		return Credential{}, fmt.Errorf("the code does not match the page's; %w", ErrNotPinned)
	}
	say(o.Out, "The page shows the key's fingerprint. This machine computed:\n  %s\nIf the page shows exactly this, type yes to pin the passkey: ", KeyFingerprint(spki))
	answer, err := ReadLine(o.Terminal)
	if err != nil || strings.TrimSpace(answer) != "yes" {
		return Credential{}, fmt.Errorf("not confirmed; %w", ErrNotPinned)
	}
	if !now().Before(exp) {
		return Credential{}, fmt.Errorf("the enrolment expired by this machine's clock; %w", ErrNotPinned)
	}
	if _, err := PinCredential(o.DataDir, cred, cur.SHA256, now()); err != nil {
		if errors.Is(err, atomicfile.ErrConcurrentModification) {
			return Credential{}, fmt.Errorf("the trust file changed during the enrolment; %w", ErrNotPinned)
		}
		return Credential{}, fmt.Errorf("%v; %w", err, ErrNotPinned)
	}
	_ = appendAudit(o.DataDir, AuditEvent{At: now().UTC().Format(time.RFC3339), Event: "enrolled", Credential: cred.ShortID(), Source: "cli"})
	return cred, nil
}

func say(w io.Writer, format string, args ...any) {
	if w != nil {
		fmt.Fprintf(w, format, args...)
	}
}

// maxAnswerBytes bounds one typed answer. maxDropReads bounds how many reads ReadLine spends dropping the rest of an
// answer that is too long: 64 KiB of a line, far past anything a person types or pastes as an answer.
const (
	maxAnswerBytes = 256
	maxDropReads   = 64 << 10
)

// ErrAnswerTooLong is ReadLine's error for a line longer than an answer may be.
var ErrAnswerTooLong = errors.New("the answer is too long")

// ReadLine reads one typed line a byte at a time, so it never takes bytes that belong to the next answer. A line
// longer than maxAnswerBytes is refused (ErrAnswerTooLong), and the rest of it is read and dropped up to its newline
// or the end of input, so no part of a refused answer is left for a later prompt or, after opskit exits, for the
// shell. The drop stops after maxDropReads reads: input that has no newline by then is left where it is, and the
// answer is refused all the same.
func ReadLine(r io.Reader) (string, error) {
	if r == nil {
		return "", io.EOF
	}
	var sb strings.Builder
	b := make([]byte, 1)
	for sb.Len() <= maxAnswerBytes {
		n, err := r.Read(b)
		if n == 1 {
			if b[0] == '\n' {
				return strings.TrimSuffix(sb.String(), "\r"), nil
			}
			sb.WriteByte(b[0])
		}
		if err != nil {
			if errors.Is(err, io.EOF) && sb.Len() > 0 {
				return sb.String(), nil
			}
			return "", err
		}
	}
	for range maxDropReads {
		n, err := r.Read(b)
		if n == 1 && b[0] == '\n' || err != nil {
			break
		}
	}
	return "", ErrAnswerTooLong
}
