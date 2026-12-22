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

// EnrolmentClockAllowance is how far this machine's clock may run ahead of the Cockpit's. A Cockpit refuses an intent
// whose expiry is more than cockpitapi.EnrolmentMaxTTLSeconds after its own clock, so a link of exactly that length
// would fail on every machine whose clock runs ahead; and after a link runs out here, Enrol waits up to this long for
// the Cockpit to close it too, before it makes a new one (the Cockpit keeps one open enrolment per machine).
const EnrolmentClockAllowance = 2 * time.Minute

// EnrolmentTTL is how long an enrolment stays open: the longest the contract allows (cockpitapi.EnrolmentMaxTTLSeconds)
// less EnrolmentClockAllowance, so a person who reads the terminal before reaching for the phone still has the time.
// NewEnrolment's Validate holds it to the contract's maximum.
const EnrolmentTTL = cockpitapi.EnrolmentMaxTTLSeconds*time.Second - EnrolmentClockAllowance

// EnrolmentLinksPerRun is the most enrolment links one Enrol makes: the first, and each new one a person asks for at
// the terminal after one ran out. It is the number of enrolments of one machine a Cockpit accepts in an hour
// (cockpitapi.EnrolmentMaxPerHour), so a run asks for no more than the Cockpit accepts in an hour; when other runs
// made enrolments in that hour, the Cockpit refuses one sooner, and the run stops with its reason.
const EnrolmentLinksPerRun = cockpitapi.EnrolmentMaxPerHour

// ErrEnrolmentExpired wraps the refusals of an enrolment whose link ran out, by the Cockpit's state or by this
// machine's clock.
var ErrEnrolmentExpired = errors.New("the enrollment expired")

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
		return EnrolmentSecrets{}, fmt.Errorf("the enrollment cannot be made: %w", err)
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
		return Credential{}, errors.New("the Cockpit returned an enrollment that differs from the one this machine made")
	case got.State == cockpitapi.EnrolmentExpired:
		return Credential{}, fmt.Errorf("%w before a passkey was registered", ErrEnrolmentExpired)
	case got.State != cockpitapi.EnrolmentCompleted || got.Completion == nil:
		return Credential{}, errors.New("the enrollment is not completed")
	case err != nil || !now.Before(exp):
		return Credential{}, fmt.Errorf("%w by this machine's clock", ErrEnrolmentExpired)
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
		return Credential{}, errors.New("the registration is not for this enrollment's challenge")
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
	// Location is the time zone in which the terminal says until when a link works: this computer's own. Nil is
	// time.Local.
	Location *time.Location
	// DiscardTypedAhead, when set, drops what was typed on Terminal and not read yet (proctree.DiscardTypedInput).
	// A new link is offered after one ran out only when it is set and succeeds, right before the question, so a
	// line typed ahead (an Enter pressed while waiting, the page's code, a yes) is never read as the answer.
	DiscardTypedAhead func() error
}

// EnrolmentLink is the page where a person completes enrolment id on the Cockpit at origin.
func EnrolmentLink(origin, id string) string { return origin + "/approvals/enrol/" + id }

// ErrNotPinned wraps every refusal of Enrol after the enrolment was made: the trust file was not changed.
var ErrNotPinned = errors.New("nothing was pinned")

// LinkTimeLine says for a person how long an enrolment link of ttl works and until when, on the clock of loc (this
// computer's time zone), to the minute and never later than the link's end exp:
//
//	This link works for 10 minutes, until 13:16 (this computer's time).
func LinkTimeLine(ttl time.Duration, exp time.Time, loc *time.Location) string {
	if loc == nil {
		loc = time.Local
	}
	return fmt.Sprintf("This link works for %d minutes, until %s (this computer's time).", int(ttl/time.Minute), exp.In(loc).Format("15:04"))
}

// How one link ended without a credential, when it ran out: before a passkey was registered on its page, or after
// one was but before the person confirmed it here.
type linkEnd int

const (
	linkFinished       linkEnd = iota // pinned, or refused: Enrol returns what enrolLink returned
	linkRanOutWaiting                 // no passkey was registered
	linkRanOutConfirms                // a passkey was registered and will not be used
)

// Enrol runs the enrolment ceremony at the terminal and pins the passkey only when every check passed and the
// person typed the page's code and then "yes" to the key's fingerprint.
//
// A link that runs out before its passkey is pinned does not end the run: the terminal says so and offers a new
// link, made only when the person then presses Enter alone (what was typed ahead is dropped before and after the
// question is shown: DiscardTypedAhead). When the link runs out by this machine's clock while the Cockpit still reads
// it open, Enrol first waits up to EnrolmentClockAllowance for the Cockpit to close it. A new link is a new enrolment in every respect, with a new id and new challenges, and the
// secrets of the one that ran out are dropped, so nothing of it is ever accepted again. A run makes at most
// EnrolmentLinksPerRun links, each after a key press at the terminal: an unattended terminal makes no enrolment.
//
// Owner decision O3 as built: (a), trust on first use. The enrolment page can register a key of its own choosing,
// and the fingerprint the person compares comes from that same page, so the comparison catches a key changed
// between the page and this machine but not a page that was taken over at enrolment time. The terminal says so
// before the person confirms: enrol only right after checking the Cockpit you enrol against. Hardware attestation,
// choice (b), would need CBOR and vendor roots and is not built.
func Enrol(ctx context.Context, o EnrolOptions) (Credential, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Wait == nil {
		o.Wait = func(ctx context.Context, d time.Duration) error {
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
	if o.Poll <= 0 {
		o.Poll = 2 * time.Second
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
	for links := 1; ; links++ {
		cred, end, err := enrolLink(ctx, o, origin, rpID, cur, links)
		if end == linkFinished {
			return cred, err
		}
		if end == linkRanOutConfirms {
			say(o.Out, "\nThe link ran out before the code and the fingerprint were confirmed here, so nothing was pinned. The passkey just made on the phone will not be used; you can delete it there.\n")
		} else {
			say(o.Out, "\nThe link ran out before a passkey was registered on it, so nothing was pinned.\n")
		}
		if links >= EnrolmentLinksPerRun {
			return Credential{}, fmt.Errorf("%w, and this run made %d links, the most one run makes; the Cockpit allows %d links an hour, so run the command again later; %w",
				err, links, cockpitapi.EnrolmentMaxPerHour, ErrNotPinned)
		}
		// What was typed before the question is on screen is dropped twice: before it is shown (when that is not
		// possible, an Enter read now might not answer it, so it is not asked) and right after, so only what is typed
		// once the question is on screen can be the answer.
		if o.DiscardTypedAhead == nil || o.DiscardTypedAhead() != nil {
			return Credential{}, fmt.Errorf("%w; run the command again for a new link; %w", err, ErrNotPinned)
		}
		say(o.Out, "Press Enter for a new link, or type no to stop: ")
		if o.DiscardTypedAhead() != nil {
			return Credential{}, fmt.Errorf("%w, and what was typed could not be set aside, so no new link was made; %w", err, ErrNotPinned)
		}
		answer, rerr := ReadLine(o.Terminal)
		if rerr != nil || answer != "" || ctx.Err() != nil {
			return Credential{}, fmt.Errorf("%w, and no new link was made; %w", err, ErrNotPinned)
		}
	}
}

// enrolLink makes one enrolment, shows its link and runs it to the end: the credential pinned, a refusal, or the
// link running out (end, with err saying how). The enrolment's secrets live only here.
func enrolLink(ctx context.Context, o EnrolOptions, origin, rpID string, cur Trust, links int) (Credential, linkEnd, error) {
	s, err := NewEnrolment(o.MachineID, o.MachineLabel, origin, rpID, o.Now())
	if err != nil {
		if links > 1 {
			return Credential{}, linkFinished, fmt.Errorf("%v; %w", err, ErrNotPinned)
		}
		return Credential{}, linkFinished, err
	}
	created, err := o.Server.CreateEnrolment(ctx, s.Intent)
	if err != nil {
		if links > 1 {
			return Credential{}, linkFinished, fmt.Errorf("the Cockpit did not make a new link: %v; %w", err, ErrNotPinned)
		}
		return Credential{}, linkFinished, err
	}
	if created.EnrolmentIntent != s.Intent {
		return Credential{}, linkFinished, fmt.Errorf("the Cockpit stored an enrollment that differs from the one this machine sent; %w", ErrNotPinned)
	}
	exp, _ := time.Parse(time.RFC3339, s.Intent.ExpiresAt)
	link := EnrolmentLink(origin, s.Intent.EnrolmentID)
	say(o.Out, "Open this page on the phone or browser that holds the passkey, sign in, and register a passkey:\n  %s\n", link)
	if o.ShowLink != nil {
		o.ShowLink(link)
	}
	say(o.Out, "%s Waiting for it to be completed...\n", LinkTimeLine(EnrolmentTTL, exp, o.Location))

	got := created
	toldWaiting := false
	for got.State == cockpitapi.EnrolmentOpen {
		// Past the link's end by this machine's clock, the Cockpit may still read it open, for as long as its clock is
		// behind this one: wait for it to read expired (or completed, which CheckEnrolment refuses at or after the
		// end), since it makes no new link while this one is open. Nothing can be pinned meanwhile.
		if !o.Now().Before(exp.Add(EnrolmentClockAllowance)) {
			return Credential{}, linkFinished, fmt.Errorf("the link ran out on this computer more than %d minutes ago, but the Cockpit still has it open: this computer's clock and the Cockpit's differ by more than %d minutes; check this computer's clock; %w",
				int(EnrolmentClockAllowance/time.Minute), int(EnrolmentClockAllowance/time.Minute), ErrNotPinned)
		}
		if err := o.Wait(ctx, o.Poll); err != nil {
			return Credential{}, linkFinished, fmt.Errorf("stopped while waiting; %w", ErrNotPinned)
		}
		readAt := o.Now()
		got, err = o.Server.GetEnrolment(ctx, s.Intent.EnrolmentID)
		if err != nil {
			return Credential{}, linkFinished, fmt.Errorf("%v; %w", err, ErrNotPinned)
		}
		// Said only once a read made at or after the end still finds the link open, which is when the Cockpit's
		// clock is behind: with the clocks in step, the first read past the end finds it expired and the offer follows.
		if got.State == cockpitapi.EnrolmentOpen && !readAt.Before(exp) && !toldWaiting {
			say(o.Out, "The link ran out on this computer. Waiting for the Cockpit to close it as well (at most %d minutes)...\n", int(EnrolmentClockAllowance/time.Minute))
			toldWaiting = true
		}
	}
	cred, err := CheckEnrolment(s, got, cur, o.DeviceLabel, o.Now())
	switch {
	case errors.Is(err, ErrEnrolmentExpired) && got.State == cockpitapi.EnrolmentCompleted:
		return Credential{}, linkRanOutConfirms, err
	case errors.Is(err, ErrEnrolmentExpired):
		return Credential{}, linkRanOutWaiting, err
	case err != nil:
		return Credential{}, linkFinished, fmt.Errorf("%v; %w", err, ErrNotPinned)
	}
	spki, _ := decodeB64(cred.PublicKeySPKI)
	synced := "no (device-bound)"
	if cred.Flags.BackupEligible {
		synced = "yes: whoever controls the account it is backed up to holds this key too"
	}
	say(o.Out, "A passkey was registered and checked:\n  label: %s\n  algorithm: %s\n  can be backed up to an account: %s\n  relying party: %s, origin %s\n",
		cred.Label, AlgName(cred.Alg), synced, cred.RPID, cred.Origin)
	say(o.Out, "Enroll only right after checking the Cockpit you enroll against: a Cockpit that was taken over now could register its own key.\n")

	say(o.Out, "Type the 8-character code the page shows: ")
	code, err := ReadLine(o.Terminal)
	if err != nil || subtle.ConstantTimeCompare([]byte(typedCode(code)), []byte(EnrolmentCode(s.RegChallenge, spki))) != 1 {
		return Credential{}, linkFinished, fmt.Errorf("the code does not match the page's; %w", ErrNotPinned)
	}
	if !o.Now().Before(exp) {
		return Credential{}, linkRanOutConfirms, fmt.Errorf("%w by this machine's clock", ErrEnrolmentExpired)
	}
	say(o.Out, "The page shows the key's fingerprint. This machine computed:\n  %s\nIf the page shows exactly this, type yes to pin the passkey: ", KeyFingerprint(spki))
	answer, err := ReadLine(o.Terminal)
	if err != nil || strings.TrimSpace(answer) != "yes" {
		return Credential{}, linkFinished, fmt.Errorf("not confirmed; %w", ErrNotPinned)
	}
	if !o.Now().Before(exp) {
		return Credential{}, linkRanOutConfirms, fmt.Errorf("%w by this machine's clock", ErrEnrolmentExpired)
	}
	if _, err := PinCredential(o.DataDir, cred, cur.SHA256, o.Now()); err != nil {
		if errors.Is(err, atomicfile.ErrConcurrentModification) {
			return Credential{}, linkFinished, fmt.Errorf("the trust file changed during the enrollment; %w", ErrNotPinned)
		}
		return Credential{}, linkFinished, fmt.Errorf("%v; %w", err, ErrNotPinned)
	}
	_ = appendAudit(o.DataDir, AuditEvent{At: o.Now().UTC().Format(time.RFC3339), Event: "enrolled", Credential: cred.ShortID(), Source: "cli"})
	return cred, linkFinished, nil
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
