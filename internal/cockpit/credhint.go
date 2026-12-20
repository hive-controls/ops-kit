package cockpit

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// MachineTokenSetting is the equip.yaml name under which an operator stores the
// reference to this machine's own Cockpit token (`opskit equip secret`). It is
// the documented place; profile.yaml's cockpit.ingest_token_ref is the other
// accepted one (ADR-0007 Decision 7.1 keeps that key) and is named only as such.
const MachineTokenSetting = directIngestTokenEnvVar

// storeMachineToken is what every credential hint ends with: where to put the
// machine token's reference so that it is the one in force (TokenRefPlace), and
// that a running daemon needs the restart (it reads its profile and equip.yaml
// once, at start).
func storeMachineToken(cfg Config) string {
	const restart = ", then restart the daemon: `opskit daemon restart`"
	switch TokenRefPlace(cfg, true) {
	case TokenPlaceEnv:
		return "change the reference in the environment variable " + ingestTokenRefEnvVar +
			", which is in force (it replaces profile.yaml and equip.yaml)" + restart
	case TokenPlaceProfile:
		return "set its reference with `opskit cockpit connect --machine-token-ref <ref>` (with this machine's --url and --machine-id): " +
			"cockpit.ingest_token_ref in profile.yaml is in force, and equip.yaml's " + MachineTokenSetting + " is not used while it is set" + restart
	}
	return "store it with `opskit equip secret " + MachineTokenSetting + " <ref>` " +
		"(cockpit.ingest_token_ref in profile.yaml, set by `opskit cockpit connect`, is the other accepted place and wins when set)" + restart
}

// CredentialRefusal is what a state file records of a refused or missing
// machine credential: the HTTP status the Cockpit answered (401 or 403, 0 when
// no token resolved at all) and, for a 403 that names it, the machine id the
// token is bound to. It carries no server text: BoundMachine is kept only when
// it passes ValidMachineID. Embedded in the delivery, node push and stream
// state records so one function builds the hint for all of them.
type CredentialRefusal struct {
	Status       int    `json:"status,omitempty"`
	BoundMachine string `json:"bound_machine,omitempty"`
}

// reBoundMachine reads the machine id out of the server's 403 for a write that
// names another machine: `machine_id "<claimed>" does not match the token's
// machine "<bound>"`. The wording is the server's, not part of the contract, so
// a different message simply yields no bound id.
var reBoundMachine = regexp.MustCompile(`the token's machine "([^"]{1,128})"`)

// RefusalOf extracts the CredentialRefusal from err: an *APIError with status 401
// or 403 (and the bound machine id a 403 names), or ErrNoToken as status 0. It
// is the zero value for any other error.
func RefusalOf(err error) CredentialRefusal {
	var apiErr *APIError
	if errors.As(err, &apiErr) && (apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusForbidden) {
		r := CredentialRefusal{Status: apiErr.StatusCode}
		if apiErr.StatusCode == http.StatusForbidden {
			if m := reBoundMachine.FindStringSubmatch(apiErr.ErrMsg); len(m) == 2 && ValidMachineID(m[1]) == nil {
				r.BoundMachine = m[1]
			}
		}
		return r
	}
	return CredentialRefusal{}
}

// sanitized drops what a state file may not carry: a status other than 401/403
// and a bound machine id that is not a valid one.
func (r CredentialRefusal) sanitized() CredentialRefusal {
	if r.Status != http.StatusUnauthorized && r.Status != http.StatusForbidden {
		return CredentialRefusal{}
	}
	if r.BoundMachine != "" && (r.Status != http.StatusForbidden || ValidMachineID(r.BoundMachine) != nil) {
		r.BoundMachine = ""
	}
	return r
}

// refusalIf is r (sanitized) when keep, the zero value otherwise.
func refusalIf(keep bool, r CredentialRefusal) CredentialRefusal {
	if !keep {
		return CredentialRefusal{}
	}
	return r.sanitized()
}

// CredentialHint is the one place that says what to do about this machine's
// Cockpit credential. cfg is this machine's Cockpit configuration: its
// cockpit.machine_id, and where its token reference is in force, which the hint
// names as the place to change.
//
//   - status 401: the server does not know this token (revoked, or issued by
//     another server); issue a new one for this machine and store it.
//   - status 403 naming a bound machine: the token belongs to another machine id;
//     both ids are said.
//   - any other 403: the token is known but not allowed to do this.
//   - status 0: no token resolves at all.
func CredentialHint(cfg Config, status int, boundID string) string {
	configuredID := cfg.MachineID
	store := storeMachineToken(cfg)
	r := CredentialRefusal{Status: status, BoundMachine: boundID}.sanitized()
	if status != 0 && r.Status == 0 {
		return "the Cockpit refused this machine's credential; " + store
	}
	switch r.Status {
	case http.StatusUnauthorized:
		return "the Cockpit does not know this machine's token (it was revoked, or it was issued by another Cockpit server): " +
			"issue a new token for this machine on the Cockpit server, then " + store
	case http.StatusForbidden:
		if r.BoundMachine != "" {
			return fmt.Sprintf("this token belongs to another machine: the Cockpit says it is bound to machine id %q, but this machine is configured as %q (cockpit.machine_id). "+
				"Either set cockpit.machine_id to %q in profile.yaml, or issue a token for %q on the Cockpit server, then %s",
				r.BoundMachine, safeID(configuredID), r.BoundMachine, safeID(configuredID), store)
		}
		return "the Cockpit knows this machine's token but refused it for this request " +
			"(most often it is bound to a different machine id than this machine's cockpit.machine_id, or it is a read token used to write): " +
			"issue a token bound to this machine's id on the Cockpit server, then " + store
	}
	return "no machine token resolves for this machine: issue one for this machine on the Cockpit server, then " + store
}

// Hint is CredentialHint for the recorded refusal.
func (r CredentialRefusal) Hint(cfg Config) string {
	return CredentialHint(cfg, r.Status, r.BoundMachine)
}

func safeID(id string) string {
	if strings.TrimSpace(id) == "" {
		return "(not set)"
	}
	if ValidMachineID(id) != nil {
		return "(invalid)"
	}
	return id
}
