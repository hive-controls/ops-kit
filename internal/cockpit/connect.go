package cockpit

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// ReadTokenSetting is the equip.yaml name under which an operator may store the
// reference to the Cockpit read token (MachineTokenSetting is the machine's).
const ReadTokenSetting = directReadTokenEnvVar

// OverrideEnvVars are the environment variables that replace this machine's
// profile.yaml Cockpit settings (ResolveConfig) for any opskit process that
// inherits them, in that order of meaning: addresses, then the machine id and
// label, then the token references. `opskit cockpit` warns about any that is set.
func OverrideEnvVars() []string {
	return []string{
		apiURLEnvVar, legacyAPIURLEnvVar, ingestURLEnvVar, legacyIngestURLEnvVar, streamURLEnvVar,
		machineIDEnvVar, labelEnvVar,
		readTokenRefEnvVar, ingestTokenRefEnvVar, adminTokenRefEnvVar,
	}
}

// ReadCredentialAvailable reports whether a read token resolves. It never
// returns the token.
func (c *Client) ReadCredentialAvailable(ctx context.Context) bool {
	if c == nil {
		return false
	}
	tok, err := c.getToken(ctx, false, false)
	return err == nil && tok != ""
}

// Machine token check outcomes (CheckMachineToken).
const (
	// TokenAccepted: the server took the token for the configured machine id and
	// refused it for another one, so the token is bound to this machine. Nothing
	// was stored.
	TokenAccepted = "accepted"
	// TokenAcceptedStored: as TokenAccepted, but the server also stored the probe
	// document for this machine; the daemon's first push replaces it.
	TokenAcceptedStored = "accepted_stored"
	// TokenUnbound: the server did not refuse the token for another machine id
	// either. Either the token is not bound to one machine (an admin token or an
	// unbound machine token), or the server reads the document before it checks
	// the binding, so its answers cannot show the binding. Not proof of anything.
	TokenUnbound = "unbound"
	// TokenRefused: 401 or 403 for the configured machine id; the Refusal says
	// which and builds the hint.
	TokenRefused = "refused"
	// TokenNotChecked: the server does not serve the node route (404), so the
	// token could not be tested.
	TokenNotChecked = "not_checked"
)

// MachineTokenCheck is the outcome of CheckMachineToken.
type MachineTokenCheck struct {
	Outcome string
	Refusal CredentialRefusal // set for TokenRefused
	// Stored lists the machine ids for which the server accepted the probe
	// document instead of refusing it, so it now holds a probe record for each
	// (ProbeRepoSlug). The caller reports them.
	Stored []string
}

// ProbeRepoSlug is the one repo slug of the probe document. It contains "/",
// which the contract's inventory name rule forbids (cockpitapi.RepoInventory,
// the InventoryNameRule note in node.go): a server "refuses the whole push
// (400) when one name breaks the rule". The kit's conformance suite checks that
// rule with "a/b". The name says what it is, in case a server stores it anyway.
const ProbeRepoSlug = "opskit-connect-check/not-a-repo"

// CheckMachineToken tests whether the machine token is bound to the configured
// machine id. It sends two node pushes (POST RouteFleetNodes, the machine tier)
// of a document the contract says a server must refuse with 400: inventory
// version 1, the machine id, and one repo whose slug is ProbeRepoSlug, which
// breaks the inventory name rule. The first push names this machine's id, the
// second another valid id. The contract says a bound token naming another
// machine is refused with 403 (doc.go, "Machine identity"), so "400 for this
// id, 403 for the other" proves the binding: the server got past the binding
// for this id and stopped at the document. 401 or 403 for this id is a
// refusal. 400 for both ids proves nothing (TokenUnbound).
//
// The reading of 400 relies on the server applying the credential and the
// machine binding before it reads the document. The reference server does, but
// that order is not part of the contract until 1.9; a server that checks the
// document first answers 400 to both probes and gets TokenUnbound, which is
// refused, so it fails safe.
//
// A server that accepts the document anyway, against the contract, stores for
// that machine id a node record whose inventory holds only the machine id and
// one repo named ProbeRepoSlug: no path, no secret, no doctor summary. For this
// machine's id the daemon's first push replaces it; for the other id it stays
// until it is removed on the server. Each such id is listed in Stored for the
// caller to report.
//
// The server may note that the token made contact (the reference server lists
// such a machine with only its last-seen time), as it does for any call with a
// machine token. Any other answer is returned as the error (unreachable, busy,
// a redirect).
func (c *Client) CheckMachineToken(ctx context.Context) (MachineTokenCheck, error) {
	if c == nil || !c.Configured() {
		return MachineTokenCheck{}, ErrUnconfigured
	}
	id := c.MachineID()
	if err := ValidMachineID(id); err != nil {
		return MachineTokenCheck{}, err
	}
	own, err := c.probeNodePush(ctx, id)
	if errors.Is(err, ErrNoToken) {
		return MachineTokenCheck{Outcome: TokenRefused}, nil
	}
	if err != nil {
		return MachineTokenCheck{}, err
	}
	switch own.status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return MachineTokenCheck{Outcome: TokenRefused, Refusal: RefusalOf(own.err)}, nil
	case http.StatusNotFound:
		return MachineTokenCheck{Outcome: TokenNotChecked}, nil
	case http.StatusBadRequest, http.StatusNoContent:
	default:
		return MachineTokenCheck{}, own.err
	}
	var stored []string
	if own.status == http.StatusNoContent {
		stored = append(stored, id)
	}
	otherID := otherMachineID(id)
	other, err := c.probeNodePush(ctx, otherID)
	if err != nil {
		return MachineTokenCheck{Stored: stored}, err
	}
	switch other.status {
	case http.StatusForbidden:
		if own.status == http.StatusNoContent {
			return MachineTokenCheck{Outcome: TokenAcceptedStored, Stored: stored}, nil
		}
		return MachineTokenCheck{Outcome: TokenAccepted}, nil
	case http.StatusBadRequest:
		return MachineTokenCheck{Outcome: TokenUnbound, Stored: stored}, nil
	case http.StatusNoContent:
		return MachineTokenCheck{Outcome: TokenUnbound, Stored: append(stored, otherID)}, nil
	}
	if other.err != nil {
		return MachineTokenCheck{Stored: stored}, other.err
	}
	return MachineTokenCheck{Stored: stored}, errors.New("cockpit: unexpected answer to the machine token check")
}

// probeAnswer is one probe push: its HTTP status (204 for any 2xx) and, for a
// non-2xx answer, the *APIError.
type probeAnswer struct {
	status int
	err    error
}

// probeNodePush sends the probe document (CheckMachineToken) for machineID. A
// transport failure or a missing token is returned as the error; an HTTP answer
// is not.
func (c *Client) probeNodePush(ctx context.Context, machineID string) (probeAnswer, error) {
	req := cockpitapi.NodePushRequest{Inventory: cockpitapi.NodeInventory{
		Version:   1,
		MachineID: machineID,
		Repos:     []cockpitapi.RepoInventory{{Slug: ProbeRepoSlug}},
	}}
	err := c.PushNode(ctx, req)
	if err == nil {
		return probeAnswer{status: http.StatusNoContent}, nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return probeAnswer{status: apiErr.StatusCode, err: err}, nil
	}
	return probeAnswer{}, err
}

// otherMachineID is a valid machine id that is not id, for the second probe.
func otherMachineID(id string) string {
	if other := id + ".probe"; ValidMachineID(other) == nil {
		return other
	}
	return "opskit.probe"
}

// Places where this machine's token reference can be in force, strongest first
// (ResolveConfig, then Client.resolveToken).
const (
	TokenPlaceEnv     = "env"     // the OPSKIT_COCKPIT_*_TOKEN_REF environment variable
	TokenPlaceProfile = "profile" // cockpit.*_token_ref in profile.yaml
	TokenPlaceEquip   = "equip"   // the OPSKIT_COCKPIT_*_TOKEN entry of equip.yaml
	TokenPlaceNone    = ""        // no reference anywhere
)

// TokenRefPlace says where the reference in force for the machine token
// (machine true) or the read token comes from. It reads the environment through
// cfg.EnvLookup, the lookup ResolveConfig used.
func TokenRefPlace(cfg Config, machine bool) string {
	envVar, ref, equipName := readTokenRefEnvVar, cfg.ReadTokenRef, ReadTokenSetting
	if machine {
		envVar, ref, equipName = ingestTokenRefEnvVar, cfg.IngestTokenRef, MachineTokenSetting
	}
	lookup := cfg.EnvLookup
	if lookup == nil {
		lookup = os.LookupEnv
	}
	switch {
	case strings.TrimSpace(ref) != "":
		if v, ok := lookup(envVar); ok && strings.TrimSpace(v) != "" {
			return TokenPlaceEnv
		}
		return TokenPlaceProfile
	case strings.TrimSpace(cfg.EquipSecrets[equipName]) != "":
		return TokenPlaceEquip
	}
	return TokenPlaceNone
}

// TokenRefEnvVar is the environment variable that replaces the profile's
// reference for the machine token (machine true) or the read token.
func TokenRefEnvVar(machine bool) string {
	if machine {
		return ingestTokenRefEnvVar
	}
	return readTokenRefEnvVar
}
