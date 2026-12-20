package cockpit

import (
	"context"
	"errors"
	"net/http"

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
	// TokenAccepted: the server accepted the machine token for the configured
	// machine id, then refused the deliberately empty document, so nothing was stored.
	TokenAccepted = "accepted"
	// TokenAcceptedStored: the server accepted the token and also stored the
	// empty document; the daemon's first push replaces it.
	TokenAcceptedStored = "accepted_stored"
	// TokenRefused: 401 or 403; the Refusal says which and builds the hint.
	TokenRefused = "refused"
	// TokenNotChecked: the server does not serve the node route (404), so the
	// token could not be tested.
	TokenNotChecked = "not_checked"
)

// MachineTokenCheck is the outcome of CheckMachineToken.
type MachineTokenCheck struct {
	Outcome string
	Refusal CredentialRefusal // set for TokenRefused
}

// CheckMachineToken tests whether the Cockpit accepts this machine's token for
// the configured machine id, without storing anything. It sends one node push
// (POST RouteFleetNodes, the machine tier) whose document names the machine id
// and is otherwise empty, with inventory version 0. A server applies the
// machine binding of ADR-0007 Decision 7.1 before it reads the document (the
// reference server does), so an unknown token is 401, a token bound to another
// machine id is 403, and an accepted token reaches the document check, where
// version 0 is refused with 400 and no document is stored. The server may still
// note that the token made contact (the reference server lists such a machine
// with only its last-seen time), as it does for any call with a machine token.
// Any other answer is returned as the error (unreachable, busy, a redirect).
func (c *Client) CheckMachineToken(ctx context.Context) (MachineTokenCheck, error) {
	if c == nil || !c.Configured() {
		return MachineTokenCheck{}, ErrUnconfigured
	}
	if err := ValidMachineID(c.MachineID()); err != nil {
		return MachineTokenCheck{}, err
	}
	req := cockpitapi.NodePushRequest{Inventory: cockpitapi.NodeInventory{Version: 0, MachineID: c.MachineID()}}
	err := c.PushNode(ctx, req)
	if err == nil {
		return MachineTokenCheck{Outcome: TokenAcceptedStored}, nil
	}
	if errors.Is(err, ErrNoToken) {
		return MachineTokenCheck{Outcome: TokenRefused}, nil
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return MachineTokenCheck{}, err
	}
	switch apiErr.StatusCode {
	case http.StatusBadRequest:
		return MachineTokenCheck{Outcome: TokenAccepted}, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return MachineTokenCheck{Outcome: TokenRefused, Refusal: RefusalOf(err)}, nil
	case http.StatusNotFound:
		return MachineTokenCheck{Outcome: TokenNotChecked}, nil
	}
	return MachineTokenCheck{}, err
}
