package cockpit

import (
	"fmt"

	"github.com/hive-controls/ops-kit/internal/formats"
)

// MachineIDRule describes ValidMachineID for messages.
const MachineIDRule = `1 to 128 of A-Z a-z 0-9 . _ : @ + ~ -, and not "." or ".."`

// ValidMachineID is the one machine-id rule the kit applies for the Cockpit: the
// rule the server applies to every machine_id it accepts (a configured id, a
// token's binding, the daemon's claim). The shape (characters and length) is
// formats.IsServerIDShape, the single definition; this adds the server's "." and
// ".." refusals. id must already be trimmed.
func ValidMachineID(id string) error {
	if id == "" || id == "." || id == ".." || !formats.IsServerIDShape(id) {
		return fmt.Errorf("invalid machine id %q: must be %s", id, MachineIDRule)
	}
	return nil
}

// OriginID is the name an entry written on the machine whose configured Cockpit
// machine id is id records as its origin: the id in the safe-identifier form the
// MCP server stamps. Stamping an entry and deciding whether this machine owns an
// entry both use it, so an id that sanitising changes (a long one) still matches
// its own entries.
func OriginID(id string) string { return formats.SanitizeSafeID(id, "unknown-host") }

// MachineIDHint is what to do about a missing machine id. The daemon reads the
// profile once, at start (the Cockpit URL, token references, label and machine
// id alike), so a running daemon needs the restart.
const MachineIDHint = "set cockpit.machine_id in profile.yaml, then restart the daemon: `opskit daemon restart`"

// ConfigFaultError means nothing can be delivered because this machine's own
// configuration is wrong: no machine id, or one the server would refuse. It is
// not a fault of any row, so a row queue stops on it and refuses nothing.
type ConfigFaultError struct{ Reason, Hint string }

func (e *ConfigFaultError) Error() string { return e.Reason }

// CheckIdentity reports a *ConfigFaultError when the configured machine id is
// empty or breaks ValidMachineID. Every send of rows (bus envelopes, memory
// pushes) checks it first, so a configuration fault is never sent to the server
// to be answered 400 and read as a fault of the row.
func (c *Client) CheckIdentity() error {
	id := c.MachineID()
	if id == "" {
		return &ConfigFaultError{
			Reason: "no machine id is configured, so bus messages and memory entries are not sent",
			Hint:   MachineIDHint,
		}
	}
	if err := ValidMachineID(id); err != nil {
		return &ConfigFaultError{
			Reason: fmt.Sprintf("the configured machine id is not valid (%s), so bus messages and memory entries are not sent", MachineIDRule),
			Hint:   "fix cockpit.machine_id in profile.yaml, then restart the daemon: `opskit daemon restart`",
		}
	}
	return nil
}
