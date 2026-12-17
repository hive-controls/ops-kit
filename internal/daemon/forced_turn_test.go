package daemon

import (
	"strings"
	"testing"

	"github.com/hive-controls/ops-kit/cockpitapi"
)

// A turn the owner forced may find nothing new in the room; the wake must say
// the owner asked for it, or the seat passes (contract 1.6, RelayTurn.Trigger).
func TestAForcedTurnsWakeSaysTheOwnerAsked(t *testing.T) {
	d := &Daemon{}
	turn := cockpitapi.RelayTurn{TurnID: int64(1), Room: "r", Handle: "h", Runtime: "t3", WakeAddress: "thr", Prompt: "You were woken."}
	if got := d.buildWakePayload(turn).Message; got != "You were woken." {
		t.Errorf("a mention's wake is %q, want the server's text unchanged", got)
	}
	turn.Trigger = cockpitapi.TurnTriggerOwner
	got := d.buildWakePayload(turn).Message
	if !strings.HasPrefix(got, "You were woken.\n") || !strings.Contains(got, "The owner asked you to take this turn now") {
		t.Errorf("a forced turn's wake is %q, want the server's text and then the owner's ask", got)
	}
}
