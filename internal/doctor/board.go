package doctor

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// BoardRow represents a single computed mechanism status entry on the doctor status board.
type BoardRow struct {
	Mechanism string         `json:"mechanism"`
	Target    string         `json:"target"`
	State     MechanismState `json:"state"`
	// Status is the check's own status, carried beside State exactly as the pushed
	// summary does (cockpitapi.DoctorSummary): a skipped check has no mechanism
	// state to report, and State "absent" must not be read as "the mechanism is
	// absent".
	Status  Status `json:"status"`
	Details string `json:"details,omitempty"`
}

// Board is the computed mechanism readiness table rendered by `opskit doctor --board`.
type Board struct {
	SchemaVersion int        `json:"schema_version"`
	Rows          []BoardRow `json:"rows"`
}

// BuildBoard projects a diagnostic Report into a computed mechanism status Board.
func BuildBoard(report Report) Board {
	rows := make([]BoardRow, 0, len(report.Checks))
	for _, chk := range report.Checks {
		mech, target := splitCheckMechanismTarget(chk)
		state := chk.Mechanism
		if state == "" {
			state = fallbackMechanismState(chk.Status)
		}
		rows = append(rows, BoardRow{
			Mechanism: mech,
			Target:    target,
			State:     state,
			Status:    chk.Status,
			Details:   chk.Message,
		})
	}
	return Board{
		SchemaVersion: 1,
		Rows:          rows,
	}
}

func splitCheckMechanismTarget(chk CheckResult) (string, string) {
	mech, target, hasDot := strings.Cut(chk.ID, ".")
	if !hasDot {
		mech = chk.ID
		if mech == "" {
			mech = chk.Name
		}
		target = chk.Name
		if target == "" || target == mech {
			target = "-"
		}
	}
	if chk.Details != nil {
		if t, ok := chk.Details["target"].(string); ok && strings.TrimSpace(t) != "" {
			target = t
		}
	}
	return mech, target
}

func fallbackMechanismState(status Status) MechanismState {
	switch status {
	case StatusPass:
		return MechLive
	case StatusWarn:
		return MechArmed
	case StatusFail:
		return MechPresentInert
	case StatusSkip:
		return MechAbsent
	default:
		return MechAbsent
	}
}

// RenderBoardText renders the computed status board as an aligned human-readable table.
func RenderBoardText(w io.Writer, b Board) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "MECHANISM\tTARGET\tSTATE\tDETAILS"); err != nil {
		return err
	}
	for _, row := range b.Rows {
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", row.Mechanism, row.Target, StateWord(row.Status, row.State), row.Details); err != nil {
			return err
		}
	}
	return tw.Flush()
}
